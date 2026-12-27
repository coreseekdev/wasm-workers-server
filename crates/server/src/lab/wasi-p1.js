// Minimal WASI Preview1 host for browser Web Workers (guest workers and Valkey reactor).
// Provides WASI environment variables, args, stdio capture, clocks and randomness
// without any Node.js dependencies. When `opts.fsBridge` is supplied, implements the
// full WASI file syscall surface backed by OPFS via a synchronous SAB RPC bridge.

export class WasiExit extends Error {
  constructor(code) {
    super(`WASI exit ${code}`);
    this.code = code;
  }
}

const ERRNO = {
  SUCCESS: 0,
  ACCES: 2,
  BADF: 8,
  BUSY: 10,
  EXIST: 20,
  FBIG: 22,
  INVAL: 28,
  IO: 29,
  ISDIR: 31,
  NAMETOOLONG: 37,
  NOENT: 44,
  NOSYS: 52,
  NOTDIR: 54,
  NOTEMPTY: 55,
  NOTSUP: 58,
  NOTCAPABLE: 76,
};

export function createFsBridge({ ctrlBuf, metaBuf, dataBuf, port }) {
  const ctrl = new Int32Array(ctrlBuf);
  const metaU8 = new Uint8Array(metaBuf);
  const dataU8 = new Uint8Array(dataBuf);
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  let broken = false;

  function rpc(payload, writeBytes) {
    if (broken) return { res: { errno: ERRNO.IO }, data: new Uint8Array(0) };
    const reqJson = encoder.encode(JSON.stringify(payload));
    if (reqJson.length > metaU8.length) {
      return { res: { errno: ERRNO.INVAL }, data: new Uint8Array(0) };
    }
    metaU8.set(reqJson, 0);
    if (writeBytes && writeBytes.length > 0) {
      const n = Math.min(writeBytes.length, dataU8.length);
      dataU8.set(writeBytes.subarray(0, n), 0);
    }
    Atomics.store(ctrl, 3, reqJson.length);
    Atomics.store(ctrl, 0, 0);
    port.postMessage({ type: 'rpc' });
    const r = Atomics.wait(ctrl, 0, 0, 120000);
    if (r === 'timed-out') {
      broken = true;
      return { res: { errno: ERRNO.IO }, data: new Uint8Array(0) };
    }
    const metaLen = Atomics.load(ctrl, 1);
    let res = { errno: ERRNO.IO };
    try {
      res = JSON.parse(decoder.decode(metaU8.slice(0, metaLen)));
    } catch {
      res = { errno: ERRNO.IO };
    }
    // Copy result bytes into a non-shared buffer immediately before any next RPC.
    const n = res.n && res.n > 0 ? Math.min(res.n, dataU8.length) : 0;
    const data = res.n && res.n > 0 ? dataU8.slice(0, n) : new Uint8Array(0);
    return { res, data };
  }

  return {
    rpc,
    dataCapacity() {
      return dataU8.length;
    },
  };
}

export function createWasiP1(opts = {}) {
  let memory = null;
  const args = opts.args || ['worker.wasm'];
  const envObj = opts.env || {};
  const envPairs = Object.entries(envObj).map(([k, v]) => `${k}=${v}`);
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  let stdinBuf = opts.stdin instanceof Uint8Array ? opts.stdin : new Uint8Array(0);
  let stdinOff = 0;
  const onStdout = opts.onStdout || (() => {});
  const onStderr = opts.onStderr || (() => {});
  const fsBridge = opts.fsBridge || null;

  // Guest-visible fds: 0/1/2 stdio, 3 -> /data, 4 -> /tmp when FS bridge is active.
  const fds = new Map();
  if (fsBridge) {
    fds.set(3, { kind: 'dir', root: 'data', rel: '', preopenName: '/data' });
    fds.set(4, { kind: 'dir', root: 'tmp', rel: '', preopenName: '/tmp' });
  }

  const u8 = () => new Uint8Array(memory.buffer);
  const dv = () => new DataView(memory.buffer);

  function writeStringArray(arr, countPtr, sizePtr, ptrsPtr, bufPtr) {
    const encoded = arr.map((s) => encoder.encode(s + '\0'));
    const total = encoded.reduce((a, b) => a + b.length, 0);
    if (countPtr !== null) dv().setUint32(countPtr, arr.length, true);
    if (sizePtr !== null) dv().setUint32(sizePtr, total, true);
    if (bufPtr !== null) {
      let off = bufPtr;
      const mem = u8();
      for (const chunk of encoded) {
        mem.set(chunk, off);
        off += chunk.length;
      }
    }
    if (ptrsPtr !== null) {
      let cur = bufPtr || 0;
      for (let i = 0; i < encoded.length; i++) {
        dv().setUint32(ptrsPtr, cur, true);
        ptrsPtr += 4;
        cur += encoded[i].length;
      }
    }
    return 0;
  }

  function allocGuestFd() {
    let fd = 3;
    while (fds.has(fd)) fd += 1;
    return fd;
  }

  function resolvePath(dirfd, pathPtr, pathLen) {
    const entry = fds.get(dirfd);
    if (!entry) return { errno: ERRNO.BADF };
    if (entry.kind !== 'dir') return { errno: ERRNO.NOTDIR };
    if (pathLen < 0 || pathPtr < 0) return { errno: ERRNO.INVAL };
    const raw = pathLen > 0 ? u8().slice(pathPtr, pathPtr + pathLen) : new Uint8Array(0);
    const pathStr = decoder.decode(raw);
    if (pathStr.includes('\0')) return { errno: ERRNO.INVAL };
    if (pathStr.startsWith('/')) return { errno: ERRNO.NOTCAPABLE };
    const parts = entry.rel ? entry.rel.split('/') : [];
    for (const seg of pathStr.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') {
        if (parts.length === 0) return { errno: ERRNO.NOTCAPABLE };
        parts.pop();
        continue;
      }
      if (seg.length > 255) return { errno: ERRNO.NAMETOOLONG };
      parts.push(seg);
    }
    return { errno: 0, root: entry.root, rel: parts.join('/') };
  }

  function writeFilestat(ptr, info) {
    const mem = u8();
    mem.fill(0, ptr, ptr + 64);
    dv().setUint8(ptr + 16, info.filetype & 0xff);
    dv().setBigUint64(ptr + 24, 1n, true);
    dv().setBigUint64(ptr + 32, BigInt(info.size || '0'), true);
    const ns = BigInt(Math.max(0, Math.round(Number(info.mtimeMs || 0) * 1e6)));
    dv().setBigUint64(ptr + 40, ns, true);
    dv().setBigUint64(ptr + 48, ns, true);
    dv().setBigUint64(ptr + 56, ns, true);
  }

  const fsSyscalls = {
    fd_prestat_get(fd, ptr) {
      const entry = fds.get(fd);
      if (!entry || entry.kind !== 'dir' || !entry.preopenName) return 8;
      u8().fill(0, ptr, ptr + 8);
      dv().setUint8(ptr, 0); // WASI_PREOPENTYPE_DIR
      dv().setUint32(ptr + 4, entry.preopenName.length, true);
      return 0;
    },
    fd_prestat_dir_name(fd, pathPtr, pathLen) {
      const entry = fds.get(fd);
      if (!entry || !entry.preopenName) return 8;
      const bytes = encoder.encode(entry.preopenName);
      if (pathLen < bytes.length) return ERRNO.INVAL;
      u8().set(bytes, pathPtr);
      return 0;
    },
    path_open(dirfd, _dirflags, pathPtr, pathLen, oflags, rightsBase, _rightsInheriting, fdflags, openedFdPtr) {
      const resolved = resolvePath(dirfd, pathPtr, pathLen);
      if (resolved.errno !== 0) return resolved.errno;
      const rights = typeof rightsBase === 'bigint' ? rightsBase : BigInt(rightsBase || 0);
      const canRead = (rights & 2n) !== 0n;
      const canWrite = (rights & 64n) !== 0n || ((oflags | 0) & 9) !== 0;
      const { res } = fsBridge.rpc({
        op: 'open',
        root: resolved.root,
        rel: resolved.rel,
        oflags: oflags | 0,
        fdflags: fdflags | 0,
        read: canRead,
        write: canWrite,
      });
      if (res.errno !== 0) return res.errno;
      const guestFd = allocGuestFd();
      fds.set(guestFd, {
        kind: res.filetype === 3 ? 'dir' : 'file',
        root: resolved.root,
        rel: resolved.rel,
        remoteFd: res.fd,
        append: ((fdflags | 0) & 1) !== 0,
      });
      dv().setUint32(openedFdPtr, guestFd, true);
      return 0;
    },
    path_create_directory(dirfd, pathPtr, pathLen) {
      const r = resolvePath(dirfd, pathPtr, pathLen);
      if (r.errno !== 0) return r.errno;
      return fsBridge.rpc({ op: 'mkdir', root: r.root, rel: r.rel }).res.errno;
    },
    path_remove_directory(dirfd, pathPtr, pathLen) {
      const r = resolvePath(dirfd, pathPtr, pathLen);
      if (r.errno !== 0) return r.errno;
      return fsBridge.rpc({ op: 'rmdir', root: r.root, rel: r.rel }).res.errno;
    },
    path_unlink_file(dirfd, pathPtr, pathLen) {
      const r = resolvePath(dirfd, pathPtr, pathLen);
      if (r.errno !== 0) return r.errno;
      return fsBridge.rpc({ op: 'unlink', root: r.root, rel: r.rel }).res.errno;
    },
    path_readlink(dirfd, pathPtr, pathLen, _buf, _bufLen, _bufUsedPtr) {
      const r = resolvePath(dirfd, pathPtr, pathLen);
      if (r.errno !== 0) return r.errno;
      const { res } = fsBridge.rpc({ op: 'stat_path', root: r.root, rel: r.rel });
      if (res.errno !== 0) return res.errno;
      return ERRNO.INVAL; // OPFS has no symlinks: existing non-symlink returns EINVAL
    },
    path_rename(oldFd, oldPtr, oldLen, newFd, newPtr, newLen) {
      const ro = resolvePath(oldFd, oldPtr, oldLen);
      if (ro.errno !== 0) return ro.errno;
      const rn = resolvePath(newFd, newPtr, newLen);
      if (rn.errno !== 0) return rn.errno;
      return fsBridge.rpc({
        op: 'rename',
        oldRoot: ro.root,
        oldRel: ro.rel,
        newRoot: rn.root,
        newRel: rn.rel,
      }).res.errno;
    },
    path_filestat_get(dirfd, _flags, pathPtr, pathLen, outPtr) {
      const r = resolvePath(dirfd, pathPtr, pathLen);
      if (r.errno !== 0) return r.errno;
      const { res } = fsBridge.rpc({ op: 'stat_path', root: r.root, rel: r.rel });
      if (res.errno !== 0) return res.errno;
      writeFilestat(outPtr, res);
      return 0;
    },
    fd_filestat_get(fd, ptr) {
      if (fd < 3) return 8;
      const entry = fds.get(fd);
      if (!entry) return 8;
      const { res } = fsBridge.rpc({ op: 'stat_fd', fd: entry.remoteFd });
      if (res.errno !== 0) return res.errno;
      writeFilestat(ptr, res);
      return 0;
    },
    fd_filestat_set_size(fd, size) {
      if (fd < 3) return 8;
      const entry = fds.get(fd);
      if (!entry || entry.kind !== 'file') return 8;
      return fsBridge.rpc({ op: 'truncate', fd: entry.remoteFd, sizeStr: String(size) }).res.errno;
    },
    fd_fdstat_set_size(fd, size) {
      return fsSyscalls.fd_filestat_set_size(fd, size);
    },
    fd_sync(fd) {
      if (fd < 3) return 0;
      const entry = fds.get(fd);
      if (!entry) return 8;
      return fsBridge.rpc({ op: 'sync', fd: entry.remoteFd }).res.errno;
    },
    fd_datasync(fd) {
      return fsSyscalls.fd_sync(fd);
    },
    fd_seek(fd, offset, whence, newOffPtr) {
      if (fd < 3) {
        if (newOffPtr) dv().setBigUint64(newOffPtr, 0n, true);
        return 70; // ESPIPE
      }
      const entry = fds.get(fd);
      if (!entry) return 8;
      const { res } = fsBridge.rpc({ op: 'seek', fd: entry.remoteFd, offsetStr: String(offset), whence });
      if (res.errno !== 0) return res.errno;
      if (newOffPtr) dv().setBigUint64(newOffPtr, BigInt(res.offset || '0'), true);
      return 0;
    },
    fd_tell(fd, offsetPtr) {
      return fsSyscalls.fd_seek(fd, 0n, 1, offsetPtr);
    },
    fd_pread(fd, iovs, iovsLen, offset, nreadPtr) {
      if (fd < 3) return 8;
      const entry = fds.get(fd);
      if (!entry || entry.kind !== 'file') return 8;
      const mem = u8();
      let total = 0;
      const cap = Math.min(fsBridge.dataCapacity(), 256 * 1024);
      for (let i = 0; i < iovsLen; i++) {
        const base = dv().getUint32(iovs + i * 8, true);
        const len = dv().getUint32(iovs + i * 8 + 4, true);
        let offDone = 0;
        while (offDone < len) {
          const want = Math.min(len - offDone, cap);
          const at = BigInt(offset) + BigInt(total);
          const { res, data } = fsBridge.rpc({ op: 'pread', fd: entry.remoteFd, len: want, offsetStr: String(at) });
          if (res.errno !== 0) {
            if (nreadPtr) dv().setUint32(nreadPtr, total, true);
            return res.errno;
          }
          if (res.n > 0) {
            mem.set(data.subarray(0, res.n), base + offDone);
            offDone += res.n;
            total += res.n;
          }
          if (res.n < want) break;
        }
      }
      if (nreadPtr) dv().setUint32(nreadPtr, total, true);
      return 0;
    },
    fd_pwrite(fd, iovs, iovsLen, offset, nwrittenPtr) {
      if (fd < 3) return 8;
      const entry = fds.get(fd);
      if (!entry || entry.kind !== 'file') return 8;
      const mem = u8();
      let total = 0;
      const cap = Math.min(fsBridge.dataCapacity(), 256 * 1024);
      for (let i = 0; i < iovsLen; i++) {
        const base = dv().getUint32(iovs + i * 8, true);
        const len = dv().getUint32(iovs + i * 8 + 4, true);
        let offDone = 0;
        while (offDone < len) {
          const want = Math.min(len - offDone, cap);
          const at = BigInt(offset) + BigInt(total);
          const slice = mem.slice(base + offDone, base + offDone + want);
          const { res } = fsBridge.rpc({ op: 'pwrite', fd: entry.remoteFd, len: want, offsetStr: String(at) }, slice);
          if (res.errno !== 0) {
            if (nwrittenPtr) dv().setUint32(nwrittenPtr, total, true);
            return res.errno;
          }
          offDone += res.n || 0;
          total += res.n || 0;
          if ((res.n || 0) < want) break;
        }
      }
      if (nwrittenPtr) dv().setUint32(nwrittenPtr, total, true);
      return 0;
    },
    fd_readdir(fd, buf, bufLen, cookie, bufUsedPtr) {
      const entry = fds.get(fd);
      if (!entry || entry.kind !== 'dir') return 8;
      if (cookie === 0n || !entry.dirCache) {
        const { res } = fsBridge.rpc({ op: 'readdir', fd: entry.remoteFd });
        if (res.errno !== 0) return res.errno;
        entry.dirCache = [{ name: '.', type: 3 }, { name: '..', type: 3 }, ...(res.entries || [])];
      }
      const all = entry.dirCache;
      const mem = u8();
      let written = 0;
      const startIdx = Number(cookie);
      for (let i = startIdx; i < all.length; i++) {
        if (written >= bufLen) break;
        const e = all[i];
        const nameBytes = encoder.encode(e.name);
        const recLen = 24 + nameBytes.length;
        const room = bufLen - written;
        const hdrLen = Math.min(24, room);
        const memOff = buf + written;
        mem.fill(0, memOff, memOff + hdrLen);
        if (hdrLen >= 8) dv().setBigUint64(memOff, BigInt(i + 1), true);
        if (hdrLen >= 16) dv().setBigUint64(memOff + 8, BigInt(i + 1), true);
        if (hdrLen >= 20) dv().setUint32(memOff + 16, nameBytes.length, true);
        if (hdrLen >= 21) dv().setUint8(memOff + 20, e.type);
        const nameRoom = Math.max(0, room - 24);
        const nameWrite = Math.min(nameBytes.length, nameRoom);
        if (nameWrite > 0) mem.set(nameBytes.subarray(0, nameWrite), buf + written + 24);
        written += Math.min(recLen, room);
      }
      if (bufUsedPtr) dv().setUint32(bufUsedPtr, written, true);
      return 0;
    },
  };

  const fsFdWrite = (fd, iovs, iovsLen, nwrittenPtr) => {
    const entry = fds.get(fd);
    if (!entry) return ERRNO.BADF;
    if (entry.kind === 'dir') return ERRNO.ISDIR;
    const cap = Math.min(fsBridge.dataCapacity(), 256 * 1024);
    let total = 0;
    for (let i = 0; i < iovsLen; i++) {
      const base = dv().getUint32(iovs + i * 8, true);
      const len = dv().getUint32(iovs + i * 8 + 4, true);
      let offDone = 0;
      while (offDone < len) {
        const want = Math.min(len - offDone, cap);
        const slice = u8().slice(base + offDone, base + offDone + want);
        const { res } = fsBridge.rpc({ op: 'write', fd: entry.remoteFd, len: want }, slice);
        if (res.errno !== 0) {
          if (nwrittenPtr) dv().setUint32(nwrittenPtr, total, true);
          return res.errno;
        }
        const wrote = res.n || 0;
        offDone += wrote;
        total += wrote;
        if (wrote < want) break;
      }
      if (offDone < len) break;
    }
    if (nwrittenPtr) dv().setUint32(nwrittenPtr, total, true);
    return 0;
  };

  const fsFdRead = (fd, iovs, iovsLen, nreadPtr) => {
    const entry = fds.get(fd);
    if (!entry) return ERRNO.BADF;
    if (entry.kind === 'dir') return ERRNO.ISDIR;
    const mem = u8();
    const cap = Math.min(fsBridge.dataCapacity(), 256 * 1024);
    let total = 0;
    for (let i = 0; i < iovsLen; i++) {
      const base = dv().getUint32(iovs + i * 8, true);
      const len = dv().getUint32(iovs + i * 8 + 4, true);
      let offDone = 0;
      while (offDone < len) {
        const want = Math.min(len - offDone, cap);
        const { res, data } = fsBridge.rpc({ op: 'read', fd: entry.remoteFd, len: want });
        if (res.errno !== 0) {
          if (nreadPtr) dv().setUint32(nreadPtr, total, true);
          return res.errno;
        }
        if (res.n > 0) {
          mem.set(data.subarray(0, res.n), base + offDone);
          offDone += res.n;
          total += res.n;
        }
        if ((res.n || 0) < want) break;
      }
      if (offDone < len) break;
    }
    if (nreadPtr) dv().setUint32(nreadPtr, total, true);
    return 0;
  };

  const fsClose = (fd) => {
    if (fd < 3) return 0;
    const entry = fds.get(fd);
    if (!entry) return 0;
    const { res } = fsBridge.rpc({ op: 'close', fd: entry.remoteFd });
    fds.delete(fd);
    return res.errno || 0;
  };

  const baseImports = {
    args_sizes_get(countPtr, sizePtr) {
      return writeStringArray(args, countPtr, sizePtr, null, null);
    },
    args_get(ptrsPtr, bufPtr) {
      return writeStringArray(args, null, null, ptrsPtr, bufPtr);
    },
    environ_sizes_get(countPtr, sizePtr) {
      return writeStringArray(envPairs, countPtr, sizePtr, null, null);
    },
    environ_get(ptrsPtr, bufPtr) {
      return writeStringArray(envPairs, null, null, ptrsPtr, bufPtr);
    },
    clock_time_get(clockId, _precision, outPtr) {
      const ns = clockId === 1
        ? Math.floor(performance.now() * 1e6)
        : Date.now() * 1e6;
      dv().setBigUint64(outPtr, BigInt(ns), true);
      return 0;
    },
    fd_write(fd, iovs, iovsLen, nwrittenPtr) {
      if (fsBridge && fd >= 3) return fsFdWrite(fd, iovs, iovsLen, nwrittenPtr);
      const mem = u8();
      const chunks = [];
      let total = 0;
      for (let i = 0; i < iovsLen; i++) {
        const base = dv().getUint32(iovs + i * 8, true);
        const len = dv().getUint32(iovs + i * 8 + 4, true);
        if (len > 0) {
          const slice = mem.subarray(base, base + len).slice();
          chunks.push(slice);
          total += len;
        }
      }
      if (fd === 1) {
        for (const c of chunks) onStdout(c);
      } else if (fd === 2 || fd === 0) {
        for (const c of chunks) onStderr(c);
      }
      if (nwrittenPtr) dv().setUint32(nwrittenPtr, total, true);
      return 0;
    },
    fd_read(fd, iovs, iovsLen, nreadPtr) {
      if (fsBridge && fd >= 3) return fsFdRead(fd, iovs, iovsLen, nreadPtr);
      if (fd !== 0) return 8;
      const mem = u8();
      let read = 0;
      for (let i = 0; i < iovsLen; i++) {
        const base = dv().getUint32(iovs + i * 8, true);
        const len = dv().getUint32(iovs + i * 8 + 4, true);
        const n = Math.min(len, stdinBuf.length - stdinOff);
        if (n > 0) {
          mem.set(stdinBuf.subarray(stdinOff, stdinOff + n), base);
          stdinOff += n;
          read += n;
        }
      }
      if (nreadPtr) dv().setUint32(nreadPtr, read, true);
      return 0;
    },
    fd_close(fd) {
      if (fsBridge && fd >= 3) return fsClose(fd);
      return 0;
    },
    fd_fdstat_get(fd, ptr) {
      const mem = u8();
      mem.fill(0, ptr, ptr + 24);
      dv().setUint8(ptr, fd < 3 ? 4 : 2);
      dv().setUint16(ptr + 2, 0, true);
      dv().setBigUint64(ptr + 8, 0x00000000ffffffffn, true);
      dv().setBigUint64(ptr + 16, 0x00000000ffffffffn, true);
      if (fsBridge && fd >= 3) {
        const entry = fds.get(fd);
        if (!entry) return 8;
        dv().setUint8(ptr, entry.kind === 'dir' ? 3 : 4);
        dv().setUint16(ptr + 2, entry.append ? 1 : 0, true);
        dv().setBigUint64(ptr + 8, 0xffffffffffffffffn, true);
        dv().setBigUint64(ptr + 16, 0xffffffffffffffffn, true);
      }
      return 0;
    },
    fd_fdstat_set_flags(fd, _flags) {
      return fd < 3 ? 0 : 8;
    },
    fd_filestat_set_size(_fd, _size) {
      return 8;
    },
    fd_filestat_get(fd, ptr) {
      if (fd >= 3) return 8;
      const mem = u8();
      mem.fill(0, ptr, ptr + 64);
      dv().setUint8(ptr + 16, 4);
      return 0;
    },
    fd_prestat_get(_fd, _ptr) {
      return 8;
    },
    fd_prestat_dir_name(_fd, _ptr, _len) {
      return 8;
    },
    fd_pread(_fd, _iovs, _n, _off, _nread) {
      return 8;
    },
    fd_readdir(_fd, _buf, _len, _cookie, _nbuf) {
      return 8;
    },
    fd_seek(_fd, _off, _whence, newOffPtr) {
      if (newOffPtr) dv().setBigUint64(newOffPtr, 0n, true);
      return 70;
    },
    fd_renumber(_from, _to) {
      return 0;
    },
    fd_sync(fd) {
      return fd < 3 ? 0 : 0;
    },
    path_create_directory() {
      return 44;
    },
    path_filestat_get() {
      return 44;
    },
    path_open() {
      return 44;
    },
    path_rename() {
      return 44;
    },
    path_unlink_file() {
      return 44;
    },
    poll_oneoff(inPtr, outPtr, nsubs, neventsPtr) {
      const mem = u8();
      let count = 0;
      for (let i = 0; i < nsubs; i++) {
        const sub = inPtr + i * 48;
        const type = dv().getUint8(sub + 8);
        const userdata = dv().getBigUint64(sub, true);
        if (type === 0) {
          const ev = outPtr + count * 32;
          mem.fill(0, ev, ev + 32);
          dv().setBigUint64(ev, userdata, true);
          dv().setUint16(ev + 8, 0, true);
          dv().setUint8(ev + 10, type);
          count++;
        }
      }
      if (neventsPtr) dv().setUint32(neventsPtr, count, true);
      return 0;
    },
    proc_exit(code) {
      throw new WasiExit(code);
    },
    sched_yield() {
      return 0;
    },
    random_get(ptr, len) {
      crypto.getRandomValues(new Uint8Array(memory.buffer, ptr, len));
      return 0;
    },
    sock_shutdown(_fd, _how) {
      return 0;
    },
  };


const ALL_WASI_P1_NAMES = [
  'args_get','args_sizes_get','environ_get','environ_sizes_get','clock_res_get','clock_time_get',
  'fd_advise','fd_allocate','fd_close','fd_datasync','fd_fdstat_get','fd_fdstat_set_flags',
  'fd_fdstat_set_rights','fd_filestat_get','fd_filestat_set_size','fd_filestat_set_times',
  'fd_pread','fd_prestat_dir_name','fd_prestat_get','fd_pwrite','fd_read','fd_readdir',
  'fd_renumber','fd_seek','fd_sync','fd_tell','fd_write','path_create_directory',
  'path_filestat_get','path_filestat_set_times','path_link','path_open','path_readlink',
  'path_remove_directory','path_rename','path_symlink','path_unlink_file','poll_oneoff',
  'proc_exit','proc_raise','sched_yield','random_get','sock_accept','sock_recv','sock_send',
  'sock_shutdown',
];

const imports = fsBridge
  ? Object.assign(baseImports, fsSyscalls)
  : baseImports;
for (const name of ALL_WASI_P1_NAMES) {
  if (typeof imports[name] !== 'function') imports[name] = () => ERRNO.NOSYS;
}


  return {
    setMemory(m) {
      memory = m;
    },
    initialize(instance) {
      if (instance?.exports?.memory) memory = instance.exports.memory;
      if (typeof instance?.exports?._initialize === 'function') {
        instance.exports._initialize();
      }
    },
    resetStdin(newStdin) {
      stdinBuf = newStdin;
      stdinOff = 0;
    },
    imports,
  };
}
