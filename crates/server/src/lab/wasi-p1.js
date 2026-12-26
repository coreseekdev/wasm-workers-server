// Minimal WASI Preview1 host for browser Web Workers (guest workers and Valkey reactor).
// Provides WASI environment variables, args, stdio capture, clocks and randomness
// without any Node.js dependencies.

export class WasiExit extends Error {
  constructor(code) {
    super(`WASI exit ${code}`);
    this.code = code;
  }
}

export function createWasiP1(opts = {}) {
  let memory = null;
  const args = opts.args || ['worker.wasm'];
  const envObj = opts.env || {};
  const envPairs = Object.entries(envObj).map(([k, v]) => `${k}=${v}`);
  const encoder = new TextEncoder();

  let stdinBuf = opts.stdin instanceof Uint8Array ? opts.stdin : new Uint8Array(0);
  let stdinOff = 0;
  const onStdout = opts.onStdout || (() => {});
  const onStderr = opts.onStderr || (() => {});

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
    imports: {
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
        return fd < 3 ? 0 : 0;
      },
      fd_fdstat_get(fd, ptr) {
        const mem = u8();
        mem.fill(0, ptr, ptr + 24);
        dv().setUint8(ptr, fd < 3 ? 4 : 2);
        dv().setUint16(ptr + 2, 0, true);
        dv().setBigUint64(ptr + 8, 0x00000000ffffffffn, true);
        dv().setBigUint64(ptr + 16, 0x00000000ffffffffn, true);
        return 0;
      },
      fd_fdstat_set_flags(fd, _flags) {
        return fd < 3 ? 0 : 8;
      },
      fd_fdstat_set_size(_fd, _size) {
        return 8;
      },
      fd_filestat_get(fd, ptr) {
        if (fd >= 3) return 8;
        const mem = u8();
        mem.fill(0, ptr, ptr + 64);
        dv().setUint8(ptr + 16, 4);
        return 0;
      },
      fd_filestat_set_size(_fd, _size) {
        return 8;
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
    },
  };
}
