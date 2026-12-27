// Dedicated OPFS filesystem worker for browser WASI Preview1 guests.
// Owns OPFS directory handles and FileSystemSyncAccessHandle instances and serves
// synchronous guest WASI syscalls via a single-slot SAB mailbox + MessageChannel.

const E = {
  SUCCESS: 0,
  ACCES: 2,
  BADF: 8,
  EXIST: 20,
  INVAL: 28,
  ISDIR: 31,
  NOENT: 44,
  NOTDIR: 54,
  NOTEMPTY: 55,
  NOTSUP: 58,
  NAMETOOLONG: 37,
  IO: 29,
  BUSY: 10,
};

let ctrl = null;
let metaU8 = null;
let dataU8 = null;
let fsPort = null;

let dataRoot = null;
let tmpBase = null;
let currentTmpRoot = null;
let currentRunKey = 'run-default';

const fds = new Map();
let nextRemoteFd = 100;
const openFiles = new Map();
let initPromise = null;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function rootHandle(root) {
  if (root === 'data') return dataRoot;
  if (root === 'tmp') return currentTmpRoot;
  return null;
}

function validateRel(rel) {
  if (rel === '' || rel === undefined || rel === null) return { ok: true, parts: [] };
  if (typeof rel !== 'string' || rel.includes('\0') || rel.startsWith('/')) return { ok: false };
  const parts = rel.split('/');
  for (const p of parts) {
    if (!p || p === '.' || p === '..' || p.length > 255) return { ok: false };
  }
  return { ok: true, parts };
}

async function walkDir(rootHandleObj, parts) {
  let cur = rootHandleObj;
  for (const part of parts) {
    cur = await cur.getDirectoryHandle(part, { create: false });
  }
  return cur;
}

async function statPath(rootName, rel) {
  const rh = rootHandle(rootName);
  if (!rh) return { errno: E.BADF };
  const v = validateRel(rel);
  if (!v.ok) return { errno: E.INVAL };
  if (v.parts.length === 0) {
    return { errno: 0, filetype: 3, size: '0', mtimeMs: 0 };
  }
  try {
    const dirH = await walkDir(rh, v.parts);
    return { errno: 0, filetype: 3, size: '0', mtimeMs: 0, dirHandle: dirH, isDir: true };
  } catch (e) {
    if (e?.name !== 'TypeMismatchError' && e?.name !== 'NotFoundError') {
      // fallthrough to file check below
    }
  }
  try {
    const parent = await walkDir(rh, v.parts.slice(0, -1));
    const fh = await parent.getFileHandle(v.parts[v.parts.length - 1], { create: false });
    const f = await fh.getFile();
    return { errno: 0, filetype: 4, size: String(f.size), mtimeMs: f.lastModified || 0, fileHandle: fh, parentHandle: parent, isDir: false };
  } catch (e) {
    return { errno: errnoFromError(e) };
  }
}

async function resolveDirOrFile(rootName, rel) {
  return statPath(rootName, rel);
}

function errnoFromError(e) {
  const name = e?.name || '';
  if (name === 'NotFoundError') return E.NOENT;
  if (name === 'TypeMismatchError') return E.NOTDIR;
  if (name === 'NotAllowedError' || name === 'SecurityError') return E.ACCES;
  if (name === 'InvalidStateError') return E.BUSY;
  return E.IO;
}

async function acquireSync(fileHandle, key) {
  const existing = openFiles.get(key);
  if (existing) {
    existing.refs += 1;
    return existing.handle;
  }
  const handle = await fileHandle.createSyncAccessHandle();
  openFiles.set(key, { handle, refs: 1 });
  return handle;
}

function releaseSyncKey(key, forceClose = false) {
  const rec = openFiles.get(key);
  if (!rec) return;
  rec.refs -= 1;
  if (rec.refs <= 0 || forceClose) {
    try { rec.handle.close(); } catch {}
    openFiles.delete(key);
  }
}

function registerFd(entry) {
  const id = nextRemoteFd++;
  fds.set(id, entry);
  return id;
}

async function handleOp(m) {
  const op = m.op;
  if (op === 'set_run') {
    const safe = String(m.runKey || 'default').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32);
    currentTmpRootNameCached = `run-${Date.now()}-${safe}`;
    currentTmpRoot = await tmpBase.getDirectoryHandle(currentTmpRootNameCached, { create: true });
    const keepTmpName = currentTmpRootNameCached;
    setTimeout(() => {
      (async () => {
        try {
          const names = [];
          for await (const name of tmpBase.keys()) {
            if (name.startsWith('run-')) names.push(name);
          }
          names.sort();
          const keep = new Set(names.slice(-10).concat([keepTmpName]));
          for (const name of names) {
            if (!keep.has(name)) {
              try { await tmpBase.removeEntry(name, { recursive: true }); } catch {}
            }
          }
        } catch {}
      })();
    }, 50);
    return { errno: 0 };
  }

  if (op === 'open') {
    const rh = rootHandle(m.root);
    if (!rh) return { errno: E.BADF };
    const v = validateRel(m.rel);
    if (!v.ok) return { errno: E.INVAL };
    const oflags = m.oflags | 0;
    const fdflags = m.fdflags | 0;
    const wantDir = (oflags & 2) !== 0 || v.parts.length === 0;
    const write = !!m.write;

    if (wantDir) {
      if (v.parts.length === 0) {
        const fd = registerFd({ kind: 'dir', root: m.root, rel: '', dirHandle: rh, mtime: 0 });
        return { errno: 0, fd, filetype: 3, size: '0', mtimeMs: 0 };
      }
      try {
        const dirH = await walkDir(rh, v.parts);
        const fd = registerFd({ kind: 'dir', root: m.root, rel: v.parts.join('/'), dirHandle: dirH, mtime: 0 });
        return { errno: 0, fd, filetype: 3, size: '0', mtimeMs: 0 };
      } catch (e) {
        // Could be a regular file when caller did not set O_DIRECTORY.
        if (e?.name === 'TypeMismatchError' && (m.oflags & 2) === 0) {
          // fall through to file open below
        } else if (e?.name === 'TypeMismatchError') {
          return { errno: E.NOTDIR };
        } else {
          return { errno: errnoFromError(e) };
        }
      }
    }

    const parentParts = v.parts.slice(0, -1);
    const name = v.parts[v.parts.length - 1];
    if (name.length > 255) return { errno: E.NAMETOOLONG };
    let parent;
    try {
      parent = await walkDir(rh, parentParts);
    } catch (e) {
      return { errno: e?.name === 'TypeMismatchError' ? E.NOTDIR : errnoFromError(e) };
    }

    // Check whether target is a directory.
    try {
      const dirH = await parent.getDirectoryHandle(name, { create: false });
      if (write || (oflags & 8)) return { errno: E.ISDIR };
      const relFull = v.parts.join('/');
      const fd = registerFd({ kind: 'dir', root: m.root, rel: relFull, dirHandle: dirH, mtime: 0 });
      return { errno: 0, fd, filetype: 3, size: '0', mtimeMs: 0 };
    } catch (e) {
      if (e?.name !== 'TypeMismatchError' && e?.name !== 'NotFoundError') {
        // NotFoundError here means not a dir -> regular file path below.
      }
    }

    let fileHandle = null;
    try {
      fileHandle = await parent.getFileHandle(name, { create: false });
    } catch (e) {
      if (e?.name === 'NotFoundError') {
        if (!(oflags & 1)) return { errno: E.NOENT };
      } else {
        return { errno: errnoFromError(e) };
      }
    }
    if (fileHandle && (oflags & 4)) {
      return { errno: E.EXIST };
    }
    if (!fileHandle) {
      try {
        fileHandle = await parent.getFileHandle(name, { create: true });
      } catch (e) {
        return { errno: errnoFromError(e) };
      }
    }
    const relFull = v.parts.join('/');
    const key = `${m.root}:${relFull}`;
    let syncH;
    try {
      syncH = await acquireSync(fileHandle, key);
      if ((oflags & 8) && write) {
        syncH.truncate(0);
      }
    } catch (e) {
      return { errno: errnoFromError(e) };
    }
    const size = Number(syncH.getSize());
    let mtimeMs = Date.now();
    try {
      const f = await fileHandle.getFile();
      mtimeMs = f.lastModified || mtimeMs;
    } catch {}
    const fd = registerFd({
      kind: 'file',
      root: m.root,
      rel: relFull,
      key,
      handle: syncH,
      offset: (fdflags & 1) ? size : 0,
      append: (fdflags & 1) !== 0,
      readable: m.read !== false,
      writable: write,
      mtimeMs,
    });
    return { errno: 0, fd, filetype: 4, size: String(size), mtimeMs };
  }

  if (op === 'mkdir') {
    const rh = rootHandle(m.root);
    const v = validateRel(m.rel);
    if (!rh || !v.ok || v.parts.length === 0) return { errno: v.parts.length === 0 ? E.EXIST : E.INVAL };
    let parent;
    try {
      parent = await walkDir(rh, v.parts.slice(0, -1));
    } catch (e) {
      return { errno: e?.name === 'TypeMismatchError' ? E.NOTDIR : errnoFromError(e) };
    }
    const name = v.parts[v.parts.length - 1];
    // If either file or dir exists with that name -> EEXIST.
    try {
      await parent.getDirectoryHandle(name, { create: false });
      return { errno: E.EXIST };
    } catch (e) {
      if (e?.name === 'TypeMismatchError') return { errno: E.EXIST };
    }
    try {
      await parent.getFileHandle(name, { create: false });
      return { errno: E.EXIST };
    } catch (e) {
      if (e?.name !== 'NotFoundError') return { errno: errnoFromError(e) };
    }
    try {
      await parent.getDirectoryHandle(name, { create: true });
      return { errno: 0 };
    } catch (e) {
      return { errno: errnoFromError(e) };
    }
  }

  if (op === 'rmdir' || op === 'unlink') {
    const rh = rootHandle(m.root);
    const v = validateRel(m.rel);
    if (!rh || !v.ok || v.parts.length === 0) return { errno: E.BUSY };
    let parent;
    try {
      parent = await walkDir(rh, v.parts.slice(0, -1));
    } catch (e) {
      return { errno: errnoFromError(e) };
    }
    const name = v.parts[v.parts.length - 1];
    try {
      await parent.removeEntry(name);
      // Release any cached handle for this path after removal.
      releaseSyncKey(`${m.root}:${v.parts.join('/')}`, true);
      return { errno: 0 };
    } catch (e) {
      if (e?.name === 'NotFoundError') return { errno: E.NOENT };
      if (op === 'rmdir' || e?.name === 'InvalidModificationError') {
        // Non-empty dir on rmdir or trying to unlink a directory.
        if (op === 'rmdir') {
          try {
            const dirH = await parent.getDirectoryHandle(name, { create: false });
            for await (const _ of dirH.keys()) {
              return { errno: E.NOTEMPTY };
            }
            return { errno: errnoFromError(e) };
          } catch (inner) {
            return { errno: errnoFromError(inner) };
          }
        }
        return { errno: E.ISDIR };
      }
      return { errno: errnoFromError(e) };
    }
  }

  if (op === 'stat_path') {
    const r = await resolveDirOrFile(m.root, m.rel);
    if (r.errno !== 0) return r;
    return { errno: 0, filetype: r.filetype, size: r.size, mtimeMs: r.mtimeMs };
  }

  if (op === 'rename') {
    const oldRh = rootHandle(m.oldRoot);
    const newRh = rootHandle(m.newRoot);
    const ov = validateRel(m.oldRel);
    const nv = validateRel(m.newRel);
    if (!oldRh || !newRh || !ov.ok || !nv.ok || ov.parts.length === 0 || nv.parts.length === 0) {
      return { errno: E.INVAL };
    }
    if (m.oldRoot === m.newRoot && m.oldRel === m.newRel) return { errno: 0 };
    let oldParent, newParent;
    try {
      oldParent = await walkDir(oldRh, ov.parts.slice(0, -1));
      newParent = await walkDir(newRh, nv.parts.slice(0, -1));
    } catch (e) {
      return { errno: errnoFromError(e) };
    }
    const oldName = ov.parts[ov.parts.length - 1];
    const newName = nv.parts[nv.parts.length - 1];
    let srcFileHandle = null;
    let srcDirHandle = null;
    try {
      srcFileHandle = await oldParent.getFileHandle(oldName, { create: false });
    } catch (e) {
      if (e?.name !== 'TypeMismatchError' && e?.name !== 'NotFoundError') return { errno: errnoFromError(e) };
    }
    if (!srcFileHandle) {
      try {
        srcDirHandle = await oldParent.getDirectoryHandle(oldName, { create: false });
      } catch (e) {
        return { errno: e?.name === 'TypeMismatchError' ? E.NOTDIR : errnoFromError(e) };
      }
    }

    // Close cached handles on source and destination before move/replace.
    releaseSyncKey(`${m.oldRoot}:${ov.parts.join('/')}`, true);
    releaseSyncKey(`${m.newRoot}:${nv.parts.join('/')}`, true);

    const srcHandle = srcFileHandle || srcDirHandle;
    if (typeof srcHandle.move === 'function') {
      try {
        await srcHandle.move(newParent, newName);
        return { errno: 0 };
      } catch {}
    }
    if (srcDirHandle) {
      return { errno: E.NOTSUP };
    }
    // Streaming file copy fallback + remove source (never loads whole file in memory).
    try {
      try { await newParent.removeEntry(newName); } catch (e) { if (e?.name !== 'NotFoundError') return { errno: errnoFromError(e) }; }
      const dstHandle = await newParent.getFileHandle(newName, { create: true });
      const dstSync = await dstHandle.createSyncAccessHandle();
      try {
        const srcFile = await srcFileHandle.getFile();
        const total = srcFile.size;
        const CHUNK = 1024 * 1024;
        for (let pos = 0; pos < total; pos += CHUNK) {
          const slice = srcFile.slice(pos, Math.min(total, pos + CHUNK));
          const buf = new Uint8Array(await slice.arrayBuffer());
          dstSync.write(buf, { at: pos });
        }
        dstSync.flush();
      } finally {
        try { dstSync.close(); } catch {}
      }
      await oldParent.removeEntry(oldName);
      return { errno: 0 };
    } catch (e) {
      return { errno: errnoFromError(e) };
    }
  }

  const entry = fds.get(m.fd);
  if (op === 'close') {
    if (!entry) return { errno: E.BADF };
    fds.delete(m.fd);
    if (entry.kind === 'file') {
      releaseSyncKey(entry.key);
    }
    return { errno: 0 };
  }

  if (!entry) return { errno: E.BADF };

  if (op === 'read' || op === 'pread') {
    if (entry.kind !== 'file') return { errno: E.ISDIR };
    if (!entry.readable) return { errno: E.ACCES };
    const maxLen = Math.min(m.len | 0, dataU8.length);
    if (maxLen <= 0) return { errno: 0, n: 0 };
    const at = op === 'pread' ? Number(BigInt(m.offsetStr)) : entry.offset;
    const tmp = new Uint8Array(maxLen);
    let got = 0;
    try {
      got = entry.handle.read(tmp, { at }) || 0;
    } catch (e) {
      return { errno: errnoFromError(e) };
    }
    if (got > 0) {
      dataU8.set(tmp.subarray(0, got), 0);
      if (op === 'read') entry.offset += got;
    }
    return { errno: 0, n: got };
  }

  if (op === 'write' || op === 'pwrite') {
    if (entry.kind !== 'file') return { errno: E.ISDIR };
    if (!entry.writable) return { errno: E.ACCES };
    const len = Math.max(0, Math.min(m.len | 0, dataU8.length));
    if (len === 0) return { errno: 0, n: 0 };
    const bytes = dataU8.slice(0, len);
    const at = op === 'pwrite'
      ? Number(BigInt(m.offsetStr))
      : entry.append ? Number(entry.handle.getSize()) : entry.offset;
    try {
      const wrote = entry.handle.write(bytes, { at }) || 0;
      if (op === 'write') {
        entry.offset = Math.max(entry.offset, at + wrote);
      }
      entry.mtimeMs = Date.now();
      return { errno: 0, n: wrote };
    } catch (e) {
      return { errno: errnoFromError(e) };
    }
  }

  if (op === 'seek') {
    if (entry.kind !== 'file') return { errno: 70 }; // ESPIPE
    const off = BigInt(m.offsetStr || '0');
    let next;
    if ((m.whence | 0) === 0) next = off;
    else if ((m.whence | 0) === 1) next = BigInt(entry.offset) + off;
    else next = entry.handle.getSize() + off;
    if (next < 0n || next > BigInt(Number.MAX_SAFE_INTEGER)) return { errno: E.INVAL };
    entry.offset = Number(next);
    return { errno: 0, offset: String(entry.offset) };
  }

  if (op === 'truncate') {
    if (entry.kind !== 'file') return { errno: E.BADF };
    if (!entry.writable) return { errno: E.ACCES };
    try {
      entry.handle.truncate(BigInt(m.sizeStr || '0'));
      entry.mtimeMs = Date.now();
      return { errno: 0 };
    } catch (e) {
      return { errno: errnoFromError(e) };
    }
  }

  if (op === 'sync') {
    if (entry.kind !== 'file') return { errno: 0 };
    try {
      entry.handle.flush();
      return { errno: 0 };
    } catch (e) {
      return { errno: errnoFromError(e) };
    }
  }

  if (op === 'stat_fd') {
    if (entry.kind === 'dir') return { errno: 0, filetype: 3, size: '0', mtimeMs: entry.mtime || 0 };
    return { errno: 0, filetype: 4, size: String(entry.handle.getSize()), mtimeMs: entry.mtimeMs || Date.now() };
  }

  if (op === 'readdir') {
    if (entry.kind !== 'dir') return { errno: E.NOTDIR };
    const list = [];
    for await (const [name, handle] of entry.dirHandle.entries()) {
      list.push({ name, type: handle.kind === 'directory' ? 3 : 4 });
      if (list.length >= 20000) break;
    }
    list.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    return { errno: 0, entries: list };
  }

  return { errno: E.INVAL };
}

let currentTmpRootNameCached = 'run-default';

async function handleRpcMessage() {
  const reqLen = Atomics.load(ctrl, 3);
  let req = {};
  try {
    req = JSON.parse(decoder.decode(metaU8.slice(0, reqLen)));
  } catch {
    req = { op: '' };
  }
  let res;
  try {
    res = await handleOp(req);
  } catch (e) {
    res = { errno: errnoFromError(e), message: String(e?.message || e) };
  }
  const out = encoder.encode(JSON.stringify(res));
  if (out.length > metaU8.length) {
    const errOut = encoder.encode(JSON.stringify({ errno: E.INVAL }));
    metaU8.set(errOut, 0);
    Atomics.store(ctrl, 1, errOut.length);
  } else {
    metaU8.set(out, 0);
    Atomics.store(ctrl, 1, out.length);
  }
  Atomics.store(ctrl, 0, 1);
  Atomics.notify(ctrl, 0);
}

self.onmessage = (ev) => {
  const m = ev.data || {};
  if (m.type === 'init') {
    if (initPromise) return;
    initPromise = (async () => {
      ctrl = new Int32Array(m.ctrlBuf);
      metaU8 = new Uint8Array(m.metaBuf);
      dataU8 = new Uint8Array(m.dataBuf);
      fsPort = m.port;
      const opfsRoot = await navigator.storage.getDirectory();
      const fsDir = await opfsRoot.getDirectoryHandle('wws-fs', { create: true });
      dataRoot = await fsDir.getDirectoryHandle('data', { create: true });
      tmpBase = await fsDir.getDirectoryHandle('tmp', { create: true });
      currentTmpRootNameCached = 'run-default';
      currentTmpRoot = await tmpBase.getDirectoryHandle('run-default', { create: true });
      fsPort.onmessage = () => {
        handleRpcMessage();
      };
      fsPort.start();
      self.postMessage({ type: 'fs_ready', ok: true });
    })();
    initPromise.catch((e) => {
      self.postMessage({ type: 'fs_ready', ok: false, error: String(e?.message || e) });
    });
  }
};
