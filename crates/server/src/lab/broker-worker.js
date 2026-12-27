import { createWasiP1 } from '/_lab/wasi-p1.js';
import { PGlite } from '/_lab/pglite/index.js';

// Holds at most one PGlite instance and one Valkey reactor inside a dedicated Web Worker.
// Also serves guest `wws_db` requests over a single-slot SharedArrayBuffer mailbox.

const HOST_FD_BASE = 4096;
const AE_READABLE = 1;
const AE_WRITABLE = 2;
const DEFAULT_OP_TIMEOUT_MS = 10000;
const MAX_OP_TIMEOUT_MS = 60000;
const MAX_SESSIONS = 32;

let pg = null;
let pgStorageMode = 'memory';
const PG_OPFS_DIR = 'opfs-ahp://wws-lab-pg';
let serviceKinds = {};

let vk = null;
let vkTimer = null;
let vkStepScheduled = false;
let vkClosed = false;
let vkLogs = [];
let vkNextFd = HOST_FD_BASE;
const vkSocks = new Map();
const vkListeners = new Map();
const vkClientOut = new Map();

const sessions = new Map();
let nextSessionId = 1;

const bridgePorts = new Set();
const httpSessions = new Map();
let nextHttpSession = 1;

function pushLog(line) {
  vkLogs.push(line);
  if (vkLogs.length > 200) vkLogs.shift();
}

function concatChunks(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function vkPump() {
  if (!vk || vkClosed) return;
  for (let i = 0; i < 500; i++) {
    if (vk.exports.rk_step() === 0) break;
  }
}

function vkScheduleStep() {
  if (vkStepScheduled || vkClosed) return;
  vkStepScheduled = true;
  queueMicrotask(() => {
    vkStepScheduled = false;
    try {
      vkPump();
    } catch (e) {
      pushLog(`valkey step error: ${e?.message || e}`);
    }
  });
}

function vkOpenClient() {
  const first = vkListeners.values().next().value;
  if (!first) throw new Error('Valkey listener is not running');
  const cfd = vkNextFd++;
  vkSocks.set(cfd, { chunks: [], off: 0, eof: false, backpressured: false });
  vkClientOut.set(cfd, []);
  first.pending.push(cfd);
  vkScheduleStep();
  vkPump();
  return cfd;
}

function vkCloseClient(serverFd) {
  const s = vkSocks.get(serverFd);
  if (s) s.eof = true;
  vkPump();
  setTimeout(() => {
    vkSocks.delete(serverFd);
    vkClientOut.delete(serverFd);
  }, 100);
}

function respEncode(args) {
  const enc = new TextEncoder();
  const chunks = [enc.encode(`*${args.length}\r\n`)];
  for (const a of args) {
    const b = typeof a === 'string' ? enc.encode(a) : new Uint8Array(a);
    chunks.push(enc.encode(`$${b.length}\r\n`), b, enc.encode('\r\n'));
  }
  return concatChunks(chunks);
}

function base64Encode(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64Decode(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function startValkey() {
  if (vk) return;
  const resp = await fetch('/_lab/valkey.wasm');
  if (!resp.ok) throw new Error('failed to fetch valkey.wasm');
  const bytes = await resp.arrayBuffer();
  const mod = await WebAssembly.compile(bytes);

  const host = {
    socket: () => vkNextFd++,
    listen: (fd, port) => {
      vkListeners.set(fd, { port, pending: [] });
      return 0;
    },
    accept: (lfd) => {
      const l = vkListeners.get(lfd);
      return l && l.pending.length ? l.pending.shift() : -1;
    },
    read: (fd, ptr, len) => {
      const s = vkSocks.get(fd);
      if (!s) return -1;
      let written = 0;
      const mem = new Uint8Array(vk.exports.memory.buffer);
      while (written < len && s.chunks.length) {
        const head = s.chunks[0];
        const n = Math.min(head.length - s.off, len - written);
        mem.set(head.subarray(s.off, s.off + n), ptr + written);
        s.off += n;
        written += n;
        if (s.off >= head.length) {
          s.chunks.shift();
          s.off = 0;
        }
      }
      return written > 0 ? written : s.eof ? 0 : -1;
    },
    write: (fd, ptr, len) => {
      const out = vkClientOut.get(fd);
      if (!out) return -1;
      out.push(new Uint8Array(vk.exports.memory.buffer, ptr, len).slice());
      return len;
    },
    close: (fd) => {
      vkSocks.delete(fd);
      vkClientOut.delete(fd);
    },
    poll: (interestPtr, count, firedPtr, max) => {
      const mem = vk.exports.memory.buffer;
      const dv = new DataView(mem);
      let fired = 0;
      for (let i = 0; i < count && fired < max; i++) {
        const fd = dv.getInt32(interestPtr + i * 8, true);
        const mask = dv.getInt32(interestPtr + i * 8 + 4, true);
        let ready = 0;
        const l = vkListeners.get(fd);
        if (l) {
          if (mask & AE_READABLE && l.pending.length) ready |= AE_READABLE;
        } else {
          const s = vkSocks.get(fd);
          if (s) {
            if (mask & AE_READABLE && (s.chunks.length || s.eof)) ready |= AE_READABLE;
            if (mask & AE_WRITABLE && !s.backpressured) ready |= AE_WRITABLE;
          }
        }
        if (ready) {
          dv.setInt32(firedPtr + fired * 8, fd, true);
          dv.setInt32(firedPtr + fired * 8 + 4, ready, true);
          fired++;
        }
      }
      return fired;
    },
  };

  const wasi = createWasiP1({
    args: ['valkey-server'],
    env: {},
    onStderr: (b) => pushLog(new TextDecoder().decode(b).trim()),
    onStdout: () => {},
  });
  const instance = await WebAssembly.instantiate(mod, {
    wasi_snapshot_preview1: wasi.imports,
    host,
    env: { __c_longjmp: new WebAssembly.Tag({ parameters: ['i32'] }) },
  });
  vk = instance;
  wasi.setMemory(instance.exports.memory);
  wasi.initialize(instance);
  instance.exports.rk_boot(6379);
  vkClosed = false;
  vkPump();
  let hzMs = 100;
  try {
    hzMs = instance.exports.rk_next_timeout_ms();
  } catch {}
  vkTimer = setInterval(() => {
    try {
      vkPump();
    } catch {}
  }, Math.max(20, hzMs || 100));
}

async function stopValkey() {
  vkClosed = true;
  if (vkTimer) clearInterval(vkTimer);
  vkTimer = null;
  vk = null;
  vkSocks.clear();
  vkListeners.clear();
  vkClientOut.clear();
}

async function ensurePg(mode) {
  if (pg) return pg;
  pgStorageMode = mode || pgStorageMode || 'memory';
  const opts = pgStorageMode === 'opfs' ? { dataDir: PG_OPFS_DIR } : {};
  pg = await PGlite.create(opts);
  return pg;
}

async function startPg(mode) {
  if (pg) await pg.close().catch(() => {});
  pg = null;
  pgStorageMode = mode === 'opfs' ? 'opfs' : 'memory';
  await ensurePg(pgStorageMode);
}

async function dropSession(id) {
  const s = sessions.get(id);
  if (!s) return;
  sessions.delete(id);
  if (s.kind === 'redis' && s.serverFd != null) {
    vkCloseClient(s.serverFd);
  }
}

function errObj(code, message) {
  return { ok: false, error: { code, message: String(message) } };
}

function toTypedJsonCell(v, fieldOid) {
  if (v === null || v === undefined) return { t: 'null' };
  if (typeof v === 'boolean') return { t: 'bool', v };
  if (typeof v === 'bigint') return { t: 'int_str', v: v.toString() };
  if (typeof v === 'number') {
    if (fieldOid === 700 || fieldOid === 701) return { t: 'float', v };
    return Number.isInteger(v) ? { t: 'int', v } : { t: 'float', v };
  }
  if (v instanceof Uint8Array) return { t: 'bytes_b64', v: base64Encode(v) };
  if (typeof v === 'string') return { t: 'text', v };
  return { t: 'json', v };
}

async function runPgOp(op, sql, params, timeoutMs) {
  const db = await ensurePg(pgStorageMode);
  const run = async () => {
    if (op === 'pg_exec') {
      const res = await db.query(sql, params || []);
      return {
        affected_rows: res.affectedRows || 0,
        rows: [],
        fields: [],
      };
    }
    const res = await db.query(sql, params || [], { rowMode: 'array' });
    const fieldsMeta = res.fields || [];
    const rows = (res.rows || []).map((row) => {
      const arr = Array.isArray(row) ? row : Object.values(row);
      return arr.map((v, i) => toTypedJsonCell(v, fieldsMeta[i]?.dataTypeID));
    });
    return {
      rows,
      fields: fieldsMeta.map((f) => ({ name: f.name, type_oid: f.dataTypeID })),
      row_count: rows.length,
    };
  };
  return Promise.race([
    run(),
    new Promise((_, reject) => setTimeout(() => reject(new Error('postgres query timed out')), timeoutMs)),
  ]);
}

async function vkExecOnClient(serverFd, bytes, timeoutMs) {
  const expected = (() => {
    try {
      const s = respEncodeBytesCount(bytes);
      return s;
    } catch {
      return 1;
    }
  })();
  const s = vkSocks.get(serverFd);
  if (!s) throw new Error('virtual redis connection is closed');
  s.chunks.push(bytes.slice());
  vkScheduleStep();
  vkPump();

  const deadline = performance.now() + timeoutMs;
  while (performance.now() < deadline) {
    vkPump();
    const raw = concatChunks(vkClientOut.get(serverFd) || []);
    if (raw.length > 0) {
      // Keep unconsumed trailing bytes (e.g. pub/sub push frames) for future calls.
      const used = findConsumedPrefix(raw, expected);
      if (used > 0) {
        const consumed = raw.slice(0, used);
        const remaining = raw.slice(used);
        const out = vkClientOut.get(serverFd) || [];
        out.length = 0;
        if (remaining.length) out.push(remaining);
        return consumed;
      }
    }
    await new Promise((r) => setTimeout(r, 5));
  }
  throw new Error('redis operation timed out');
}

function respEncodeBytesCount(buf) {
  return parseOneCountOnly(buf).count;
}

function parseOneCountOnly(buf) {
  let pos = 0;
  let count = 0;
  while (pos < buf.length) {
    const end = respFrameEnd(buf, pos);
    pos = end;
    count++;
  }
  return { count, end: pos };
}

function respFrameEnd(buf, pos) {
  const kind = String.fromCharCode(buf[pos++]);
  let lineEnd = pos;
  while (lineEnd + 1 < buf.length && !(buf[lineEnd] === 13 && buf[lineEnd + 1] === 10)) lineEnd++;
  if (lineEnd + 1 >= buf.length) throw new Error('incomplete RESP');
  const line = new TextDecoder().decode(buf.subarray(pos, lineEnd));
  pos = lineEnd + 2;
  if ('+-:_#,('.includes(kind)) return pos;
  if ('$!='.includes(kind)) {
    const n = parseInt(line, 10);
    if (n < 0) return pos;
    if (pos + n + 2 > buf.length) throw new Error('incomplete RESP');
    return pos + n + 2;
  }
  if ('*~>'.includes(kind)) {
    const n = parseInt(line, 10);
    if (n < 0) return pos;
    for (let i = 0; i < n; i++) pos = respFrameEnd(buf, pos);
    return pos;
  }
  if (kind === '%') {
    const n = parseInt(line, 10);
    if (n < 0) return pos;
    for (let i = 0; i < n * 2; i++) pos = respFrameEnd(buf, pos);
    return pos;
  }
  throw new Error(`unsupported RESP prefix ${kind}`);
}

function findConsumedPrefix(buf, expected) {
  try {
    let p = 0;
    for (let i = 0; i < expected; i++) p = respFrameEnd(buf, p);
    return p;
  } catch {
    return 0;
  }
}

async function handleDbRequest(req) {
  const op = req.op || '';
  const timeoutMs = Math.min(MAX_OP_TIMEOUT_MS, Math.max(1, req.timeout_ms || DEFAULT_OP_TIMEOUT_MS));

  try {
    if (op === 'health') {
      return { ok: true, data: { service: 'wws_db', version: 1, host: 'browser-lab' } };
    }

    if (op === 'open') {
      const service = req.service || '';
      const kind = serviceKinds[service];
      if (!kind) return errObj('SERVICE_NOT_FOUND', `database service '${service}' is not configured for this lab`);
      if (sessions.size >= MAX_SESSIONS) return errObj('LIMIT_EXCEEDED', `max ${MAX_SESSIONS} sessions per lab broker`);
      const id = nextSessionId++;
      if (kind === 'postgres') {
        await ensurePg(pgStorageMode);
        sessions.set(id, { kind: 'postgres', service });
        return { ok: true, data: { session: id } };
      } else {
        if (!vk) await startValkey();
        const serverFd = vkOpenClient();
        sessions.set(id, { kind: 'redis', service, serverFd });
        return { ok: true, data: { session: id } };
      }
    }

    const sessionId = Number(req.session || 0);
    if (op === 'close') {
      const s = sessions.get(sessionId);
      if (!s) return errObj('INVALID_SESSION', `session ${sessionId} does not exist`);
      sessions.delete(sessionId);
      if (s.kind === 'redis' && s.serverFd != null) {
        // Graceful QUIT then drop mapping.
        try {
          await vkExecOnClient(s.serverFd, respEncode(['QUIT']), 500);
        } catch {}
        vkCloseClient(s.serverFd);
      }
      return { ok: true, data: {} };
    }

    const sess = sessions.get(sessionId);
    if (!sess) return errObj('INVALID_SESSION', `session ${sessionId} does not exist`);

    if (op === 'pg_query' || op === 'pg_exec') {
      if (sess.kind !== 'postgres') return errObj('SESSION_KIND_MISMATCH', 'session is not a PostgreSQL session');
      try {
        const data = await runPgOp(op, req.sql || '', Array.isArray(req.params) ? req.params : [], timeoutMs);
        return { ok: true, data };
      } catch (e) {
        return errObj('QUERY_ERROR', e?.message || e);
      }
    }

    if (op === 'redis') {
      if (sess.kind !== 'redis') return errObj('SESSION_KIND_MISMATCH', 'session is not a Redis session');
      let payload;
      if (Array.isArray(req.args)) {
        if (!req.args.every((a) => typeof a === 'string')) return errObj('BAD_PARAMS', 'redis args must be strings');
        payload = respEncode(req.args);
      } else if (typeof req.data_b64 === 'string') {
        payload = base64Decode(req.data_b64);
      } else {
        return errObj('BAD_PARAMS', 'redis operation needs args or data_b64');
      }
      try {
        const reply = await vkExecOnClient(sess.serverFd, payload, timeoutMs);
        return { ok: true, data: { data_b64: base64Encode(reply) } };
      } catch (e) {
        // Drop the virtual TCP session on timeout/error so stale replies cannot leak into the next call.
        await dropSession(sessionId);
        return errObj('TIMEOUT', e?.message || String(e));
      }
    }

    return errObj('BAD_REQUEST', `unknown database op '${op}'`);
  } catch (e) {
    return errObj('INTERNAL_ERROR', e?.message || e);
  }
}


const httpDecoder = new TextDecoder();
const httpEncoder = new TextEncoder();

function withTimeout(promise, ms) {
  let timer = null;
  const t = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`http bridge timeout after ${ms}ms`)), ms);
  });
  return Promise.race([promise, t]).finally(() => clearTimeout(timer));
}

async function handleHttpClientCall(httpCtrl, httpMetaU8, httpDataU8) {
  if (!httpCtrl || !httpMetaU8 || !httpDataU8) return;
  const metaLen = Atomics.load(httpCtrl, 1);
  const dataLen = Atomics.load(httpCtrl, 2);
  let req = {};
  try {
    req = JSON.parse(httpDecoder.decode(httpMetaU8.slice(0, metaLen)));
  } catch {
    req = { op: '' };
  }
  let ret = -1;
  let metaOut = new Uint8Array(0);
  try {
    const op = req.op;
    if (op === 'client_begin') {
      const h = Array.isArray(req.headers)
        ? req.headers.filter((p) => Array.isArray(p) && p.length >= 2).map((p) => [String(p[0]), String(p[1])])
        : [];
      const method = String(req.method || 'GET').toUpperCase();
      // Browser Chrome rejects ReadableStream upload bodies on plain HTTP/1.1 with
      // ERR_ALPN_NEGOTIATION_FAILED, so request chunks are assembled into a Blob at
      // client_finish (response body still streams via resp.body.getReader()).
      const id = nextHttpSession++;
      httpSessions.set(id, { method, url: String(req.url), headers: h, chunks: [], size: 0, writer: null, respPromise: null, reader: null, leftover: null });
      ret = id;
    } else if (op === 'client_write') {
      const sess = httpSessions.get(req.handle | 0);
      if (sess && dataLen >= 0) {
        const chunk = httpDataU8.slice(0, Math.min(dataLen, httpDataU8.length));
        if (sess.size + chunk.length > 256 * 1024 * 1024) {
          throw new Error('browser outbound http buffered upload exceeds 256 MiB limit');
        }
        if (chunk.length > 0) sess.chunks.push(chunk);
        sess.size += chunk.length;
        ret = chunk.length;
      }
    } else if (op === 'client_finish') {
      const sess = httpSessions.get(req.handle | 0);
      if (sess) {
        if (!sess.respPromise) {
          const fetchOpts = { method: sess.method, headers: sess.headers };
          if (sess.method !== 'GET' && sess.method !== 'HEAD') {
            fetchOpts.body = new Blob(sess.chunks);
          }
          sess.chunks = [];
          sess.respPromise = fetch(sess.url, fetchOpts);
          sess.respPromise.catch(() => {});
        }
        const resp = await withTimeout(sess.respPromise, 55000);
        const hdrs = [];
        resp.headers.forEach((v, k) => { hdrs.push([k, v]); });
        sess.headersMeta = { status: resp.status, headers: hdrs };
        sess.reader = resp.body ? resp.body.getReader() : null;
        metaOut = httpEncoder.encode(JSON.stringify(sess.headersMeta));
        ret = resp.status;
      }
    } else if (op === 'client_read') {
      const sess = httpSessions.get(req.handle | 0);
      if (sess) {
        const max = Math.min(Math.max(0, req.max | 0), httpDataU8.length);
        let outBytes = null;
        if (sess.leftover && sess.leftover.length > 0) {
          const n = Math.min(max, sess.leftover.length);
          outBytes = sess.leftover.subarray(0, n).slice();
          sess.leftover = sess.leftover.subarray(n);
        } else if (sess.reader) {
          while (outBytes === null) {
            const { done, value } = await withTimeout(sess.reader.read(), 55000);
            if (done) { ret = 0; break; }
            if (value && value.byteLength > 0) {
              const n = Math.min(max, value.byteLength);
              outBytes = value.slice(0, n);
              if (value.byteLength > n) sess.leftover = value.slice(n);
              break;
            }
          }
        } else {
          ret = 0;
        }
        if (outBytes !== null && ret !== 0) {
          httpDataU8.set(outBytes, 0);
          ret = outBytes.length;
        }
      }
    } else if (op === 'client_close') {
      const sess = httpSessions.get(req.handle | 0);
      if (sess) {
        if (sess.respPromise) sess.respPromise.then((r) => r.body?.cancel().catch(() => {})).catch(() => {});
        if (sess.reader) {
          try { sess.reader.cancel().catch(() => {}); } catch {}
        }
        httpSessions.delete(req.handle | 0);
      }
      ret = 1;
    }
  } catch (e) {
    ret = -1;
    metaOut = httpEncoder.encode(JSON.stringify({ error: String(e?.message || e) }));
  }
  if (metaOut.length > httpMetaU8.length) metaOut = new Uint8Array(0);
  if (metaOut.length > 0) httpMetaU8.set(metaOut, 0);
  Atomics.store(httpCtrl, 3, ret);
  Atomics.store(httpCtrl, 4, metaOut.length);
  Atomics.store(httpCtrl, 0, 1);
  Atomics.notify(httpCtrl, 0);
}

function registerBridgePort(port, m) {
  const ctrl = new Int32Array(m.ctrlBuf);
  const reqU8 = new Uint8Array(m.reqBuf);
  const resU8 = new Uint8Array(m.resBuf);
  const httpCtrl = m.httpCtrlBuf ? new Int32Array(m.httpCtrlBuf) : null;
  const httpMetaU8 = m.httpMetaBuf ? new Uint8Array(m.httpMetaBuf) : null;
  const httpDataU8 = m.httpDataBuf ? new Uint8Array(m.httpDataBuf) : null;
  bridgePorts.add(port);
  port.onmessage = async (ev) => {
    const d = ev.data || {};
    if (d.type === 'http_call') {
      await handleHttpClientCall(httpCtrl, httpMetaU8, httpDataU8);
      return;
    }
    if (d.type !== 'call') return;
    const len = Atomics.load(ctrl, 2);
    let out;
    try {
      const text = new TextDecoder().decode(reqU8.slice(0, len));
      const req = JSON.parse(text);
      const res = await handleDbRequest(req);
      out = new TextEncoder().encode(JSON.stringify(res));
    } catch (e) {
      out = new TextEncoder().encode(JSON.stringify(errObj('BAD_JSON', e?.message || e)));
    }
    if (out.length > resU8.length) {
      out = new TextEncoder().encode(JSON.stringify(errObj('LIMIT_EXCEEDED', 'response exceeds SAB buffer')));
    }
    resU8.set(out, 0);
    Atomics.store(ctrl, 2, out.length);
    Atomics.store(ctrl, 0, 1);
    Atomics.notify(ctrl, 0);
  };
  port.start();
}

self.onmessage = async (ev) => {
  const m = ev.data || {};
  const id = m.id;

  const reply = (payload) => self.postMessage({ id, ...payload });

  try {
    if (m.type === 'attach') {
      if (m.port && m.ctrlBuf) {
        registerBridgePort(m.port, m);
      }
      if (m.services) applyServices(m.services);
      reply({ type: 'attached', ok: true });
      return;
    }

    if (m.type === 'init-dbs') {
      applyServices(m.services || []);
      const mode = m.pgStorage === 'opfs' ? 'opfs' : 'memory';
      const hasPg = Object.values(serviceKinds).includes('postgres');
      const hasRedis = Object.values(serviceKinds).includes('redis');

      if (m.reset || mode !== pgStorageMode || m.migrate) {
        if (m.migrate && pg && mode !== pgStorageMode) {
          const blob = await pg.dumpDataDir('none');
          await pg.close().catch(() => {});
          pg = null;
          pgStorageMode = mode;
          const opts = mode === 'opfs'
            ? { dataDir: PG_OPFS_DIR, loadDataDir: blob }
            : { loadDataDir: blob };
          pg = await PGlite.create(opts);
        } else if (hasPg || pg) {
          await startPg(mode);
        }
        if (hasRedis || vk) {
          await stopValkey();
          await startValkey();
        }
      } else {
        if (hasPg) await ensurePg(pgStorageMode);
        if (hasRedis && !vk) await startValkey();
      }

      reply({
        type: 'init-result',
        ok: true,
        status: {
          pgRunning: !!pg,
          pgStorage: pgStorageMode,
          valkeyRunning: !!vk,
          crossOriginIsolated: self.crossOriginIsolated,
          logs: vkLogs.slice(-30),
        },
      });
      return;
    }

    if (m.type === 'seed') {
      if (m.pgSql) {
        const db = await ensurePg(pgStorageMode);
        await db.exec(m.pgSql);
      }
      const redisResults = [];
      if (Array.isArray(m.redisCommands) && m.redisCommands.length) {
        if (!vk) await startValkey();
        const serverFd = vkOpenClient();
        try {
          for (const cmd of m.redisCommands) {
            if (!Array.isArray(cmd)) continue;
            const replyBytes = await vkExecOnClient(serverFd, respEncode(cmd.map(String)), 10000);
            redisResults.push({ command: cmd.join(' '), reply: new TextDecoder().decode(replyBytes) });
          }
        } finally {
          vkCloseClient(serverFd);
        }
      }
      reply({ type: 'seed-result', ok: true, redisResults, pgStorage: pgStorageMode });
      return;
    }

    if (m.type === 'stop-dbs') {
      if (pg) await pg.close().catch(() => {});
      pg = null;
      await stopValkey();
      sessions.clear();
      reply({ type: 'stopped', ok: true });
      return;
    }

    if (m.type === 'status') {
      reply({
        type: 'status-result',
        ok: true,
        status: {
          pgRunning: !!pg,
          pgStorage: pgStorageMode,
          valkeyRunning: !!vk,
          sessions: sessions.size,
          crossOriginIsolated: self.crossOriginIsolated,
          logs: vkLogs.slice(-30),
        },
      });
    }
  } catch (e) {
    reply({ ok: false, error: String(e?.message || e), logs: vkLogs.slice(-30) });
  }
};

function applyServices(services) {
  const kinds = {};
  const counts = { postgres: 0, redis: 0 };
  for (const s of services || []) {
    if (s.kind !== 'postgres' && s.kind !== 'redis') continue;
    counts[s.kind] += 1;
    kinds[s.name] = s.kind;
  }
  if (counts.postgres > 1 || counts.redis > 1) {
    throw new Error('实验环境每个实例最多支持 1 个 PostgreSQL 服务和 1 个 Redis 服务（最多两个可同时运行）');
  }
  serviceKinds = kinds;
}
