import { createWasiP1, createFsBridge } from '/_lab/wasi-p1.js';

// Executes the uploaded core Wasm worker once per request in a fresh Wasm instance,
// matching native `wws` per-invocation isolation. `wws_db` imports synchronously
// block this Worker thread on a SharedArrayBuffer while the broker Worker does IO.

let compiled = null;
let wasmHash = '';
let port = null;
let ctrl = null;
let reqU8 = null;
let resU8 = null;
let memoryRef = null;
let lastResLen = 0;
let envBase = {};
let fsBridge = null;
let fsWorker = null;
let httpCtrl = null;
let httpMetaU8 = null;
let httpDataU8 = null;
const httpResMetaCache = new Map();

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function u8ToB64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function b64ToU8(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concat(chunks) {
  let n = 0;
  for (const c of chunks) n += c.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function makeDbImports() {
  return {
    call(ptr, len) {
      if (!memoryRef || ptr < 0 || len < 0 || len > reqU8.length) return -1;
      reqU8.set(new Uint8Array(memoryRef.buffer, ptr, len), 0);
      Atomics.store(ctrl, 0, 0);
      Atomics.store(ctrl, 2, len);
      port.postMessage({ type: 'call' });
      const r = Atomics.wait(ctrl, 0, 0, 65000);
      if (r === 'timed-out') {
        const err = encoder.encode(JSON.stringify({
          ok: false,
          error: { code: 'TIMEOUT', message: 'broker did not respond within 65s' },
        }));
        resU8.set(err, 0);
        lastResLen = err.length;
      } else {
        lastResLen = Atomics.load(ctrl, 2);
      }
      return 1;
    },
    result_len(id) {
      return id === 1 ? lastResLen : 0;
    },
    result_read(id, outPtr, outLen) {
      if (id !== 1 || outPtr < 0 || outLen < 0) return -1;
      const n = Math.min(outLen, lastResLen);
      if (n > 0) {
        new Uint8Array(memoryRef.buffer, outPtr, n).set(resU8.subarray(0, n));
      }
      lastResLen = 0;
      return n;
    },
    result_free(_id) {
      lastResLen = 0;
    },
  };
}

function matchUrlPattern(pattern, rawPath) {
  const normPat = '/' + (pattern || '').trim().replace(/^\/+|\/+$/g, '');
  const cleanPath = (rawPath || '/').split('?')[0].replace(/\/+$/, '') || '/';
  const pSegs = cleanPath === '/' ? [] : cleanPath.replace(/^\/+/, '').split('/');
  const patSegs = normPat === '/' ? [] : normPat.slice(1).split('/');
  const params = {};
  let pi = 0;
  for (let i = 0; i < patSegs.length; i++) {
    const s = patSegs[i];
    if (s.startsWith('[[...') && s.endsWith(']]')) {
      params[s.slice(5, s.length - 2)] = decodeURIComponent(pSegs.slice(pi).join('/'));
      return params;
    }
    if (s.startsWith('[...') && s.endsWith(']')) {
      if (pSegs.length - pi < 1) return null;
      params[s.slice(4, s.length - 1)] = decodeURIComponent(pSegs.slice(pi).join('/'));
      return params;
    }
    if (s.startsWith('[') && s.endsWith(']')) {
      if (pi >= pSegs.length || pSegs[pi] === '') return null;
      params[s.slice(1, s.length - 1)] = decodeURIComponent(pSegs[pi]);
      pi++;
      continue;
    }
    if (pSegs[pi] !== s) return null;
    pi++;
  }
  return pi === pSegs.length ? params : null;
}

function patternKinds(pattern) {
  const norm = '/' + (pattern || '').replace(/^\/+|\/+$/g, '');
  if (norm === '/') return [];
  return norm.slice(1).split('/').map((s) => {
    if (s.startsWith('[[...')) return 3;
    if (s.startsWith('[...')) return 2;
    if (s.startsWith('[')) return 1;
    return 0;
  });
}

function beatsKinds(a, b) {
  const la = a.length, lb = b.length;
  const n = Math.min(la, lb);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return la >= lb;
}


function httpClientBridgeCall(op, metaObj, writeU8 = null) {
  if (!httpCtrl) return { ret: -1, meta: null, data: new Uint8Array(0) };
  const metaBytes = encoder.encode(JSON.stringify({ op, ...metaObj }));
  if (metaBytes.length > httpMetaU8.length) return { ret: -1, meta: null, data: new Uint8Array(0) };
  httpMetaU8.set(metaBytes, 0);
  const dlen = writeU8 ? Math.min(writeU8.length, httpDataU8.length) : 0;
  if (dlen > 0) httpDataU8.set(writeU8.subarray(0, dlen), 0);
  Atomics.store(httpCtrl, 1, metaBytes.length);
  Atomics.store(httpCtrl, 2, dlen);
  Atomics.store(httpCtrl, 0, 0);
  port.postMessage({ type: 'http_call' });
  const r = Atomics.wait(httpCtrl, 0, 0, 70000);
  if (r === 'timed-out') return { ret: -1, meta: null, data: new Uint8Array(0) };
  const ret = Atomics.load(httpCtrl, 3);
  const mlen = Atomics.load(httpCtrl, 4);
  let meta = null;
  if (mlen > 0 && mlen <= httpMetaU8.length) {
    try { meta = JSON.parse(decoder.decode(httpMetaU8.slice(0, mlen))); } catch {}
  }
  const data = op === 'client_read' && ret > 0 ? httpDataU8.slice(0, Math.min(ret, httpDataU8.length)) : new Uint8Array(0);
  return { ret, meta, data };
}

function readGuestBytesToJs(ptr, len) {
  if (!memoryRef || ptr < 0 || len < 0) return new Uint8Array(0);
  return new Uint8Array(memoryRef.buffer, ptr, len).slice();
}

function makeHttpImports(httpState) {
  return {
    meta_len() {
      return httpState.metaBytes.length;
    },
    meta_read(outPtr, len) {
      if (!memoryRef || outPtr < 0 || len < 0) return -1;
      const n = Math.min(len, httpState.metaBytes.length);
      new Uint8Array(memoryRef.buffer, outPtr, n).set(httpState.metaBytes.subarray(0, n));
      return n;
    },
    req_read(outPtr, maxLen) {
      if (!memoryRef || outPtr < 0 || maxLen <= 0) return maxLen === 0 ? 0 : -1;
      const rem = httpState.bodyBytes.length - httpState.bodyOff;
      if (rem <= 0) return 0;
      const n = Math.min(rem, maxLen);
      new Uint8Array(memoryRef.buffer, outPtr, n).set(httpState.bodyBytes.subarray(httpState.bodyOff, httpState.bodyOff + n));
      httpState.bodyOff += n;
      return n;
    },
    res_begin(status, hdrPtr, hdrLen) {
      if (httpState.resStarted) return -1;
      const raw = readGuestBytesToJs(hdrPtr, hdrLen);
      let pairs = [];
      try { pairs = JSON.parse(decoder.decode(raw)); } catch {}
      httpState.resStatus = status;
      httpState.resHeaders = Array.isArray(pairs) ? pairs : [];
      httpState.resStarted = true;
      return 1;
    },
    res_write(ptr, len) {
      if (!memoryRef || ptr < 0 || len < 0) return -1;
      if (!httpState.resStarted) {
        httpState.resStarted = true;
        httpState.resStatus = 200;
        httpState.resHeaders = [];
      }
      if (httpState.resBytesTotal + len > 256 * 1024 * 1024) return -1;
      const copy = readGuestBytesToJs(ptr, len);
      httpState.resChunks.push(copy);
      httpState.resBytesTotal += copy.length;
      return len;
    },
    res_end() {
      httpState.resEnded = true;
      return 1;
    },
    client_begin(cfgPtr, cfgLen) {
      const raw = readGuestBytesToJs(cfgPtr, cfgLen);
      let cfg;
      try { cfg = JSON.parse(decoder.decode(raw)); } catch { return -1; }
      return httpClientBridgeCall('client_begin', cfg).ret;
    },
    client_write(h, ptr, len) {
      if (len < 0) return -1;
      if (len === 0) return 0;
      const slice = readGuestBytesToJs(ptr, len);
      return httpClientBridgeCall('client_write', { handle: h }, slice).ret;
    },
    client_finish(h) {
      const { ret, meta } = httpClientBridgeCall('client_finish', { handle: h });
      if (meta) {
        httpResMetaCache.set(h, encoder.encode(JSON.stringify(meta)));
      }
      return ret;
    },
    client_res_meta_len(h) {
      const buf = httpResMetaCache.get(h);
      return buf ? buf.length : 0;
    },
    client_res_meta_read(h, ptr, len) {
      const buf = httpResMetaCache.get(h);
      if (!buf || !memoryRef || ptr < 0) return -1;
      const n = Math.min(len, buf.length);
      new Uint8Array(memoryRef.buffer, ptr, n).set(buf.subarray(0, n));
      return n;
    },
    client_read(h, outPtr, maxLen) {
      if (!memoryRef || outPtr < 0 || maxLen <= 0) return -1;
      const { ret, data } = httpClientBridgeCall('client_read', { handle: h, max: maxLen });
      if (ret <= 0) return ret;
      new Uint8Array(memoryRef.buffer, outPtr, data.length).set(data);
      return data.length;
    },
    client_close(h) {
      httpResMetaCache.delete(h);
      httpClientBridgeCall('client_close', { handle: h });
    },
  };
}

self.onmessage = async (ev) => {
  const m = ev.data || {};

  if (m.type === 'init') {
    try {
      ctrl = new Int32Array(m.ctrlBuf);
      reqU8 = new Uint8Array(m.reqBuf);
      resU8 = new Uint8Array(m.resBuf);
      port = m.port;
      envBase = m.env || {};
      compiled = await WebAssembly.compile(m.wasmBytes);
      wasmHash = m.wasmHash || '';
      if (m.httpCtrlBuf) {
        httpCtrl = new Int32Array(m.httpCtrlBuf);
        httpMetaU8 = new Uint8Array(m.httpMetaBuf);
        httpDataU8 = new Uint8Array(m.httpDataBuf);
      }
      if (!fsBridge) {
        const fsCtrlBuf = new SharedArrayBuffer(64);
        const fsMetaBuf = new SharedArrayBuffer(256 * 1024);
        const fsDataBuf = new SharedArrayBuffer(1024 * 1024);
        fsWorker = new Worker('/_lab/fs-worker.js', { type: 'module' });
        const fsCh = new MessageChannel();
        fsBridge = createFsBridge({ ctrlBuf: fsCtrlBuf, metaBuf: fsMetaBuf, dataBuf: fsDataBuf, port: fsCh.port1 });
        fsCh.port1.start();
        const fsReady = new Promise((resolve, reject) => {
          fsWorker.onmessage = (ev) => {
            const fm = ev.data || {};
            if (fm.type === 'fs_ready') {
              if (fm.ok) resolve();
              else reject(new Error(fm.error || 'OPFS filesystem init failed'));
            }
          };
          fsWorker.onerror = (e) => reject(new Error('fs-worker error: ' + (e.message || 'unknown')));
        });
        fsWorker.postMessage(
          { type: 'init', port: fsCh.port2, ctrlBuf: fsCtrlBuf, metaBuf: fsMetaBuf, dataBuf: fsDataBuf },
          [fsCh.port2],
        );
        await fsReady;
      }
      port.start();
      self.postMessage({ type: 'ready', ok: true, wasmHash });
    } catch (e) {
      self.postMessage({ type: 'ready', ok: false, error: String(e?.message || e) });
    }
    return;
  }

  if (m.type === 'run') {
    const runId = m.runId;
    const started = performance.now();
    try {
      if (!compiled) throw new Error('guest module is not loaded');
      const req = m.request || {};
      const path = req.path || '/';
      const url = req.url || `http://127.0.0.1${path.startsWith('/') ? path : '/' + path}`;
      const headers = req.headers || {};
      const bodyBytes = req.bodyBase64
        ? b64ToU8(req.bodyBase64)
        : encoder.encode(typeof req.body === 'string' ? req.body : '');
      const headerPairs = Array.isArray(headers)
        ? headers.map((p) => [String(p[0]), String(p[1])])
        : Object.entries(headers).map(([k, v]) => [k, String(v)]);
      const candidates = Array.isArray(req.patterns) ? req.patterns.slice() : [];
      let matchedPattern = null;
      let patternParams = {};
      if (m.pattern) {
        const direct = matchUrlPattern(m.pattern, path);
        if (direct !== null) {
          matchedPattern = m.pattern;
          patternParams = direct;
        }
      }
      if (!matchedPattern && candidates.length) {
        let bestKinds = null;
        for (const pat of candidates) {
          const p = matchUrlPattern(pat, path);
          if (p === null) continue;
          const k = patternKinds(pat);
          if (!bestKinds || beatsKinds(k, bestKinds)) {
            bestKinds = k;
            matchedPattern = pat;
            patternParams = p;
          }
        }
      }
      const queryPairs = [];
      try {
        const u = new URL(url);
        for (const [k, v] of u.searchParams.entries()) queryPairs.push([k, v]);
      } catch {}

      const inputObj = {
        url,
        method: req.method || 'GET',
        headers: Object.fromEntries(headerPairs),
        body: '',
        kv: req.kv || {},
        params: req.params && Object.keys(req.params).length ? req.params : patternParams,
      };
      const stdinBytes = encoder.encode(JSON.stringify(inputObj));
      const metaBytes = encoder.encode(JSON.stringify({
        method: inputObj.method,
        url,
        headers: headerPairs,
        params: inputObj.params,
        query: queryPairs,
      }));
      const httpState = {
        metaBytes,
        bodyBytes,
        bodyOff: 0,
        resStarted: false,
        resStatus: 200,
        resHeaders: [],
        resChunks: [],
        resBytesTotal: 0,
        resEnded: false,
      };
      if (fsBridge) {
        fsBridge.rpc({ op: 'set_run', runKey: String(runId) });
      }
      const outChunks = [];
      const errChunks = [];

      const wasi = createWasiP1({
        args: ['worker.wasm'],
        env: { ...envBase, ...(m.vars || {}) },
        stdin: stdinBytes,
        fsBridge,
        onStdout: (b) => outChunks.push(b),
        onStderr: (b) => errChunks.push(b),
      });

      lastResLen = 0;
      httpResMetaCache.clear();
      const wasiTrace = [];
      const tracedWasi = {};
      for (const [k, fn] of Object.entries(wasi.imports)) {
        tracedWasi[k] = (...args) => {
          const ret = fn(...args);
          if (typeof ret === 'number' && ret !== 0 && wasiTrace.length < 64) {
            wasiTrace.push({ fn: k, ret, args: args.slice(0, 6).map((a) => (typeof a === 'bigint' ? String(a) : a)) });
          }
          return ret;
        };
      }
      const imports = {
        wasi_snapshot_preview1: tracedWasi,
        wws_db: makeDbImports(),
        wws_http: makeHttpImports(httpState),
      };
      const instance = await WebAssembly.instantiate(compiled, imports);
      memoryRef = instance.exports.memory;
      wasi.setMemory(memoryRef);

      let exitCode = 0;
      let trapError = null;
      const entry = instance.exports._start || instance.exports.main;
      try {
        if (typeof entry === 'function') {
          entry();
        } else if (typeof instance.exports._initialize === 'function') {
          instance.exports._initialize();
        } else {
          throw new Error('module exports neither _start nor an entry point');
        }
      } catch (e) {
        if (e && typeof e.code === 'number' && e.message?.startsWith('WASI exit')) {
          exitCode = e.code;
        } else {
          trapError = String(e?.message || e);
        }
      }

      const stdoutBytes = concat(outChunks);
      const stdoutText = decoder.decode(stdoutBytes);
      const stderrText = decoder.decode(concat(errChunks));

      if (trapError) {
        self.postMessage({
          type: 'result',
          runId,
          ok: false,
          error: `wasm execution error: ${trapError}`,
          stderrText: stderrText.slice(0, 20000),
          stdoutText: stdoutText.slice(0, 20000),
          exitCode: 1,
          elapsedMs: Math.round(performance.now() - started),
        });
        return;
      }

      if (httpState.resStarted) {
        const outBytes = concat(httpState.resChunks);
        const headersObj = {};
        for (const [k, v] of httpState.resHeaders) {
          const kl = String(k).toLowerCase();
          if (headersObj[kl] !== undefined) headersObj[kl] = `${headersObj[kl]}, ${v}`;
          else headersObj[kl] = String(v);
        }
        self.postMessage({
          type: 'result',
          runId,
          ok: exitCode === 0,
          status: httpState.resStatus,
          wasiTrace,
          headers: headersObj,
          headersList: httpState.resHeaders,
          kv: {},
          bodyText: decoder.decode(outBytes),
          bodyBase64: u8ToB64(outBytes),
          exitCode,
          stderrText: stderrText.slice(0, 20000),
          matchedPattern,
          elapsedMs: Math.round(performance.now() - started),
        });
        return;
      }

      try {
        const parsed = JSON.parse(stdoutText.trim());
        const bodyBytes = parsed.base64 ? b64ToU8(parsed.data || '') : encoder.encode(parsed.data || '');
        self.postMessage({
          type: 'result',
          runId,
          ok: exitCode === 0,
          status: parsed.status,
          headers: parsed.headers || {},
          kv: parsed.kv || {},
          bodyText: decoder.decode(bodyBytes),
          bodyBase64: u8ToB64(bodyBytes),
          exitCode,
          stderrText: stderrText.slice(0, 20000),
          matchedPattern,
          elapsedMs: Math.round(performance.now() - started),
        });
      } catch (parseErr) {
        self.postMessage({
          type: 'result',
          runId,
          ok: false,
          error: `worker did not produce valid WasmOutput JSON: ${parseErr?.message || parseErr}`,
          stdoutText: stdoutText.slice(0, 20000),
          stderrText: stderrText.slice(0, 20000),
          exitCode: exitCode || 1,
          elapsedMs: Math.round(performance.now() - started),
        });
      }
    } catch (e) {
      self.postMessage({
        type: 'result',
        runId,
        ok: false,
        error: String(e?.message || e),
        elapsedMs: Math.round(performance.now() - started),
      });
    }
  }
};
