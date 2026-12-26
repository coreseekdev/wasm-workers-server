import { createWasiP1 } from '/_lab/wasi-p1.js';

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
      const body = req.body || '';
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
      const inputObj = {
        url,
        method: req.method || 'GET',
        headers,
        body,
        kv: req.kv || {},
        params: req.params && Object.keys(req.params).length ? req.params : patternParams,
      };
      const stdinBytes = encoder.encode(JSON.stringify(inputObj));
      const outChunks = [];
      const errChunks = [];

      const wasi = createWasiP1({
        args: ['worker.wasm'],
        env: { ...envBase, ...(m.vars || {}) },
        stdin: stdinBytes,
        onStdout: (b) => outChunks.push(b),
        onStderr: (b) => errChunks.push(b),
      });

      lastResLen = 0;
      const imports = {
        wasi_snapshot_preview1: wasi.imports,
        wws_db: makeDbImports(),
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
