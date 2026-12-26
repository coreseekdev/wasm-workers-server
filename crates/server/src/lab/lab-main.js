// Top-level lab sandbox window script. Communicates only with the admin window
// via origin-checked, token-checked postMessage, and bridges guest/broker Workers.

const params = new URLSearchParams(location.search);
const adminOrigin = params.get('adminOrigin') || '';
const token = params.get('token') || '';
const hostWin = window.parent && window.parent !== window ? window.parent : window.opener;
const statusEl = document.getElementById('status');
const logEl = document.getElementById('log');

const logLines = [];
function log(line) {
  logLines.push(`[${new Date().toISOString()}] ${line}`);
  if (logLines.length > 120) logLines.shift();
  logEl.textContent = logLines.join('\n');
  logEl.scrollTop = logEl.scrollHeight;
}

function setStatus(text) {
  statusEl.textContent = text;
}

function isLoopbackOrigin(origin) {
  try {
    const u = new URL(origin);
    return u.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(u.hostname);
  } catch {
    return false;
  }
}

const validAdmin = isLoopbackOrigin(adminOrigin) && token.length >= 16 && hostWin;
if (!validAdmin) {
  setStatus('未建立实验会话：请从管理面板点击“打开实验环境”按钮进入。');
  log('拒绝连接：adminOrigin、token 或 opener 不合法');
  throw new Error('invalid lab session parameters');
}

log(`lab sandbox started, crossOriginIsolated=${self.crossOriginIsolated}, host=${adminOrigin}`);

let broker = new Worker('/_lab/broker-worker.js', { type: 'module' });
let guest = null;
let loadedWasmKey = '';
let nextMsgId = 1;
let nextRunId = 1;
const brokerPending = new Map();
let guestReady = false;
let guestReadyPromise = null;
let currentRunResolve = null;

broker.onmessage = (ev) => {
  const m = ev.data || {};
  if (m.id && brokerPending.has(m.id)) {
    const { resolve, reject } = brokerPending.get(m.id);
    brokerPending.delete(m.id);
    if (m.ok === false && m.error) reject(new Error(m.error));
    else resolve(m);
  }
};

function brokerCall(type, payload = {}) {
  const id = nextMsgId++;
  return new Promise((resolve, reject) => {
    brokerPending.set(id, { resolve, reject });
    broker.postMessage({ id, type, ...payload });
  });
}



function spawnGuest(wasmBytes, env) {
  const key = `${wasmBytes.byteLength}:${simpleHash(new Uint8Array(wasmBytes))}`;
  if (guest && loadedWasmKey === key && guestReady && guestReadyPromise) {
    return guestReadyPromise;
  }
  if (guest) {
    guest.terminate();
    guest = null;
    guestReady = false;
    guestReadyPromise = null;
  }
  guestReadyPromise = new Promise((resolve, reject) => {
    const worker = new Worker('/_lab/guest-worker.js', { type: 'module' });
    guest = worker;
    const ch = new MessageChannel();
    worker.onmessage = (ev) => {
      const msg = ev.data || {};
      if (msg.type === 'ready') {
        if (msg.ok) resolve(worker);
        else reject(new Error(msg.error || 'guest worker init failed'));
        return;
      }
      if (msg.type === 'result' && currentRunResolve) {
        const cb = currentRunResolve;
        currentRunResolve = null;
        cb(msg);
      }
    };
    worker.onerror = (e) => {
      log(`guest worker error: ${e.message || e}`);
    };
    worker.postMessage(
      {
        type: 'init',
        wasmBytes,
        port: ch.port2,
        ctrlBuf: shared.ctrlBuf,
        reqBuf: shared.reqBuf,
        resBuf: shared.resBuf,
        env,
        wasmHash: key,
      },
      [ch.port2],
    );
    broker.postMessage(
      { type: 'attach', port: ch.port1, ctrlBuf: shared.ctrlBuf, reqBuf: shared.reqBuf, resBuf: shared.resBuf },
      [ch.port1],
    );
  });
  loadedWasmKey = key;
  guestReadyPromise.then(() => { guestReady = true; }, () => { guestReady = false; });
  return guestReadyPromise;
}

// SharedArrayBuffer slab shared between guest and broker Workers.
const shared = {
  ctrlBuf: new SharedArrayBuffer(16),
  reqBuf: new SharedArrayBuffer(4 * 1024 * 1024),
  resBuf: new SharedArrayBuffer(16 * 1024 * 1024),
};

function simpleHash(bytes) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h.toString(16);
}

function runGuest(wasmBytes, env, request, vars, timeoutMs, extra = {}) {
  return (async () => {
    const worker = await spawnGuest(wasmBytes, env);
    const runId = nextRunId++;
    return new Promise((resolve) => {
      let finished = false;
      const timer = setTimeout(() => {
        if (finished) return;
        finished = true;
        currentRunResolve = null;
        try { worker.terminate(); } catch {}
        if (guest === worker) {
          guest = null;
          guestReady = false;
          guestReadyPromise = null;
          loadedWasmKey = '';
        }
        resolve({
          ok: false,
          error: `guest execution timed out after ${timeoutMs} ms (worker terminated)`,
        });
      }, timeoutMs + 5000);

      currentRunResolve = (msg) => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        resolve(msg);
      };
      worker.postMessage({
        type: 'run',
        runId,
        request: { ...request, patterns: extra.patterns || request.patterns || [] },
        pattern: extra.pattern || request.pattern || '',
        vars,
      });
    });
  })();
}

function sendToAdmin(msg) {
  hostWin.postMessage({ ...msg, token }, adminOrigin);
}

window.addEventListener('message', async (ev) => {
  if (ev.origin !== adminOrigin || ev.source !== hostWin) return;
  const m = ev.data || {};
  if (m.token !== token || typeof m.type !== 'string' || !m.type.startsWith('lab:')) return;

  try {
    if (m.type === 'lab:hello') {
      log('admin panel handshake received');
      setStatus('实验通道已连接');
      sendToAdmin({ type: 'lab:hello-ack', ok: true, crossOriginIsolated: self.crossOriginIsolated });
      return;
    }

    if (m.type === 'lab:init') {
      setStatus('正在启动实验数据库...');
      log(`init lab databases (pgStorage=${m.pgStorage}, reset=${m.reset}, migrate=${m.migrate})`);
      const res = await brokerCall('init-dbs', {
        services: m.services || [],
        pgStorage: m.pgStorage || 'memory',
        reset: !!m.reset,
        migrate: !!m.migrate,
      });
      let seedResult = null;
      if (m.pgSqlSeed || (m.redisSeed && m.redisSeed.length)) {
        seedResult = await brokerCall('seed', {
          pgSql: m.pgSqlSeed || '',
          redisCommands: m.redisSeed || [],
        });
        log('seed applied');
      }
      setStatus('实验环境运行中');
      sendToAdmin({ type: 'lab:init-result', ok: true, status: res.status, seedResult });
      return;
    }

    if (m.type === 'lab:seed') {
      const seedResult = await brokerCall('seed', {
        pgSql: m.pgSqlSeed || '',
        redisCommands: m.redisSeed || [],
      });
      sendToAdmin({ type: 'lab:seed-result', ok: true, seedResult });
      return;
    }

    if (m.type === 'lab:run') {
      const timeoutMs = Math.min(60000, Math.max(1000, m.timeoutMs || 15000));
      log(`running guest Wasm (${(m.wasmBytes || new ArrayBuffer(0)).byteLength} bytes)...`);
      const result = await runGuest(
        m.wasmBytes,
        m.env || {},
        m.request || {},
        m.vars || {},
        timeoutMs,
        { pattern: m.pattern || '', patterns: m.patterns || [] },
      );
      sendToAdmin({
        type: 'lab:run-result',
        runId: m.runId,
        result,
      });
      return;
    }

    if (m.type === 'lab:stop') {
      await brokerCall('stop-dbs');
      sessionsCleanup();
      log('lab databases stopped');
      setStatus('实验环境已停止');
      sendToAdmin({ type: 'lab:stopped', ok: true });
      return;
    }
  } catch (e) {
    log(`operation failed: ${e?.message || e}`);
    sendToAdmin({
      type: m.type === 'lab:run' ? 'lab:run-result' : 'lab:error',
      runId: m.runId,
      ok: false,
      error: String(e?.message || e),
    });
  }
});

function sessionsCleanup() {}

window.addEventListener('beforeunload', () => {
  try { broker.terminate(); } catch {}
  if (guest) try { guest.terminate(); } catch {}
});

setStatus('实验窗口就绪，等待面板握手...');
sendToAdmin({ type: 'lab-ready', crossOriginIsolated: self.crossOriginIsolated });
