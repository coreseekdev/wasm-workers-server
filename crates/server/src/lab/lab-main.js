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
const activeGuests = new Set();
let nextRunId = 1;
const brokerPending = new Map();

let runQueue = Promise.resolve();
let activeRuns = 0;
const runWaiters = [];
let bridgeToken = null;
let bridgeTaskPromise = null;
let bridgeS3Bytes = null;
let bridgeEnv = {};

const MAX_CONCURRENT_RUNS = 6;

function runWithConcurrencyLimit(fn) {
  return new Promise((resolve, reject) => {
    const start = () => {
      activeRuns += 1;
      Promise.resolve()
        .then(fn)
        .then(
          (v) => { activeRuns -= 1; resolve(v); drainRunWaiters(); },
          (e) => { activeRuns -= 1; reject(e); drainRunWaiters(); },
        );
    };
    if (activeRuns < MAX_CONCURRENT_RUNS) start();
    else runWaiters.push(start);
  });
}

function drainRunWaiters() {
  while (activeRuns < MAX_CONCURRENT_RUNS && runWaiters.length > 0) {
    const next = runWaiters.shift();
    next();
  }
}

function enqueueGuestRun(fn) {
  return runWithConcurrencyLimit(fn);
}

function simpleHash(bytes) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h.toString(16);
}

// Each invocation runs in its own fresh dedicated Worker with its own SAB mailbox,
// matching native per-request isolation and allowing nested guest->bridge->guest calls
// to proceed in parallel without touching shared guest state.
function runGuest(wasmBytes, env, request, vars, timeoutMs, extra = {}) {
  const worker = new Worker('/_lab/guest-worker.js', { type: 'module' });
  activeGuests.add(worker);
  const sab = {
    ctrlBuf: new SharedArrayBuffer(16),
    reqBuf: new SharedArrayBuffer(4 * 1024 * 1024),
    resBuf: new SharedArrayBuffer(16 * 1024 * 1024),
    httpCtrlBuf: new SharedArrayBuffer(32),
    httpMetaBuf: new SharedArrayBuffer(256 * 1024),
    httpDataBuf: new SharedArrayBuffer(1024 * 1024),
  };
  const wasmHash = `${wasmBytes.byteLength}:${simpleHash(new Uint8Array(wasmBytes))}`;
  return new Promise((resolve) => {
    let finished = false;
    const finish = (msg) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      activeGuests.delete(worker);
      try { worker.terminate(); } catch {}
      resolve(msg);
    };
    const timer = setTimeout(() => {
      finish({
        ok: false,
        error: `guest execution timed out after ${timeoutMs} ms (worker terminated)`,
      });
    }, timeoutMs + 8000);

    worker.onmessage = (ev) => {
      const msg = ev.data || {};
      if (msg.type === 'ready') {
        if (!msg.ok) {
          finish({ ok: false, error: msg.error || 'guest worker init failed' });
          return;
        }
        const runId = nextRunId++;
        worker.postMessage({
          type: 'run',
          runId,
          request: { ...request, patterns: extra.patterns || request.patterns || [] },
          pattern: extra.pattern || request.pattern || '',
          vars,
        });
        return;
      }
      if (msg.type === 'result') {
        finish(msg);
      }
    };
    worker.onerror = (e) => {
      log(`guest worker error: ${e.message || e}`);
      finish({ ok: false, error: e.message || 'guest worker error' });
    };

    const ch = new MessageChannel();
    worker.postMessage(
      {
        type: 'init',
        wasmBytes,
        port: ch.port2,
        ...sab,
        env,
        wasmHash,
      },
      [ch.port2],
    );
    broker.postMessage(
      { type: 'attach', port: ch.port1, ...sab },
      [ch.port1],
    );
  });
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
      const result = await enqueueGuestRun(() => runGuest(
        m.wasmBytes,
        m.env || {},
        m.request || {},
        m.vars || {},
        timeoutMs,
        { pattern: m.pattern || '', patterns: m.patterns || [] },
      ));
      sendToAdmin({
        type: 'lab:run-result',
        runId: m.runId,
        result,
      });
      return;
    }

    if (m.type === 'lab:bridge-start') {
      bridgeToken = m.bridgeToken;
      bridgeEnv = m.s3Env || {};
      if (!bridgeS3Bytes) {
        const r = await fetch('/_lab/s3.wasm');
        if (!r.ok) throw new Error('fetch s3.wasm failed: HTTP ' + r.status);
        bridgeS3Bytes = await r.arrayBuffer();
      }
      setStatus('实验 S3 HTTP 桥运行中（OPFS 持久化）');
      sendToAdmin({ type: 'lab:bridge-started', ok: true, endpoint: m.endpoint || '' });
      startBridgeLoop();
      return;
    }

    if (m.type === 'lab:bridge-stop') {
      bridgeToken = null;
      setStatus('实验环境运行中（S3 HTTP 桥已停止）');
      sendToAdmin({ type: 'lab:bridge-stopped', ok: true });
      return;
    }

    if (m.type === 'lab:stop') {
      await brokerCall('stop-dbs');
      bridgeToken = null;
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


async function startBridgeLoop() {
  if (bridgeTaskPromise) return;
  bridgeTaskPromise = (async () => {
    while (bridgeToken) {
      const tok = bridgeToken;
      try {
        const r = await fetch(`/_lab/bridge/poll?bt=${encodeURIComponent(tok)}`);
        if (!bridgeToken) break;
        if (r.status !== 200) {
          await new Promise((res) => setTimeout(res, r.status === 403 ? 2000 : 250));
          continue;
        }
        const job = await r.json();
        if (!job || !job.job_id) continue;
        const env = { ...bridgeEnv };
        const prefix = env.S3_PREFIX || '/s3';
        const pattern = `${prefix}/[...rest]`;
        const res = await enqueueGuestRun(() => runGuest(
          bridgeS3Bytes,
          env,
          {
            method: job.method,
            path: job.path,
            url: job.url,
            headers: job.headers || [],
            bodyBase64: job.body_base64 || '',
          },
          env,
          110000,
          { pattern },
        ));
        if (!bridgeToken) break;
        const status = res.status || (res.ok ? 200 : 502);
        await fetch('/_lab/bridge/respond', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            bt: tok,
            job_id: job.job_id,
            status,
            headers: res.headersList || Object.entries(res.headers || {}),
            body_base64: res.bodyBase64 || '',
            error: res.ok ? null : (res.error || 'guest execution failed'),
          }),
        });
        log(`bridge #${job.job_id} ${job.method} ${job.path} -> ${status}`);
      } catch (e) {
        log(`bridge loop error: ${e?.message || e}`);
        await new Promise((res) => setTimeout(res, 1000));
      }
    }
  })().finally(() => { bridgeTaskPromise = null; });
}

function sessionsCleanup() {}

window.addEventListener('beforeunload', () => {
  try { broker.terminate(); } catch {}
  for (const w of activeGuests) {
    try { w.terminate(); } catch {}
  }
  activeGuests.clear();
});

setStatus('实验窗口就绪，等待面板握手...');
sendToAdmin({ type: 'lab-ready', crossOriginIsolated: self.crossOriginIsolated });
