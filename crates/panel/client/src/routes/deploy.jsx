import { useEffect, useRef, useState } from 'react';

const inputStyle = {
  padding: '7px 10px',
  border: '1px solid #cbd5e1',
  borderRadius: 6,
  fontSize: 13,
  width: '100%',
  boxSizing: 'border-box',
  fontFamily: 'monospace',
};
const btnPrimary = {
  padding: '8px 14px',
  borderRadius: 6,
  border: '1px solid #1d4ed8',
  background: '#2563eb',
  color: '#fff',
  fontSize: 13,
  cursor: 'pointer',
};
const btnSecondary = {
  ...btnPrimary,
  background: '#ffffff',
  color: '#1e293b',
  border: '1px solid #cbd5e1',
};
const btnWarn = {
  ...btnPrimary,
  background: '#d97706',
  borderColor: '#b45309',
};
const cardStyle = {
  background: '#fff',
  border: '1px solid #e2e8f0',
  borderRadius: 8,
  padding: 18,
  marginBottom: 18,
};
const preStyle = {
  background: '#0f172a',
  color: '#e2e8f0',
  padding: 12,
  borderRadius: 6,
  fontSize: 12,
  overflowX: 'auto',
  whiteSpace: 'pre-wrap',
  maxHeight: 300,
  overflowY: 'auto',
};

function b64FromArrayBuffer(buf) {
  const bytes = new Uint8Array(buf);
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

const DEFAULT_CONNECTIONS = {
  'pg-main': {
    kind: 'postgres',
    host: '$PG_HOST',
    port: 5432,
    database: '$PG_DATABASE',
    username: '$PG_USER',
    password: '$PG_PASSWORD',
    tls: false,
  },
  'redis-main': {
    kind: 'redis',
    host: '$REDIS_HOST',
    port: 6379,
    password: '$REDIS_PASSWORD',
    tls: false,
  },
};

function parseLinesToRedisArgs(text) {
  return (text || '')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
    .map((line) => {
      try {
        const parsed = JSON.parse(line);
        return Array.isArray(parsed) ? parsed : [line];
      } catch {
        const parts = [];
        line.replace(/"([^"]*)"|'([^']*)'|(\S+)/g, (_m, a, b, c) => {
          parts.push(a ?? b ?? c);
          return '';
        });
        return parts;
      }
    });
}

function LabAndDeploy() {
  const [info, setInfo] = useState(null);
  const [releases, setReleases] = useState([]);
  const [selectedRelease, setSelectedRelease] = useState('');
  const [selectedFile, setSelectedFile] = useState(null);
  const [workerName, setWorkerName] = useState('demo-worker');
    const [pattern, setPattern] = useState('/api/items/[id]');
  const [manifestRoutes, setManifestRoutes] = useState([]);
  const [manifestText, setManifestText] = useState('');
  const [stagingList, setStagingList] = useState([]);
  const [publishedList, setPublishedList] = useState([]);
  const [varsText, setVarsText] = useState('{\n  "PG_SERVICE": "pg-main",\n  "REDIS_SERVICE": "redis-main"\n}');
  const [connText, setConnText] = useState(JSON.stringify(DEFAULT_CONNECTIONS, null, 2));

  const [pgStorage, setPgStorage] = useState(() => localStorage.getItem('wws-lab-pg-storage') || 'memory');
  const [resetDb, setResetDb] = useState(false);
  const [migrateDb, setMigrateDb] = useState(false);
  const [pgSeed, setPgSeed] = useState('CREATE TABLE IF NOT EXISTS items (id SERIAL PRIMARY KEY, name TEXT);\n');
  const [redisSeed, setRedisSeed] = useState('SET greeting hello');
  const [labEnvText, setLabEnvText] = useState('{\n  "PG_SERVICE": "pg-main",\n  "REDIS_SERVICE": "redis-main"\n}');
  const [forcePublish, setForcePublish] = useState(false);

  const [reqMethod, setReqMethod] = useState('GET');
  const [reqPath, setReqPath] = useState('/test');
  const [reqBody, setReqBody] = useState('');
  const [reqHeaders, setReqHeaders] = useState('{}');
  const [reqFile, setReqFile] = useState(null);
  const [s3Prefix, setS3Prefix] = useState('/s3');
  const [s3NativeInfo, setS3NativeInfo] = useState(null);
  const [s3BridgeInfo, setS3BridgeInfo] = useState(null);

  const [secretName, setSecretName] = useState('PG_PASSWORD');
  const [secretValue, setSecretValue] = useState('');
  const [secretsList, setSecretsList] = useState([]);
  const [querySecretName, setQuerySecretName] = useState('PG_PASSWORD');
  const [querySecretStatus, setQuerySecretStatus] = useState(null);

  const [statusMsg, setStatusMsg] = useState('就绪');
  const [busy, setBusy] = useState(false);
  const [labConnected, setLabConnected] = useState(false);
  const [labResult, setLabResult] = useState(null);
  const [nativeResult, setNativeResult] = useState(null);
  const [publishResult, setPublishResult] = useState(null);

  const labIframeRef = useRef(null);
  const [labFrameUrl, setLabFrameUrl] = useState('');
  const tokenRef = useRef(
    (crypto.randomUUID ? crypto.randomUUID() : String(Math.random())) +
      (crypto.randomUUID ? crypto.randomUUID() : ''),
  );
  const infoRef = useRef(info);
  infoRef.current = info;

  const refreshReleases = async () => {
    const r = await fetch('/_api/v1/releases');
    const d = await r.json();
    if (d.ok) {
      setReleases(d.releases || []);
      if (!d.staging && d.published) setPublishedList(d.published || []);
    }
  };
  const refreshManifest = async () => {
    const r = await fetch('/_api/v1/manifest');
    const d = await r.json();
    if (d.ok) {
      setManifestRoutes(d.rules || d.routes || []);
      setManifestText(d.manifest_text || '');
      setStagingList(d.staging || []);
      setPublishedList(d.published || []);
    }
  };
  const refreshSecrets = async () => {
    const r = await fetch('/_api/v1/secrets');
    const d = await r.json();
    if (d.ok) setSecretsList(d.secrets || []);
  };

  useEffect(() => {
    (async () => {
      try {
        const r = await fetch('/_api/v1/info');
        const d = await r.json();
        if (d.ok) {
          setInfo(d);
          const t = tokenRef.current;
          setLabFrameUrl(`${d.lab_origin}/_lab/?adminOrigin=${encodeURIComponent(d.admin_origin)}&token=${encodeURIComponent(t)}`);
        }
        await refreshReleases();
        await refreshManifest();
        await refreshSecrets();
      } catch (e) {
        setStatusMsg('初始化失败：' + e.message);
      }
    })();
  }, []);

  useEffect(() => {
    const handler = (ev) => {
      const expectedOrigin = infoRef.current?.lab_origin;
      if (!expectedOrigin || ev.origin !== expectedOrigin) return;
      const m = ev.data || {};
      if (m.token !== tokenRef.current) return;

      if (m.type === 'lab-ready' || m.type === 'lab:hello-ack') {
        setLabConnected(true);
        setStatusMsg(`实验沙箱已连接（crossOriginIsolated=${m.crossOriginIsolated}）`);
      } else if (m.type === 'lab:init-result') {
        setBusy(false);
        setStatusMsg(
          m.ok
            ? `实验数据库就绪：PG=${m.status?.pgRunning} (${m.status?.pgStorage}) Valkey=${m.status?.valkeyRunning}`
            : '初始化失败：' + (m.error || ''),
        );
      } else if (m.type === 'lab:seed-result') {
        setBusy(false);
        setStatusMsg('种子数据写入完成');
      } else if (m.type === 'lab:bridge-started') {
        setBusy(false);
        setS3BridgeInfo((prev) => (prev ? { ...prev, running: true } : prev));
        setStatusMsg('浏览器实验 S3（OPFS）已启动，HTTP 桥运行中');
      } else if (m.type === 'lab:bridge-stopped') {
        setS3BridgeInfo((prev) => (prev ? { ...prev, running: false } : prev));
      } else if (m.type === 'lab:run-result') {
        setBusy(false);
        setLabResult(m.result);
        setStatusMsg('浏览器 Wasm 实验执行完成');
      } else if (m.type === 'lab:stopped') {
        setBusy(false);
        setLabConnected(true);
        setStatusMsg('实验数据库已停止');
      } else if (m.type === 'lab:error') {
        setBusy(false);
        setStatusMsg('实验操作失败：' + (m.error || ''));
      }
    };
    window.addEventListener('message', handler);
    return () => window.removeEventListener('message', handler);
  }, []);

  const sendLab = (msg, transfer = []) => {
    const frame = labIframeRef.current;
    const win = frame?.contentWindow;
    if (!win || !infoRef.current?.lab_origin) {
      setStatusMsg('实验沙箱 iframe 尚未就绪');
      setBusy(false);
      return false;
    }
    win.postMessage({ ...msg, token: tokenRef.current }, infoRef.current.lab_origin, transfer);
    return true;
  };

  const reconnectLab = () => {
    if (!labFrameUrl) return;
    setLabFrameUrl(`${info.lab_origin}/_lab/?adminOrigin=${encodeURIComponent(info.admin_origin)}&token=${encodeURIComponent(tokenRef.current)}&r=${Date.now()}`);
    setLabConnected(false);
    setStatusMsg('正在重新加载实验沙箱...');
  };

  const doUpload = async () => {
    if (!selectedFile) {
      setStatusMsg('请先选择 .wasm 文件');
      return;
    }
    setBusy(true);
    setStatusMsg('上传中...');
    try {
      const vars = JSON.parse(varsText || '{}');
      const connections = JSON.parse(connText || '{}');
      const buf = await selectedFile.arrayBuffer();
      const body = {
        name: workerName || selectedFile.name.replace(/\.wasm$/, ''),
        wasm_base64: b64FromArrayBuffer(buf),
        vars,
        connections,
      };
      const r = await fetch('/_api/v1/workers/upload', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const d = await r.json();
      if (!r.ok || !d.ok) throw new Error(d?.error?.message || `HTTP ${r.status}`);
      await refreshReleases();
      setSelectedRelease(d.id || d.staging_id || d.context_hash);
      setStatusMsg(`已上传到 Upload 暂存区（测试用）：${d.version_tag}`);
      if (d.lab_config) {
        const merged = { ...(d.lab_config.default_vars || {}), ...vars };
        setLabEnvText(JSON.stringify(merged, null, 2));
      }
      setStatusMsg(`已上传到 Upload 暂存区（测试用）：${d.artifact_name}，上下文短哈希 ${d.hash_ref}`);
    } catch (e) {
      setStatusMsg('上传失败：' + e.message);
    } finally {
      setBusy(false);
    }
  };

  const loadReleaseLabConfig = async (id) => {
    setSelectedRelease(id);
    if (!id) return;
    try {
      const r = await fetch(`/_api/v1/releases/${id}/lab-config`);
      const d = await r.json();
      if (d.ok && d.config) {
        setLabEnvText(JSON.stringify(d.config.default_vars || {}, null, 2));
      }
    } catch (e) {
      setStatusMsg('读取 Lab 配置失败：' + e.message);
    }
  };

  const startLabDb = async () => {
    localStorage.setItem('wws-lab-pg-storage', pgStorage);
    if (!labConnected) {
      await new Promise((r) => setTimeout(r, 1500));
    }
    let services = [];
    if (selectedRelease) {
      try {
        const r = await fetch(`/_api/v1/releases/${selectedRelease}/lab-config`);
        const d = await r.json();
        if (d.ok && d.config?.services) services = d.config.services;
      } catch {}
    }
    if (sendLab({
      type: 'lab:init',
      services,
      pgStorage,
      reset: resetDb,
      migrate: migrateDb,
      pgSqlSeed: pgSeed || '',
      redisSeed: parseLinesToRedisArgs(redisSeed),
    })) {
      setBusy(true);
      setStatusMsg('正在启动/初始化实验数据库...');
    }
  };

  const seedLabDb = () => {
    if (
      sendLab({
        type: 'lab:seed',
        pgSqlSeed: pgSeed || '',
        redisSeed: parseLinesToRedisArgs(redisSeed),
      })
    ) {
      setBusy(true);
    }
  };

  const stopLabDb = () => {
    sendLab({ type: 'lab:stop' });
  };

  const enableNativeS3 = async () => {
    setBusy(true);
    try {
      const r = await fetch('/_api/v1/s3/enable', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefix: s3Prefix }),
      });
      const d = await r.json();
      if (!r.ok || d.ok === false) throw new Error(d?.error?.message || `HTTP ${r.status}`);
      setS3NativeInfo(d);
      await refreshManifest();
      setStatusMsg(`原生 S3 已发布到 ${d.endpoint}`);
    } catch (e) {
      setStatusMsg('启用原生 S3 失败：' + e.message);
    } finally {
      setBusy(false);
    }
  };

  const enableLabS3Bridge = async () => {
    setBusy(true);
    try {
      const r = await fetch('/_api/v1/s3/lab-bridge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefix: s3Prefix }),
      });
      const d = await r.json();
      if (!r.ok || d.ok === false) throw new Error(d?.error?.message || `HTTP ${r.status}`);
      setS3BridgeInfo({ ...d, running: false });
      if (!sendLab({
        type: 'lab:bridge-start',
        bridgeToken: d.bridge_token,
        s3Env: d.env,
        endpoint: d.endpoint,
      })) {
        setBusy(false);
        return;
      }
      setStatusMsg('正在浏览器沙箱启动 S3（OPFS 持久化）...');
    } catch (e) {
      setBusy(false);
      setStatusMsg('启动实验 S3 失败：' + e.message);
    }
  };

  const stopLabS3Bridge = () => {
    sendLab({ type: 'lab:bridge-stop' });
  };

  const toBase64 = (buf) => {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
  };

  const runLabTest = async () => {
    const id = selectedRelease;
    if (!id) {
      setStatusMsg('请先选择已上传的版本');
      return;
    }
    setBusy(true);
    setStatusMsg('正在加载 Wasm 并在浏览器实验环境运行...');
    try {
      const r = await fetch(`/_api/v1/releases/${id}/artifact`);
      if (!r.ok) throw new Error(`artifact HTTP ${r.status}`);
      const buf = await r.arrayBuffer();
      const env = JSON.parse(labEnvText || '{}');
      const headers = JSON.parse(reqHeaders || '{}');
      let bodyBase64 = '';
      let bodyText = reqBody;
      if (reqFile) {
        bodyBase64 = toBase64(await reqFile.arrayBuffer());
        bodyText = '';
        if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
          headers['content-type'] = reqFile.type || 'application/octet-stream';
        }
      }
      const sent = sendLab(
        {
          type: 'lab:run',
          runId: String(Date.now()),
          wasmBytes: buf,
          env,
          vars: env,
          request: { method: reqMethod, path: reqPath, headers, body: bodyText, bodyBase64 },
          pattern,
          patterns: manifestRoutes.map((r) => r.pattern),
          timeoutMs: 30000,
        },
        [buf],
      );
      if (!sent) return;
    } catch (e) {
      setBusy(false);
      setStatusMsg('测试失败：' + e.message);
    }
  };

  const runNativePreview = async () => {
    if (!selectedRelease) {
      setStatusMsg('请先选择版本');
      return;
    }
    setBusy(true);
    setStatusMsg('正在服务器原生 Wasmtime 上预览执行...');
    try {
      const r = await fetch(`/_api/v1/releases/${selectedRelease}/preview`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          method: reqMethod,
          body: reqBody,
          headers: JSON.parse(reqHeaders || '{}'),
          vars: {},
        }),
      });
      const d = await r.json();
      setNativeResult(d);
      setStatusMsg('原生预览完成');
    } catch (e) {
      setStatusMsg('原生预览失败：' + e.message);
    } finally {
      setBusy(false);
    }
  };

  const refreshAll = async () => {
    await refreshReleases();
    await refreshManifest();
  };

  const bindRoute = async (targetPattern, artifactRef, forceOverride) => {
    const pat = targetPattern || pattern;
    const art = artifactRef || selectedRelease;
    if (!art) {
      setStatusMsg('请选择要绑定的 Wasm 产物');
      return;
    }
    setBusy(true);
    setStatusMsg('执行编译与生产连接门禁，更新 Manifest...');
    try {
      const r = await fetch('/_api/v1/manifest/routes', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pattern: pat,
          artifact: art,
          force: forceOverride ?? forcePublish,
        }),
      });
      const d = await r.json();
      setPublishResult({ httpStatus: r.status, ...d });
      if (d.ok) {
        await refreshAll();
        setPattern(d.pattern);
        setStatusMsg(`已绑定 ${d.pattern} -> ${d.version_tag || d.hash_short}（Manifest 已原子更新）`);
      } else {
        setStatusMsg(`绑定未通过：${d?.error?.code || r.status} ${d?.error?.message || ''}`);
      }
    } catch (e) {
      setStatusMsg('绑定请求失败：' + e.message);
    } finally {
      setBusy(false);
    }
  };

  const tombstoneRoute = async (targetPattern) => {
    const pat = targetPattern || pattern;
    setBusy(true);
    try {
      const r = await fetch('/_api/v1/manifest/routes/unbind', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pattern: pat }),
      });
      const d = await r.json();
      setPublishResult({ httpStatus: r.status, ...d });
      await refreshAll();
      setStatusMsg(d.ok ? `已写入全 0 哈希记录，废止 pattern ${pat}` : `废止失败：${d?.error?.message || ''}`);
    } finally {
      setBusy(false);
    }
  };

  const doSetSecret = async () => {
    try {
      const r = await fetch('/_api/v1/secrets', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: secretName, value: secretValue }),
      });
      const d = await r.json();
      if (!r.ok || !d.ok) throw new Error(d?.error?.message || `HTTP ${r.status}`);
      setSecretValue('');
      await refreshSecrets();
      setStatusMsg(`已保存密钥 ${secretName}（服务端内存存储，不回显值；优先级低于同名 OS 环境变量）`);
    } catch (e) {
      setStatusMsg('保存密钥失败：' + e.message);
    }
  };

  const doDeleteSecret = async (name) => {
    await fetch(`/_api/v1/secrets/${encodeURIComponent(name)}`, { method: 'DELETE' });
    await refreshSecrets();
  };

  const doQuerySecret = async () => {
    const r = await fetch('/_api/v1/secrets/status', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ names: [querySecretName] }),
    });
    const d = await r.json();
    setQuerySecretStatus(d.secrets?.[0] || null);
  };

  const businessBase = info ? `${location.protocol}//${location.hostname}:${info.business_port}` : '';

  return (
    <div style={{ maxWidth: 1180 }}>
      <h2 cds-text="heading">上传、实验与发布</h2>
      <p style={{ fontSize: 13, color: '#475569' }}>
        流程：上传 Wasm 到 Upload 暂存区（测试） → 浏览器实验 / 原生预览 → Publish 复制到发布构件区并写入 Manifest 规则（同 pattern 覆盖、全 0 哈希记录废止）。
      </p>

      <div style={{ ...cardStyle, background: statusMsg.includes('失败') || statusMsg.includes('未通过') ? '#fef2f2' : '#f8fafc' }}>
        <strong>状态：</strong> {statusMsg}
        {busy && <span style={{ marginLeft: 12, color: '#2563eb' }}>（处理中...）</span>}
      </div>

      <div style={cardStyle}>
        <h3 cds-text="section">1. 上传 Wasm 包</h3>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14 }}>
          <div>
            <label>Worker 名称</label>
            <input style={inputStyle} value={workerName} onChange={(e) => setWorkerName(e.target.value)} />
          </div>
          <div>
            <label>选择 .wasm 文件（暂存区按时间戳+随机数命名）</label>
            <input type="file" accept=".wasm" onChange={(e) => setSelectedFile(e.target.files?.[0] || null)} />
          </div>
          <div>
            <label>注入 Guest 的环境变量 vars（支持 $ENV 运行时引用）</label>
            <textarea style={{ ...inputStyle, minHeight: 130 }} value={varsText} onChange={(e) => setVarsText(e.target.value)} />
          </div>
          <div>
            <label>生产连接配置 connections（逻辑服务名 -&gt; 目标，可用 $ENV）</label>
            <textarea style={{ ...inputStyle, minHeight: 130 }} value={connText} onChange={(e) => setConnText(e.target.value)} />
            <button style={{ ...btnSecondary, marginTop: 6, padding: '4px 10px' }} onClick={() => setConnText(JSON.stringify(DEFAULT_CONNECTIONS, null, 2))}>恢复示例</button>
          </div>
        </div>
        <div style={{ marginTop: 12 }}>
          <button style={btnPrimary} disabled={busy} onClick={doUpload}>上传新版本</button>
        </div>
      </div>

      <div style={cardStyle}>
        <h3 cds-text="section">2. 浏览器实验环境（PGlite + Valkey Wasm）</h3>
        <p style={{ fontSize: 12, color: '#64748b' }}>
          实验环境在独立 loopback origin 与 Web Worker 中运行，每个实例最多 1 个 PG + 1 个 Redis，可同时运行。密钥不会下发到浏览器实验宿主。
        </p>
        <div style={{ marginBottom: 10 }}>
          <label>选择版本 </label>
          <select style={{ ...inputStyle, maxWidth: 520 }} value={selectedRelease} onChange={(e) => loadReleaseLabConfig(e.target.value)}>
            <option value="">-- 选择已上传版本 --</option>
            {stagingList.map((r) => (
              <option key={r.id} value={r.id}>
                [暂存测试] {r.label} · {r.id}
              </option>
            ))}
            {publishedList.map((r) => (
              <option key={r.context_hash} value={r.context_hash}>
                [已发布] {r.version_tag}
              </option>
            ))}
          </select>
        </div>
        <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap', marginBottom: 12 }}>
          <span style={{ fontSize: 13, color: labConnected ? '#15803d' : '#b45309' }}>
            {labConnected ? '● 实验沙箱已连接' : '○ 实验沙箱连接中...'}
          </span>
          <button style={btnSecondary} onClick={reconnectLab}>重载实验沙箱</button>
          <label>PG 存储模式 </label>
          <select
            style={{ ...inputStyle, width: 260 }}
            value={pgStorage}
            onChange={(e) => {
              setPgStorage(e.target.value);
              setStatusMsg('已修改存储模式配置：下次启动实验数据库时生效（重启 PGlite）');
            }}
          >
            <option value="memory">memory（默认临时内存）</option>
            <option value="opfs">opfs（OPFS 持久化）</option>
          </select>
          <label><input type="checkbox" checked={resetDb} onChange={(e) => setResetDb(e.target.checked)} /> 强制重置实验数据</label>
          <label><input type="checkbox" checked={migrateDb} onChange={(e) => setMigrateDb(e.target.checked)} /> 切换模式时尝试迁移 PG 数据（dumpDataDir）</label>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14 }}>
          <div>
            <label>PG 种子 SQL（支持多语句）</label>
            <textarea style={{ ...inputStyle, minHeight: 90 }} value={pgSeed} onChange={(e) => setPgSeed(e.target.value)} />
          </div>
          <div>
            <label>Redis 种子命令（每行一条，支持引号参数或 JSON 数组）</label>
            <textarea style={{ ...inputStyle, minHeight: 90 }} value={redisSeed} onChange={(e) => setRedisSeed(e.target.value)} />
          </div>
          <div style={{ gridColumn: 'span 2' }}>
            <label>实验环境 Guest WASI 环境变量（测试配置，可含实验口令）</label>
            <textarea style={{ ...inputStyle, minHeight: 70 }} value={labEnvText} onChange={(e) => setLabEnvText(e.target.value)} />
          </div>
        </div>
        <div style={{ display: 'flex', gap: 10, marginTop: 12, flexWrap: 'wrap' }}>
          <button style={btnPrimary} disabled={busy} onClick={startLabDb}>启动 / 重启实验环境</button>
          <button style={btnSecondary} disabled={busy} onClick={seedLabDb}>写入种子数据</button>
          <button style={btnSecondary} disabled={busy} onClick={stopLabDb}>停止实验数据库</button>
        </div>

        <hr style={{ margin: '18px 0', border: 'none', borderTop: '1px solid #e2e8f0' }} />
        <h4>在浏览器实验环境运行所选 Wasm</h4>
        <div style={{ display: 'grid', gridTemplateColumns: '110px 1fr 1fr', gap: 10, alignItems: 'end' }}>
          <div>
            <label>Method</label>
            <select style={inputStyle} value={reqMethod} onChange={(e) => setReqMethod(e.target.value)}>
              <option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option><option>PATCH</option>
            </select>
          </div>
          <div>
            <label>Path</label>
            <input style={inputStyle} value={reqPath} onChange={(e) => setReqPath(e.target.value)} />
          </div>
          <div>
            <label>Headers JSON</label>
            <input style={inputStyle} value={reqHeaders} onChange={(e) => setReqHeaders(e.target.value)} />
          </div>
        </div>
        <div style={{ marginTop: 8 }}>
          <label>Request Body</label>
          <textarea style={{ ...inputStyle, minHeight: 60 }} value={reqBody} onChange={(e) => setReqBody(e.target.value)} />
        </div>
        <div style={{ marginTop: 8, display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
          <label>二进制/文件 Body（浏览器实验测试，优先级高于文本）</label>
          <input type="file" onChange={(e) => setReqFile(e.target.files?.[0] || null)} />
          {reqFile && <span style={{ fontSize: 12 }}>{reqFile.name} ({reqFile.size} B) <button onClick={() => setReqFile(null)}>清除</button></span>}
        </div>
        <div style={{ display: 'flex', gap: 10, marginTop: 12 }}>
          <button style={btnPrimary} disabled={busy || !selectedRelease} onClick={runLabTest}>运行浏览器实验测试</button>
          <button style={btnSecondary} disabled={busy || !selectedRelease} onClick={runNativePreview}>在服务器原生 Wasmtime 预览</button>
        </div>
        {labResult && (
          <div style={{ marginTop: 12 }}>
            <strong>浏览器实验结果</strong>：status={labResult.status ?? '-'} ok={String(labResult.ok)} time={labResult.elapsedMs ?? '-'}ms
            <pre style={preStyle}>
              {labResult.ok ? (labResult.bodyText || '') : JSON.stringify(labResult, null, 2)}
              {labResult.stderrText ? `\n--- stderr ---\n${labResult.stderrText}` : ''}
            </pre>
          </div>
        )}
        {nativeResult && (
          <div style={{ marginTop: 12 }}>
            <strong>服务器原生预览结果</strong>
            <pre style={preStyle}>
              {nativeResult.ok ? `HTTP ${nativeResult.status} (${nativeResult.elapsed_ms}ms)\n${nativeResult.body_text}` : JSON.stringify(nativeResult, null, 2)}
            </pre>
          </div>
        )}
      </div>

      <div style={cardStyle}>
        <h3>S3 最小闭环（参考 Swift s3api + RustFS 语义，持久化走 WASI FS 接口）</h3>
        <p style={{ fontSize: 12, color: '#64748b' }}>
          内置 S3 Wasm Worker（源码 <code>crates/s3</code>），支持 Bucket CRUD、Put/Get/Head/Delete、Range、ETag(MD5/分片 MD5-of-MD5s)、ListObjectsV1/V2（prefix/delimiter/分页/encoding-type=url）、CopyObject、Multipart Upload、批量 DeleteObjects 和 SigV4（Header 签名与预签名 URL）鉴权。原生环境保存到本地 <code>.wws/data/s3</code>；浏览器实验保存到 OPFS。
        </p>
        <div style={{ display: 'flex', gap: 10, alignItems: 'end', flexWrap: 'wrap', marginBottom: 10 }}>
          <div style={{ minWidth: 180 }}>
            <label>S3 Endpoint 前缀</label>
            <input style={inputStyle} value={s3Prefix} onChange={(e) => setS3Prefix(e.target.value)} />
          </div>
          <button style={btnPrimary} disabled={busy} onClick={enableNativeS3}>发布并启用原生 S3</button>
          <button style={btnPrimary} disabled={busy || !labConnected} onClick={enableLabS3Bridge}>启动浏览器实验 S3（OPFS）</button>
          <button style={btnSecondary} disabled={!s3BridgeInfo || !s3BridgeInfo.running} onClick={stopLabS3Bridge}>停止实验 S3 桥</button>
        </div>
        {s3NativeInfo && (
          <div style={{ marginBottom: 10, fontSize: 12 }}>
            <strong>原生 S3 端点</strong>：<code>{s3NativeInfo.endpoint}</code>
            <div>AK: <code>{s3NativeInfo.access_key}</code> / SK: <code>{s3NativeInfo.secret_key}</code> / Region: <code>{s3NativeInfo.region}</code> / 数据目录: <code>{s3NativeInfo.host_data_dir}</code></div>
            <div>规则: <code>{s3NativeInfo.patterns?.join(', ')}</code>（短哈希规则已写入 Manifest，可直接在浏览器/命令行通过 S3 客户端测试）</div>
          </div>
        )}
        {s3BridgeInfo && (
          <div style={{ fontSize: 12 }}>
            <strong>浏览器实验 S3 状态</strong>：{s3BridgeInfo.running ? '运行中' : '已停止或未连接'} — 端点 <code>{s3BridgeInfo.endpoint}</code>（AK <code>{s3BridgeInfo.access_key}</code> / SK <code>{s3BridgeInfo.secret_key}</code>）
            <div>后端存储：{s3BridgeInfo.backend}；外部 curl / aws CLI 直接请求 <code>{s3BridgeInfo.endpoint}</code> 会桥接到浏览器内 Wasm 执行并写入 OPFS。</div>
          </div>
        )}
      </div>

      <div style={cardStyle}>
        <h3 cds-text="section">3. Publish 发布映射（纯文本 Manifest 规则）</h3>
        <p style={{ fontSize: 12, color: '#64748b' }}>
          规则格式为 <code>&lt;hash前缀或全0&gt;&lt;空格或Tab&gt;&lt;pattern&gt;</code>。Hash 默认写 git 风格短前缀（起始 7 位，冲突自动加长直到唯一，最长 64），短哈希是长哈希的前缀；Publish 复制到发布构件区（name-64hash.wasm）并覆盖同 pattern 规则；全 0 哈希记录表示废止。Manifest 文件：<code>{info?.manifest_file || '.wws/manifest.txt'}</code>
        </p>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, alignItems: 'end' }}>
          <div>
            <label>URL Pattern（如 /api/items/[id] 或 /blog/[...slug]）</label>
            <input style={inputStyle} value={pattern} onChange={(e) => setPattern(e.target.value)} />
          </div>
          <div>
            <label>要发布的产物（Upload 暂存区 或 已发布构件区）</label>
            <select style={inputStyle} value={selectedRelease} onChange={(e) => loadReleaseLabConfig(e.target.value)}>
              <option value="">-- 选择产物 --</option>
              <optgroup label="Upload 暂存区（测试）">
                {stagingList.map((r) => (
                  <option key={r.id} value={r.id} title={`上下文全哈希 ${r.context_hash}`}>{r.label} · 暂存 {r.id} (短哈希 {r.hash_ref})</option>
                ))}
              </optgroup>
              <optgroup label="已发布构件区">
                {publishedList.map((r) => (
                  <option key={r.context_hash} value={r.context_hash}>{r.version_tag} (短哈希 {r.hash_ref})</option>
                ))}
              </optgroup>
            </select>
          </div>
        </div>
        <div style={{ marginTop: 12, display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <label><input type="checkbox" checked={forcePublish} onChange={(e) => setForcePublish(e.target.checked)} /> 跳过连接健康门禁（记录审计）</label>
          <button style={btnPrimary} disabled={busy || !selectedRelease} onClick={() => bindRoute(pattern, selectedRelease)}>Publish：复制到构件区并覆盖 Pattern 规则</button>
          {publishResult && !publishResult.ok && (
            <button style={btnWarn} disabled={busy} onClick={() => bindRoute(pattern, selectedRelease, true)}>强制发布覆盖</button>
          )}
          <button style={btnSecondary} disabled={busy} onClick={() => tombstoneRoute(pattern)}>废止 Pattern（写全 0 记录）</button>
        </div>
        {publishResult && (
          <div style={{ marginTop: 10 }}>
            <pre style={preStyle}>{JSON.stringify(publishResult, null, 2)}</pre>
            {publishResult.sample_url && (
              <p><a href={`${businessBase}${publishResult.sample_url}`} target="_blank" rel="noreferrer">打开示例链接 {businessBase}{publishResult.sample_url}</a></p>
            )}
          </div>
        )}

        <h4>当前生效规则（全 0 哈希 tombstone 记录保留在文件中但不参与路由）</h4>
        <table cds-table="border:row border:outside" style={{ width: '100%', fontSize: 12 }}>
          <thead><tr><th>URL Pattern</th><th>Manifest 中的 Hash 简写 / 全0</th><th>状态</th><th>操作</th></tr></thead>
          <tbody>
            {manifestRoutes.length === 0 ? (
              <tr><td colSpan={4}>暂无规则</td></tr>
            ) : manifestRoutes.map((r) => (
              <tr key={r.pattern}>
                <td style={{ fontFamily: 'monospace' }}>{r.pattern}</td>
                <td style={{ fontFamily: 'monospace' }} title={r.resolved_hash || r.hash}>{r.hash}{r.version_tag ? ` → ${r.version_tag}` : ''}</td>
                <td>{r.is_tombstone ? '已废止（全0记录）' : (r.active ? '生效' : '哈希未找到构件')}</td>
                <td>
                  <button style={{ ...btnSecondary, padding: '3px 8px', marginRight: 4 }} onClick={() => { if (!r.is_tombstone) setSelectedRelease(r.hash); setPattern(r.pattern); }}>载入到编辑器</button>
                  {!r.is_tombstone && <a style={{ marginLeft: 6 }} href={`${businessBase}${r.sample_url}`} target="_blank" rel="noreferrer">示例链接</a>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>

        <h4>Manifest 文件原始内容（可直接查看/手工编辑格式）</h4>
        <pre style={preStyle}>{manifestText || '（空文件）'}</pre>

        <h4>Upload 暂存产物（测试用，点击选中后可运行浏览器/原生测试）</h4>
        <ul style={{ fontSize: 12 }}>
          {stagingList.map((r) => (
            <li key={r.context_hash} style={{ marginBottom: 4 }}>
              <code title={r.artifact_name}>{r.version_tag}</code>
              <button style={{ ...btnSecondary, padding: '2px 8px', marginLeft: 8 }} onClick={() => { setSelectedRelease(r.context_hash); loadReleaseLabConfig(r.context_hash); }}>选中测试</button>
            </li>
          ))}
        </ul>
      </div>

      {labFrameUrl && (
        <div style={cardStyle}>
          <h3 cds-text="section">实验沙箱隔离视图（跨源 COOP/COEP）</h3>
          <iframe
            ref={labIframeRef}
            src={labFrameUrl}
            title="wws-lab-sandbox"
            allow="cross-origin-isolated"
            style={{ width: '100%', height: 360, border: '1px solid #cbd5e1', borderRadius: 6, background: '#f8fafc' }}
          />
        </div>
      )}

      <div style={cardStyle}>
        <h3 cds-text="section">4. 密钥与环境变量状态（只写，永不回显明文）</h3>
        <p style={{ fontSize: 12, color: '#64748b' }}>优先级：服务器 OS 环境变量 &gt; 面板设置的服务端内存密钥。面板设置的密钥默认在 wws 重启后需重新填写。</p>
        <div style={{ display: 'flex', gap: 10, alignItems: 'end', flexWrap: 'wrap' }}>
          <input style={{ ...inputStyle, width: 240 }} value={secretName} onChange={(e) => setSecretName(e.target.value)} placeholder="密钥名，如 PG_PASSWORD" />
          <input type="password" style={{ ...inputStyle, width: 280 }} value={secretValue} onChange={(e) => setSecretValue(e.target.value)} placeholder="输入新值（只写）" />
          <button style={btnPrimary} onClick={doSetSecret}>保存密钥</button>
        </div>
        <div style={{ display: 'flex', gap: 10, marginTop: 12, alignItems: 'center' }}>
          <input style={{ ...inputStyle, width: 240 }} value={querySecretName} onChange={(e) => setQuerySecretName(e.target.value)} placeholder="查询环境变量是否已配置" />
          <button style={btnSecondary} onClick={doQuerySecret}>检查状态</button>
          {querySecretStatus && <span>已配置：{String(querySecretStatus.configured)} {querySecretStatus.source ? `(${querySecretStatus.source})` : ''}</span>}
        </div>
        <ul>
          {secretsList.map((s) => (
            <li key={s.name} style={{ marginTop: 6 }}>
              <code>{s.name}</code> — 已配置 ({s.source})
              <button style={{ ...btnSecondary, marginLeft: 10, padding: '2px 8px' }} onClick={() => doDeleteSecret(s.name)}>移除面板值</button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

export default LabAndDeploy;
