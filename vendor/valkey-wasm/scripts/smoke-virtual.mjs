// Smoke test for prebuilt/valkey.wasm using an in-memory virtual socket bridge.
// No real TCP ports are opened: virtual clients push RESP bytes into host_read
// queues and receive host_write output from per-connection buffers.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WASI } from 'node:wasi';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const wasmBytes = fs.readFileSync(path.join(root, 'prebuilt/valkey.wasm'));

const HOST_FD_BASE = 4096;
const AE_READABLE = 1;
const AE_WRITABLE = 2;

let nextFd = HOST_FD_BASE;
const socks = new Map();
const listeners = new Map();
const clientOut = new Map();

const module = await WebAssembly.compile(wasmBytes);
const wasi = new WASI({
  version: 'preview1',
  args: ['valkey-server'],
  env: {},
  preopens: {},
});
const longjmpTag = new WebAssembly.Tag({ parameters: ['i32'] });

const host = {
  socket() {
    return nextFd++;
  },
  listen(fd, port) {
    listeners.set(fd, { port, pending: [] });
    return 0;
  },
  accept(lfd) {
    const l = listeners.get(lfd);
    return l && l.pending.length ? l.pending.shift() : -1;
  },
  read(fd, ptr, len) {
    const s = socks.get(fd);
    if (!s) return -1;
    const dv = new DataView(instance.exports.memory.buffer);
    let written = 0;
    while (written < len && s.chunks.length) {
      const head = s.chunks[0];
      const n = Math.min(head.length - s.off, len - written);
      new Uint8Array(instance.exports.memory.buffer, ptr + written, n).set(
        head.subarray(s.off, s.off + n),
      );
      s.off += n;
      written += n;
      if (s.off >= head.length) {
        s.chunks.shift();
        s.off = 0;
      }
    }
    void dv;
    return written > 0 ? written : s.eof ? 0 : -1;
  },
  write(fd, ptr, len) {
    const out = clientOut.get(fd);
    if (!out) return -1;
    out.push(new Uint8Array(instance.exports.memory.buffer, ptr, len).slice());
    return len;
  },
  close(fd) {
    socks.delete(fd);
    for (const [cfd] of clientOut) {
      if (cfd === fd) clientOut.delete(cfd);
    }
  },
  poll(interestPtr, count, firedPtr, max) {
    const mem = new DataView(instance.exports.memory.buffer);
    let fired = 0;
    for (let i = 0; i < count && fired < max; i++) {
      const fd = mem.getInt32(interestPtr + i * 8, true);
      const mask = mem.getInt32(interestPtr + i * 8 + 4, true);
      let ready = 0;
      const l = listeners.get(fd);
      if (l) {
        if (mask & AE_READABLE && l.pending.length) ready |= AE_READABLE;
      } else {
        const s = socks.get(fd);
        if (s) {
          if (mask & AE_READABLE && (s.chunks.length || s.eof)) ready |= AE_READABLE;
          if (mask & AE_WRITABLE && !s.backpressured) ready |= AE_WRITABLE;
        }
      }
      if (ready) {
        mem.setInt32(firedPtr + fired * 8, fd, true);
        mem.setInt32(firedPtr + fired * 8 + 4, ready, true);
        fired++;
      }
    }
    return fired;
  },
};

const instance = await WebAssembly.instantiate(module, {
  wasi_snapshot_preview1: wasi.wasiImport,
  host,
  env: { __c_longjmp: longjmpTag },
});
wasi.initialize(instance);
instance.exports.rk_boot(6379);

function pump() {
  for (let i = 0; i < 500; i++) {
    if (instance.exports.rk_step() === 0) break;
  }
}
pump();

function respEncode(args) {
  let s = `*${args.length}\r\n`;
  for (const a of args) {
    s += `$${a.length}\r\n${a}\r\n`;
  }
  return new TextEncoder().encode(s);
}

function connect() {
  const lisEntry = [...listeners.entries()][0];
  const cfd = nextFd++;
  socks.set(cfd, { chunks: [], off: 0, eof: false, backpressured: false });
  clientOut.set(cfd, []);
  lisEntry[1].pending.push(cfd);
  pump();
  return cfd;
}

async function exec(fd, args, waitMs = 30) {
  const bytes = respEncode(args);
  socks.get(fd).chunks.push(bytes);
  pump();
  await new Promise((r) => setTimeout(r, waitMs));
  pump();
  const out = clientOut.get(fd).splice(0);
  return out.map((u) => new TextDecoder().decode(u)).join('');
}

function assertContains(label, actual, expected) {
  if (!actual.includes(expected)) {
    throw new Error(`${label}: expected ${JSON.stringify(expected)} in ${JSON.stringify(actual)}`);
  }
  console.log(`PASS ${label}: ${JSON.stringify(actual)}`);
}

const c = connect();
assertContains('PING', await exec(c, ['PING']), '+PONG\r\n');
assertContains('SET', await exec(c, ['SET', 'foo', 'bar']), '+OK\r\n');
assertContains('GET', await exec(c, ['GET', 'foo']), '$3\r\nbar\r\n');
await exec(c, ['SET', 'f', '0']);
assertContains('INCRBYFLOAT 1', await exec(c, ['INCRBYFLOAT', 'f', '1.25']), '$4\r\n1.25\r\n');
assertContains('INCRBYFLOAT 2', await exec(c, ['INCRBYFLOAT', 'f', '1.25']), '$3\r\n2.5\r\n');
assertContains('EVAL GET', await exec(c, ['EVAL', "return redis.call('GET', KEYS[1])", '1', 'foo']), '$3\r\nbar\r\n');
assertContains('EVAL longjmp error', await exec(c, ['EVAL', "error('boom-test')", '0']), 'boom-test');
assertContains('MULTI 1', await exec(c, ['MULTI']), '+OK\r\n');
assertContains('MULTI 2', await exec(c, ['SET', 'txk', '1']), '+QUEUED\r\n');
assertContains('EXEC', await exec(c, ['EXEC']), '*1\r\n+OK\r\n');
assertContains('XADD', await exec(c, ['XADD', 'mystream', '*', 'k', 'v']), '$');
assertContains('XLEN', await exec(c, ['XLEN', 'mystream']), ':1\r\n');
assertContains('BLPOP timeout', await exec(c, ['BLPOP', 'empty_q', '0.1'], 350), '*-1');

console.log('VALKEY_VIRTUAL_BRIDGE_SMOKE_PASS');
process.exit(0);
