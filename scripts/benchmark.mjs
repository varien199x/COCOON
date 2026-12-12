#!/usr/bin/env node
/**
 * Reproducible COCOON v4 benchmark measuring:
 * - WASM initialization time
 * - Room creation & full cryptographic join latency (ML-DSA-87 + X25519 + ML-KEM-1024)
 * - Triple Ratchet handshake latency
 * - Padded XChaCha20-Poly1305 message encrypt + decrypt roundtrip latency
 * - Live WebSocket message delivery latency through cocoon-relay
 * - Relay cold startup time, idle WorkingSet/Private RAM, and idle CPU
 */
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import initWasm, {
  run_wasm_crypto_selftest_json,
  WasmPendingJoin,
  WasmRoom,
} from '../app/src/wasm/cocoon_wasm.js';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const wasmPath = join(rootDir, 'app', 'src', 'wasm', 'cocoon_wasm_bg.wasm');
const binName = process.platform === 'win32' ? 'cocoon-relay.exe' : 'cocoon-relay';
const portableDir = join(rootDir, 'dist-portable');
const relayBin = existsSync(join(portableDir, binName))
  ? join(portableDir, binName)
  : join(rootDir, 'target', 'release', binName);

const tInit = performance.now();
await initWasm({ module_or_path: readFileSync(wasmPath) });
const wasmInitMs = performance.now() - tInit;

const createMs = [];
const joinMs = [];
const msgCryptoMs = [];
const hsMs = [];

for (let i = 0; i < 10; i++) {
  const now = Date.now();
  const s1 = performance.now();
  const host = new WasmRoom('Bench', 'Host', 300_000, false, now);
  const created = JSON.parse(host.take_creation_bundle_json());
  createMs.push(performance.now() - s1);

  const s2 = performance.now();
  const pending = new WasmPendingJoin(created.invite_fragment_token, 'Guest', now + 5);
  const jb = JSON.parse(pending.join_bundle_json());
  const pkg = host.unwrap_join_request_json(JSON.stringify(jb.sealed_join_blob), now + 10);
  const commit = host.admit_member_json(pkg, created.invite_id_hex, now + 15);
  const guest = pending.complete_join(commit, now + 20);
  pending.free();
  joinMs.push(performance.now() - s2);

  const s3 = performance.now();
  const env = host.encrypt_payload_json(
    JSON.stringify({
      kind: 'text',
      msg_id: `m-${i}`,
      text: 'hello benchmark message',
      display_name: 'Host',
      sent_at_ms: now + 30,
    }),
    now + 30,
  );
  guest.decrypt_envelope_json(env, now + 35);
  msgCryptoMs.push(performance.now() - s3);

  const s4 = performance.now();
  run_wasm_crypto_selftest_json(now);
  hsMs.push(performance.now() - s4);

  host.leave_and_wipe();
  host.free();
  guest.leave_and_wipe();
  guest.free();
}

const port = 18789;
const tCold = performance.now();
const child = spawn(relayBin, [], {
  cwd: existsSync(portableDir) ? portableDir : rootDir,
  env: { ...process.env, PORT: String(port), COCOON_NO_BROWSER: '1' },
  stdio: 'ignore',
});

let coldStartMs = -1;
while (performance.now() - tCold < 6000) {
  try {
    const r = await fetch(`http://127.0.0.1:${port}/health`);
    if (r.ok) {
      coldStartMs = performance.now() - tCold;
      break;
    }
  } catch {
    // retry until listening
  }
  await new Promise((r) => setTimeout(r, 10));
}

await new Promise((r) => setTimeout(r, 500));

let relayProc = { wsMiB: null, privMiB: null, cpuSec: null };
if (process.platform === 'win32' && child.pid) {
  const out = execFileSync('powershell', [
    '-NoProfile',
    '-Command',
    `$p=Get-Process -Id ${child.pid}; [pscustomobject]@{wsMiB=[math]::Round($p.WorkingSet64/1MB,2);privMiB=[math]::Round($p.PrivateMemorySize64/1MB,2);cpuSec=[math]::Round($p.CPU,4)} | ConvertTo-Json -Compress`,
  ])
    .toString()
    .trim();
  relayProc = JSON.parse(out);
}

// Measure live end-to-end WS message delivery latency (Node 24 native WebSocket)
const wsDeliveryMs = [];
if (typeof globalThis.WebSocket !== 'undefined' && coldStartMs > 0) {
  const wsUrl = `ws://127.0.0.1:${port}/ws`;
  const openWs = () =>
    new Promise((resolveWs, rejectWs) => {
      const ws = new WebSocket(wsUrl);
      const q = [];
      const waiters = [];
      ws.onmessage = (ev) => {
        const msg = JSON.parse(String(ev.data));
        const w = waiters.shift();
        if (w) w(msg);
        else q.push(msg);
      };
      ws.onerror = rejectWs;
      ws.onopen = () =>
        resolveWs({
          ws,
          next: () =>
            q.length > 0
              ? Promise.resolve(q.shift())
              : new Promise((res) => waiters.push(res)),
          send: (obj) => ws.send(JSON.stringify(obj)),
        });
    });

  const a = await openWs();
  const b = await openWs();
  await a.next();
  await b.next();

  const now = Date.now();
  const host = new WasmRoom('WsBench', 'Host', 300_000, false, now);
  const created = JSON.parse(host.take_creation_bundle_json());
  a.send({
    t: 'create_room',
    routing_token: created.snapshot.routing_token,
    expires_at_ms: created.snapshot.expires_at_ms,
    invite_auth_token: created.invite_auth_token,
    invite_single_use: false,
    invite_expires_at_ms: created.invite_expires_at_ms,
  });
  await a.next();

  const pending = new WasmPendingJoin(created.invite_fragment_token, 'Guest', now + 5);
  const jb = JSON.parse(pending.join_bundle_json());
  b.send({
    t: 'join_request',
    routing_token: jb.routing_token,
    invite_auth_token: jb.invite_auth_token,
    sealed_join_blob: jb.sealed_join_blob,
  });
  await b.next(); // room_ready
  await b.next(); // slot_count
  const jr = await a.next(); // join_request
  await a.next(); // slot_count

  try {
    const pkg = host.unwrap_join_request_json(JSON.stringify(jr.sealed_join_blob), Date.now());
    const commit = JSON.parse(host.admit_member_json(pkg, created.invite_id_hex, Date.now()));
    a.send({
      t: 'room_commit',
      routing_token: created.snapshot.routing_token,
      commit,
      terminate: false,
    });
    const rc = await b.next();
    const guest = pending.complete_join(JSON.stringify(rc.commit), Date.now());
    pending.free();

    for (let i = 0; i < 10; i++) {
      const t0 = performance.now();
      const env = JSON.parse(
        host.encrypt_payload_json(
          JSON.stringify({
            kind: 'text',
            msg_id: `ws-${i}`,
            text: `live ws payload ${i}`,
            display_name: 'Host',
            sent_at_ms: Date.now(),
          }),
          Date.now(),
        ),
      );
      a.send({ t: 'room_msg', routing_token: created.snapshot.routing_token, envelope: env });
      const rx = await b.next();
      guest.decrypt_envelope_json(JSON.stringify(rx.envelope), Date.now());
      wsDeliveryMs.push(performance.now() - t0);
    }
    guest.leave_and_wipe();
    guest.free();
  } catch (err) {
    console.error('[benchmark] live WS join/delivery error:', String(err));
  }
  host.leave_and_wipe();
  host.free();
  a.ws.close();
  b.ws.close();
}

child.kill();

const avg = (arr) => +(arr.reduce((x, y) => x + y, 0) / Math.max(1, arr.length)).toFixed(2);
const report = {
  wasmInitMs: +wasmInitMs.toFixed(2),
  coldStartMs: +coldStartMs.toFixed(2),
  relayIdle: relayProc,
  roomCreateAvgMs: avg(createMs),
  roomJoinAvgMs: avg(joinMs),
  tripleRatchetHandshakeAvgMs: avg(hsMs),
  msgCryptoRoundtripAvgMs: avg(msgCryptoMs),
  liveWsDeliveryAvgMs: avg(wsDeliveryMs),
};
console.log(JSON.stringify(report, null, 2));
