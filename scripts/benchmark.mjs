#!/usr/bin/env node
/**
 * Reproducible COCOON v4 benchmark reporting p50 / p95 / max distributions:
 * - WASM initialization time
 * - Cold & warm relay startup latency, idle WorkingSet/Private RAM, and idle CPU
 * - Local room creation & full authenticated join (ML-DSA-87 + X25519 + ML-KEM-1024 + welcome_auth)
 * - Sealed-sender ML-DSA-87 signed group message encrypt + verify + decrypt roundtrip
 * - Localhost loopback WebSocket delivery latency through cocoon-relay
 */
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import initWasm, { WasmPendingJoin, WasmRoom } from '../app/src/wasm/cocoon_wasm.js';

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

function stats(arr) {
  const s = [...arr].sort((a, b) => a - b);
  const avg = s.reduce((x, y) => x + y, 0) / Math.max(1, s.length);
  const pick = (p) => s[Math.min(s.length - 1, Math.floor((s.length - 1) * p))] ?? 0;
  return {
    avg: +avg.toFixed(2),
    p50: +pick(0.5).toFixed(2),
    p95: +pick(0.95).toFixed(2),
    max: +(s[s.length - 1] ?? 0).toFixed(2),
  };
}

const createMs = [];
const joinMs = [];
const msgCryptoMs = [];

for (let i = 0; i < 15; i++) {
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
  guest.decrypt_envelope_verified_json(env, now + 35);
  msgCryptoMs.push(performance.now() - s3);

  host.leave_and_wipe();
  host.free();
  guest.leave_and_wipe();
  guest.free();
}

async function measureRelayStart(port) {
  const t0 = performance.now();
  const proc = spawn(relayBin, [], {
    cwd: existsSync(portableDir) ? portableDir : rootDir,
    env: { ...process.env, PORT: String(port), COCOON_NO_BROWSER: '1' },
    stdio: 'ignore',
  });
  let startMs = -1;
  while (performance.now() - t0 < 6000) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/health`);
      if (r.ok) {
        startMs = performance.now() - t0;
        break;
      }
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 10));
  }
  return { proc, startMs };
}

// Cold start then warm start
const first = await measureRelayStart(18789);
first.proc.kill();
await new Promise((r) => setTimeout(r, 150));

const second = await measureRelayStart(18790);
const child = second.proc;
await new Promise((r) => setTimeout(r, 400));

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

const wsDeliveryMs = [];
if (typeof globalThis.WebSocket !== 'undefined' && second.startMs > 0) {
  const wsUrl = `ws://127.0.0.1:18790/ws`;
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
  const completeAttest = async (client) => {
    const firstFrame = await client.next();
    if (firstFrame.t === 'challenge_ready') {
      const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('base64url');
      client.send({ t: 'attest_challenge', version: 41, random_128_bit_nonce: nonce, issued_at_ms: Date.now() });
      return client.next();
    }
    return firstFrame;
  };
  await completeAttest(a);
  await completeAttest(b);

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
  await b.next();
  await b.next();
  const jr = await a.next();
  await a.next();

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

  for (let i = 0; i < 15; i++) {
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
    guest.decrypt_envelope_verified_json(JSON.stringify(rx.envelope), Date.now());
    wsDeliveryMs.push(performance.now() - t0);
  }
  guest.leave_and_wipe();
  guest.free();
  host.leave_and_wipe();
  host.free();
  a.ws.close();
  b.ws.close();
}

child.kill();

console.log(
  JSON.stringify(
    {
      wasmInitMs: +wasmInitMs.toFixed(2),
      relayColdStartMs: +first.startMs.toFixed(2),
      relayWarmStartMs: +second.startMs.toFixed(2),
      relayIdle: relayProc,
      roomCreateMs: stats(createMs),
      roomJoinMs: stats(joinMs),
      signedGroupMsgRoundtripMs: stats(msgCryptoMs),
      localhostWsDeliveryMs: stats(wsDeliveryMs),
    },
    null,
    2,
  ),
);
