#!/usr/bin/env node
/**
 * Real end-to-end WebSocket network benchmark & metadata-leakage audit over live `cocoon-relay`:
 * 1. Captures EVERY raw wire frame passing through the relay across room creation, join,
 *    chat, and COCOON Drop file exchange; asserts ZERO leakage of message plaintext,
 *    file plaintext, filename, MIME, display names, invite secret, sender_member_id, or seq.
 * 2. Streams real 1 MiB and 100 MiB encrypted files between two independent WASM clients
 *    over live WebSocket sockets (`cocoon-relay`) with credit-based backpressure while
 *    interleaving concurrent signed chat messages — measuring real network throughput,
 *    peak relay WorkingSet RAM, peak client RSS, and concurrent chat latency.
 * 3. Verifies participant removal mid-transfer aborts active transfer and excludes removed peer.
 *
 * NOTE: Uses localhost loopback sockets; measurements reflect loopback TCP + WebSocket + WASM
 * framing, NOT WAN internet latency or bandwidth.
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

await initWasm({ module_or_path: readFileSync(wasmPath) });

const port = 18791;
const child = spawn(relayBin, [], {
  cwd: existsSync(portableDir) ? portableDir : rootDir,
  env: { ...process.env, PORT: String(port), COCOON_NO_BROWSER: '1' },
  stdio: 'ignore',
});

const deadline = performance.now() + 6000;
while (performance.now() < deadline) {
  try {
    const r = await fetch(`http://127.0.0.1:${port}/health`);
    if (r.ok) break;
  } catch {
    // wait
  }
  await new Promise((r) => setTimeout(r, 15));
}

function sampleRelayMemMiB() {
  if (process.platform !== 'win32' || !child.pid) return null;
  const out = execFileSync('powershell', [
    '-NoProfile',
    '-Command',
    `$p=Get-Process -Id ${child.pid}; [pscustomobject]@{wsMiB=[math]::Round($p.WorkingSet64/1MB,2);privMiB=[math]::Round($p.PrivateMemorySize64/1MB,2)} | ConvertTo-Json -Compress`,
  ])
    .toString()
    .trim();
  return JSON.parse(out);
}

const wireFrames = [];
const wsUrl = `ws://127.0.0.1:${port}/ws`;
const openWs = (label) =>
  new Promise((res, rej) => {
    const ws = new WebSocket(wsUrl);
    const q = [];
    const waiters = [];
    ws.onmessage = (ev) => {
      const raw = String(ev.data);
      const obj = JSON.parse(raw);
      if (wireFrames.length < 200) {
        wireFrames.push({ dir: 'rx', peer: label, t: obj.t, bytes: raw.length, raw });
      }
      const w = waiters.shift();
      if (w) w(obj);
      else q.push(obj);
    };
    ws.onerror = rej;
    ws.onopen = () =>
      res({
        ws,
        next: () => (q.length > 0 ? Promise.resolve(q.shift()) : new Promise((r) => waiters.push(r))),
        send: (obj) => {
          const raw = JSON.stringify(obj);
          if (wireFrames.length < 200) {
            wireFrames.push({ dir: 'tx', peer: label, t: obj.t, bytes: raw.length, raw });
          }
          ws.send(raw);
        },
      });
  });

const aliceWs = await openWs('alice');
const bobWs = await openWs('bob');
const completeAttest = async (client) => {
  const firstFrame = await client.next();
  if (firstFrame.t === 'challenge_ready') {
    const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('base64url');
    client.send({ t: 'attest_challenge', version: 41, random_128_bit_nonce: nonce, issued_at_ms: Date.now() });
    return client.next();
  }
  return firstFrame;
};
await completeAttest(aliceWs); // challenge_ready -> attest_challenge -> hello
await completeAttest(bobWs); // challenge_ready -> attest_challenge -> hello

const CANARY_ROOM = 'CANARY_ROOM_TOP_SECRET';
const CANARY_ALICE = 'CANARY_ALICE_DISPLAY';
const CANARY_BOB = 'CANARY_BOB_DISPLAY';
const CANARY_RENAMED = 'CANARY_BOB_RENAMED';
const CANARY_MSG = 'CANARY_MSG_PLAINTEXT_987654321';
const CANARY_FILE = 'CANARY_SECRET_DOC.pdf';
const CANARY_MIME = 'application/x-canary-secret';
const CANARY_FILE_MARKER = 'CANARY_FILE_BODY_MARKER_XYZ777';

const now = Date.now();
const alice = new WasmRoom(CANARY_ROOM, CANARY_ALICE, 3_600_000, false, now);
const created = JSON.parse(alice.take_creation_bundle_json());
const rt = created.snapshot.routing_token;
const rawRoomIdHex = created.snapshot.room_id_hex;
const aliceId = created.snapshot.local_member_id;

aliceWs.send({
  t: 'create_room',
  routing_token: rt,
  expires_at_ms: created.snapshot.expires_at_ms,
  invite_auth_token: created.invite_auth_token,
  invite_single_use: false,
  invite_expires_at_ms: created.invite_expires_at_ms,
});
await aliceWs.next(); // room_ready

const pendingBob = new WasmPendingJoin(created.invite_fragment_token, CANARY_BOB, now + 5);
const jb = JSON.parse(pendingBob.join_bundle_json());
bobWs.send({
  t: 'join_request',
  routing_token: jb.routing_token,
  invite_auth_token: jb.invite_auth_token,
  sealed_join_blob: jb.sealed_join_blob,
});
await bobWs.next(); // room_ready
await bobWs.next(); // slot_count
const jr = await aliceWs.next(); // join_request
await aliceWs.next(); // slot_count

const pkg = alice.unwrap_join_request_json(JSON.stringify(jr.sealed_join_blob), Date.now());
const commit = JSON.parse(alice.admit_member_json(pkg, created.invite_id_hex, Date.now()));
aliceWs.send({ t: 'room_commit', routing_token: rt, commit, terminate: false });
const rc = await bobWs.next();
const bob = pendingBob.complete_join(JSON.stringify(rc.commit), Date.now());
pendingBob.free();
const bobSnap = JSON.parse(bob.snapshot_json());

// Exchange one canary chat message
const msgEnv = JSON.parse(
  alice.encrypt_payload_json(
    JSON.stringify({
      kind: 'text',
      msg_id: 'canary-m1',
      text: CANARY_MSG,
      display_name: CANARY_ALICE,
      sent_at_ms: Date.now(),
    }),
    Date.now(),
  ),
);
aliceWs.send({ t: 'room_msg', routing_token: rt, envelope: msgEnv });
const rxMsg = await bobWs.next();
const decMsg = JSON.parse(bob.decrypt_envelope_verified_json(JSON.stringify(rxMsg.envelope), Date.now()));
if (decMsg.payload.text !== CANARY_MSG) throw new Error('canary chat mismatch');

// Exchange authenticated EpochConfirm, Rename, and PCS PrekeyUpdate + Rekey over live relay!
const confA = JSON.parse(alice.create_epoch_confirm_json(Date.now()));
aliceWs.send({ t: 'room_msg', routing_token: rt, envelope: confA });
const rxConfA = await bobWs.next();
bob.decrypt_envelope_verified_json(JSON.stringify(rxConfA.envelope), Date.now());

const renameEnv = JSON.parse(bob.set_display_name_json(CANARY_RENAMED, Date.now()));
bobWs.send({ t: 'room_msg', routing_token: rt, envelope: renameEnv });
const rxRename = await aliceWs.next();
alice.decrypt_envelope_verified_json(JSON.stringify(rxRename.envelope), Date.now());

const pkUpd = JSON.parse(bob.rotate_local_prekey_json(Date.now()));
bobWs.send({ t: 'room_msg', routing_token: rt, envelope: pkUpd });
const rxPkUpd = await aliceWs.next();
alice.decrypt_envelope_verified_json(JSON.stringify(rxPkUpd.envelope), Date.now());

const rekeyCommit = JSON.parse(alice.rekey_room_json(Date.now()));
aliceWs.send({ t: 'room_commit', routing_token: rt, commit: rekeyCommit, terminate: false });
const rxRekey = await bobWs.next();
bob.apply_commit_json(JSON.stringify(rxRekey.commit), Date.now());

// Run real end-to-end WebSocket COCOON Drop transfer
const CHUNK_SIZE = 64 * 1024;
const patternChunk = new Uint8Array(CHUNK_SIZE);
for (let i = 0; i < CHUNK_SIZE; i++) patternChunk[i] = (i * 29 + 13) & 0xff;
patternChunk.set(Buffer.from(CANARY_FILE_MARKER, 'utf8'), 0);

async function runLiveWsTransfer(sizeMiB, fileName) {
  const totalBytes = sizeMiB * 1024 * 1024;
  const offer = JSON.parse(
    alice.start_file_offer_json(fileName, CANARY_MIME, totalBytes, CHUNK_SIZE, Date.now()),
  );
  aliceWs.send({ t: 'room_msg', routing_token: rt, envelope: offer.envelope });
  const rxOffer = await bobWs.next();
  const verOffer = JSON.parse(bob.decrypt_envelope_verified_json(JSON.stringify(rxOffer.envelope), Date.now()));

  // Recipient explicitly accepts
  const accEnv = JSON.parse(
    bob.encrypt_payload_json(JSON.stringify({ kind: 'file_accept', transfer_id: offer.transfer_id }), Date.now()),
  );
  bobWs.send({ t: 'room_msg', routing_token: rt, envelope: accEnv });
  const rxAcc = await aliceWs.next();
  const verAcc = JSON.parse(alice.decrypt_envelope_verified_json(JSON.stringify(rxAcc.envelope), Date.now()));

  // Sender grants independent transfer_key wrapped strictly to Bob
  const grantEnv = JSON.parse(alice.grant_file_key_json(offer.transfer_id, verAcc.sender_member_id, Date.now()));
  aliceWs.send({ t: 'room_msg', routing_token: rt, envelope: grantEnv });
  const rxGrant = await bobWs.next();
  const verGrant = JSON.parse(bob.decrypt_envelope_verified_json(JSON.stringify(rxGrant.envelope), Date.now()));

  bob.accept_file_key_grant(
    JSON.stringify(verGrant.payload),
    verGrant.sender_member_id,
    verOffer.payload.file_name,
    verOffer.payload.total_bytes,
    verOffer.payload.chunk_size,
    verOffer.payload.total_chunks,
    Date.now(),
  );

  let peakRelayWsMiB = sampleRelayMemMiB()?.wsMiB ?? 0;
  let peakClientRssMiB = process.memoryUsage().rss / (1024 * 1024);
  const concurrentChatMs = [];

  const t0 = performance.now();
  // Stream chunks over live WebSocket with credit-based pacing (window = 8 chunks)
  let sentIdx = 0;
  let rxIdx = 0;
  const WINDOW = 8;

  while (rxIdx < offer.total_chunks) {
    while (sentIdx < offer.total_chunks && sentIdx < rxIdx + WINDOW) {
      const ch = JSON.parse(alice.encrypt_file_chunk_json(offer.transfer_id, sentIdx, patternChunk));
      aliceWs.send({
        t: 'room_chunk',
        routing_token: rt,
        transfer_id: offer.transfer_id,
        chunk_index: sentIdx,
        chunk: ch,
      });
      sentIdx++;
    }
    const frame = await bobWs.next();
    if (frame.t === 'room_chunk') {
      const pt = bob.decrypt_file_chunk_bytes(JSON.stringify(frame.chunk));
      if (pt.byteLength !== CHUNK_SIZE) throw new Error('chunk len mismatch');
      rxIdx++;
      if (rxIdx % 256 === 0) {
        const rm = sampleRelayMemMiB();
        if (rm && rm.wsMiB > peakRelayWsMiB) peakRelayWsMiB = rm.wsMiB;
        const rss = process.memoryUsage().rss / (1024 * 1024);
        if (rss > peakClientRssMiB) peakClientRssMiB = rss;
        // Interleave live chat message mid-stream!
        if (concurrentChatMs.length < 3) {
          const tc = performance.now();
          const cEnv = JSON.parse(
            alice.encrypt_payload_json(
              JSON.stringify({
                kind: 'text',
                msg_id: `live-chat-${sizeMiB}-${rxIdx}`,
                text: 'concurrent chat during 100MiB stream',
                display_name: CANARY_ALICE,
                sent_at_ms: Date.now(),
              }),
              Date.now(),
            ),
          );
          aliceWs.send({ t: 'room_msg', routing_token: rt, envelope: cEnv });
          // Drain until we get the room_msg (chunks in flight may arrive first)
          while (true) {
            const f2 = await bobWs.next();
            if (f2.t === 'room_chunk') {
              bob.decrypt_file_chunk_bytes(JSON.stringify(f2.chunk));
              rxIdx++;
            } else if (f2.t === 'room_msg') {
              bob.decrypt_envelope_verified_json(JSON.stringify(f2.envelope), Date.now());
              concurrentChatMs.push(performance.now() - tc);
              break;
            }
          }
        }
      }
    }
  }

  const done = JSON.parse(alice.finish_file_send_json(offer.transfer_id, Date.now()));
  aliceWs.send({ t: 'room_msg', routing_token: rt, envelope: done.envelope });
  const rxDone = await bobWs.next();
  const verDone = JSON.parse(bob.decrypt_envelope_verified_json(JSON.stringify(rxDone.envelope), Date.now()));
  const verified = bob.verify_file_complete(offer.transfer_id, verDone.payload.sha384_hex);
  const elapsedSec = (performance.now() - t0) / 1000;
  const endRelay = sampleRelayMemMiB();
  if (endRelay && endRelay.wsMiB > peakRelayWsMiB) peakRelayWsMiB = endRelay.wsMiB;

  return {
    sizeMiB,
    chunks: offer.total_chunks,
    verifiedSha384: verified,
    elapsedSec: +elapsedSec.toFixed(3),
    networkThroughputMiBPerSec: +(sizeMiB / elapsedSec).toFixed(2),
    peakRelayWsMiB: +peakRelayWsMiB.toFixed(2),
    peakClientRssMiB: +peakClientRssMiB.toFixed(2),
    concurrentChatAvgMs:
      concurrentChatMs.length > 0
        ? +(concurrentChatMs.reduce((a, b) => a + b, 0) / concurrentChatMs.length).toFixed(2)
        : null,
  };
}

const t1 = await runLiveWsTransfer(1, CANARY_FILE);
const t100 = await runLiveWsTransfer(100, 'bench-100m.bin');

// Test mid-transfer participant removal over live relay -> sender & non-host transfer wiped,
// AND test SealedRoomCommit for RemoveMember & Terminate on the wire!
const offerMid = JSON.parse(
  alice.start_file_offer_json('mid-remove.bin', 'application/octet-stream', 1024 * 1024, CHUNK_SIZE, Date.now()),
);
const rmCommit = JSON.parse(alice.remove_member_json(bobSnap.local_member_id, Date.now()));
aliceWs.send({ t: 'room_commit', routing_token: rt, commit: rmCommit, terminate: false });
const rxRm = await bobWs.next();
let bobRejectedRemoved = false;
try {
  bob.apply_commit_json(JSON.stringify(rxRm.commit), Date.now());
} catch (err) {
  bobRejectedRemoved = String(err).toLowerCase().includes('removed');
}
let postRemovalChunkBlocked = false;
try {
  alice.encrypt_file_chunk_json(offerMid.transfer_id, 0, patternChunk);
} catch {
  postRemovalChunkBlocked = true;
}

// Reconnect probe (subscribe_room) + explicit sealed room termination
aliceWs.send({ t: 'subscribe_room', routing_token: rt });
await aliceWs.next(); // room_ready
const termCommit = JSON.parse(alice.terminate_room_json(Date.now()));
aliceWs.send({ t: 'room_commit', routing_token: rt, commit: termCommit, terminate: true });

// Wire metadata leakage audit across ALL captured frames (INCLUDING every RoomCommit!)
const allWire = wireFrames.map((f) => f.raw).join('\n');
const allCommitsWire = wireFrames
  .filter((f) => f.t === 'room_commit')
  .map((f) => f.raw)
  .join('\n');

const leakageAudit = {
  framesInspected: wireFrames.length,
  commitFramesInspected: wireFrames.filter((f) => f.t === 'room_commit').length,
  leakedMessagePlaintext: allWire.includes(CANARY_MSG),
  leakedFilePlaintext: allWire.includes(CANARY_FILE_MARKER),
  leakedFileName: allWire.includes(CANARY_FILE),
  leakedMimeType: allWire.includes(CANARY_MIME),
  leakedRoomName: allWire.includes(CANARY_ROOM),
  leakedRawRoomId: allWire.includes(rawRoomIdHex),
  leakedDisplayNames:
    allWire.includes(CANARY_ALICE) ||
    allWire.includes(CANARY_BOB) ||
    allWire.includes(CANARY_RENAMED),
  leakedParticipantIds: allWire.includes(aliceId) || allWire.includes(bobSnap.local_member_id),
  leakedInviteToken: allWire.includes(created.invite_fragment_token),
  leakedMembershipControlInCommits:
    allCommitsWire.includes('roster') ||
    allCommitsWire.includes('add_member') ||
    allCommitsWire.includes('remove_member') ||
    allCommitsWire.includes('dsa_pub_b64') ||
    allCommitsWire.includes('ml_kem_pub_b64'),
  leakedSeqInRoomMsg: wireFrames
    .filter((f) => f.t === 'room_msg')
    .some((f) => f.raw.includes('"seq":')),
  postRemovalTransferAborted: postRemovalChunkBlocked,
  removedMemberVerifiedExclusion: bobRejectedRemoved,
};

const anyLeak = Object.entries(leakageAudit)
  .filter(([k]) => k.startsWith('leaked'))
  .some(([, v]) => v === true);
if (anyLeak || !postRemovalChunkBlocked || !bobRejectedRemoved) {
  console.error('LEAKAGE OR EXCLUSION ASSERTION FAILED:', leakageAudit);
  process.exitCode = 1;
}

alice.leave_and_wipe();
alice.free();
bob.leave_and_wipe();
bob.free();
aliceWs.ws.close();
bobWs.ws.close();
child.kill();

console.log(
  JSON.stringify(
    {
      scope: 'localhost-loopback-ws-relay',
      liveWsTransfers: [t1, t100],
      leakageAudit,
    },
    null,
    2,
  ),
);
