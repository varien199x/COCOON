import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { readTourCompleted, TOUR_STORAGE_KEY, writeTourCompleted } from '../components/TourTooltip';
import { classifyReachability, LOCAL_MESH_URL } from './transport';
import initWasm, {
  export_archive_passphrase_json,
  export_archive_recovery_json,
  generate_archive_recovery_secret,
  inspect_invite_token_json,
  open_archive_json,
  protocol_info_json,
  sanitize_filename_wasm,
  WasmPendingJoin,
  WasmRoom,
} from '../wasm/cocoon_wasm.js';

describe('COCOON v4 Rust/WASM Production Engine & Adversarial Regressions', () => {
  beforeAll(async () => {
    const wasmBytes = readFileSync(resolve(__dirname, '../wasm/cocoon_wasm_bg.wasm'));
    await initWasm({ module_or_path: wasmBytes });
  });

  it('exposes production protocol info without unexercised research exports', () => {
    const info = JSON.parse(protocol_info_json()) as { version: number; suite_id: string };
    expect(info.version).toBe(4);
    expect(info.suite_id).toContain('ML-KEM-1024');
    expect(info.suite_id).toContain('ML-DSA-87');
  });

  it('roundtrips RoomCommit through JavaScript JSON.parse/JSON.stringify losslessly (52-bit key_id regression) and enforces removal exclusion', () => {
    const now = Date.now();
    const host = new WasmRoom('WASM Test Room', 'Host', 300_000, false, now);
    const created = JSON.parse(host.take_creation_bundle_json()) as {
      invite_fragment_token: string;
      invite_id_hex: string;
      snapshot: {
        epoch: number;
        routing_token: string;
        local_member_id: string;
        members: Array<{ key_id: number }>;
      };
    };
    expect(created.invite_fragment_token.length).toBeLessThanOrEqual(96);
    expect(Number.isSafeInteger(created.snapshot.members[0].key_id)).toBe(true);

    const inspected = JSON.parse(
      inspect_invite_token_json(`https://cocoon.local/#room=${created.invite_fragment_token}`),
    ) as { routing_token: string };
    expect(inspected.routing_token).toBe(created.snapshot.routing_token);

    // Joiner prepares encrypted join blob in separate WASM handle
    const pending = new WasmPendingJoin(created.invite_fragment_token, 'Alice', now + 10);
    const joinBundle = JSON.parse(pending.join_bundle_json()) as {
      sealed_join_blob: Record<string, unknown>;
      member_id: string;
    };
    expect(JSON.stringify(joinBundle.sealed_join_blob)).not.toContain('Alice');

    // Host unwraps & admits Alice; verify SealedRoomCommit conceals ALL sensitive metadata on wire!
    const pkgJson = host.unwrap_join_request_json(JSON.stringify(joinBundle.sealed_join_blob), now + 20);
    const commitRaw = host.admit_member_json(pkgJson, created.invite_id_hex, now + 30);
    expect(commitRaw).not.toContain('WASM Test Room');
    expect(commitRaw).not.toContain('Host');
    expect(commitRaw).not.toContain('Alice');
    expect(commitRaw).not.toContain(created.snapshot.local_member_id);
    expect(commitRaw).not.toContain(joinBundle.member_id);
    expect(commitRaw).not.toContain('roster');
    const commitObj = JSON.parse(commitRaw) as {
      v: number;
      epoch: number;
      key_wraps: Array<{ recipient_tag_b64: string }>;
      sealed_commit_ct_b64: string;
    };
    expect(commitObj.key_wraps.length).toBe(1);
    expect(typeof commitObj.sealed_commit_ct_b64).toBe('string');
    const commitRoundtripped = JSON.stringify(commitObj);

    // Concurrent joiner safety: a second PendingJoin MUST NOT be consumed if Alice's commit arrives first
    const pendingBob = new WasmPendingJoin(created.invite_fragment_token, 'Bob', now + 35);
    expect(() => pendingBob.complete_join(commitRoundtripped, now + 36)).toThrow();

    // Alice completes join from the JS-roundtripped sealed commit JSON
    const alice = pending.complete_join(commitRoundtripped, now + 40);
    pending.free();
    expect(host.room_safety_fingerprint()).toBe(alice.room_safety_fingerprint());

    // Bob's pending join is STILL valid and joins cleanly on Epoch 3!
    const bobBundle = JSON.parse(pendingBob.join_bundle_json()) as {
      sealed_join_blob: Record<string, unknown>;
      member_id: string;
    };
    const bobPkgJson = host.unwrap_join_request_json(JSON.stringify(bobBundle.sealed_join_blob), now + 41);
    const commitE3 = host.admit_member_json(bobPkgJson, created.invite_id_hex, now + 42);
    alice.apply_commit_json(commitE3, now + 43);
    const bob = pendingBob.complete_join(commitE3, now + 43);
    pendingBob.free();

    // Authenticated EpochConfirm updates confirmed_member_ids
    const confHost = host.create_epoch_confirm_json(now + 44);
    alice.decrypt_envelope_verified_json(confHost, now + 45);
    const aliceSnapConf = JSON.parse(alice.snapshot_json()) as { confirmed_member_ids: string[] };
    expect(aliceSnapConf.confirmed_member_ids).toContain(created.snapshot.local_member_id);

    // Host encrypts padded message -> JS JSON roundtrip -> Alice decrypts
    const envObj = JSON.parse(
      host.encrypt_payload_json(
        JSON.stringify({
          kind: 'text',
          msg_id: 'm1',
          text: 'Hello from Rust WASM',
          display_name: 'Host',
          sent_at_ms: now + 50,
        }),
        now + 50,
      ),
    );
    expect(JSON.stringify(envObj)).not.toContain('Hello from Rust WASM');
    const dec = JSON.parse(alice.decrypt_envelope_json(JSON.stringify(envObj), now + 60)) as {
      kind: string;
      text: string;
    };
    expect(dec.kind).toBe('text');
    expect(dec.text).toBe('Hello from Rust WASM');

    // Alice rotates her ephemeral prekey via signed PrekeyUpdate; Host sequences epoch 4 cleanly
    const prekeyUpd = alice.rotate_local_prekey_json(now + 65);
    const verUpd = JSON.parse(host.decrypt_envelope_verified_json(prekeyUpd, now + 66)) as {
      sender_member_id: string;
      payload: { kind: string };
    };
    expect(verUpd.sender_member_id).toBe(joinBundle.member_id);
    expect(verUpd.payload.kind).toBe('prekey_update');
    const rekeyCommit = host.rekey_room_json(now + 67);
    const alicePostRekey = JSON.parse(alice.apply_commit_json(rekeyCommit, now + 68)) as {
      epoch: number;
      needs_prekey_rotation: boolean;
    };
    bob.apply_commit_json(rekeyCommit, now + 68);
    expect(alicePostRekey.epoch).toBe(4);
    expect(alicePostRekey.needs_prekey_rotation).toBe(false);

    // Non-host transfer exclusion: Bob starts an active outbound transfer, then Host removes Alice ->
    // Bob's apply_commit_json MUST immediately wipe Bob's active outbound transfer keys!
    const bobOffer = JSON.parse(
      bob.start_file_offer_json('secret.bin', 'application/octet-stream', 1024, 65536, now + 69),
    ) as { transfer_id: string };
    const commitE5 = JSON.stringify(JSON.parse(host.remove_member_json(joinBundle.member_id, now + 70)));
    expect(commitE5).not.toContain('Alice');
    expect(commitE5).not.toContain(joinBundle.member_id);
    bob.apply_commit_json(commitE5, now + 71);
    expect(() =>
      bob.encrypt_file_chunk_json(bobOffer.transfer_id, 0, new Uint8Array(1024)),
    ).toThrow();

    const postEnv = host.encrypt_payload_json(
      JSON.stringify({
        kind: 'text',
        msg_id: 'm2',
        text: 'After removal secret',
        display_name: 'Host',
        sent_at_ms: now + 80,
      }),
      now + 80,
    );
    expect(() => alice.decrypt_envelope_json(postEnv, now + 90)).toThrow();
    expect(() => alice.apply_commit_json(commitE5, now + 95)).toThrow(/removed/i);

    host.leave_and_wipe();
    host.free();
    alice.leave_and_wipe();
    alice.free();
    bob.leave_and_wipe();
    bob.free();
  });

  it('distinguishes same-device demo, local-only loopback, and cross-device relays clearly', () => {
    expect(classifyReachability(LOCAL_MESH_URL).kind).toBe('same-device-demo');
    expect(classifyReachability('ws://127.0.0.1:8787/ws').kind).toBe('local-only');
    expect(classifyReachability('ws://localhost:8787/ws').kind).toBe('local-only');
    expect(classifyReachability('wss://relay.example.org/ws').kind).toBe('network');
  });

  it('handles tour preference gracefully when storage is unavailable', () => {
    expect(TOUR_STORAGE_KEY).toBe('cocoon_tour_v4');
    expect(readTourCompleted()).toBe(false);
    expect(() => writeTourCompleted(true)).not.toThrow();
  });

  it('exports and reopens Argon2id and recovery-secret .cocoon archives inside WASM with zero cleartext metadata', () => {
    const payload = {
      room_name: 'Offline Archive Room',
      exported_at_ms: Date.now(),
      participants: ['Alice', 'Bob'],
      messages: [
        {
          sender_name: 'Alice',
          text: 'CONFIDENTIAL-ARCHIVE-WASM-MESSAGE',
          sent_at_ms: Date.now(),
        },
      ],
    };

    const rawArchive = export_archive_passphrase_json(JSON.stringify(payload), 'strong-passphrase-2027');
    expect(rawArchive).not.toContain('Offline Archive Room');
    expect(rawArchive).not.toContain('Alice');
    expect(rawArchive).not.toContain('CONFIDENTIAL-ARCHIVE-WASM-MESSAGE');

    const decoded = JSON.parse(open_archive_json(rawArchive, 'strong-passphrase-2027')) as typeof payload;
    expect(decoded.room_name).toBe('Offline Archive Room');
    expect(decoded.messages[0].text).toBe('CONFIDENTIAL-ARCHIVE-WASM-MESSAGE');
    expect(() => open_archive_json(rawArchive, 'wrong-password-123')).toThrow();

    const recovery = generate_archive_recovery_secret();
    const recArchive = export_archive_recovery_json(JSON.stringify(payload), recovery);
    const recDecoded = JSON.parse(open_archive_json(recArchive, recovery)) as typeof payload;
    expect(recDecoded.messages[0].text).toBe('CONFIDENTIAL-ARCHIVE-WASM-MESSAGE');
  });

  it('enforces sealed-sender ML-DSA-87 verification and COCOON Drop streaming file transfer inside WASM', () => {
    const now = Date.now();
    const alice = new WasmRoom('Drop Room', 'Alice', 3_600_000, false, now);
    const created = JSON.parse(alice.take_creation_bundle_json());

    const pendingBob = new WasmPendingJoin(created.invite_fragment_token, 'Bob', now + 10);
    const bundleBob = JSON.parse(pendingBob.join_bundle_json());
    const unwrapped = alice.unwrap_join_request_json(JSON.stringify(bundleBob.sealed_join_blob), now + 11);
    const commit2 = alice.admit_member_json(unwrapped, bundleBob.invite_id_hex, now + 12);
    const bob = pendingBob.complete_join(commit2, now + 13);

    // 1. Sealed-sender envelope hides sender_member_id on wire, verified by ML-DSA-87 on decrypt
    const envJson = alice.encrypt_payload_json(
      JSON.stringify({
        kind: 'text',
        msg_id: 'sealed-1',
        text: 'verified-group-sender',
        display_name: 'Alice',
        sent_at_ms: now + 20,
      }),
      now + 20,
    );
    expect(envJson).not.toContain(created.snapshot.local_member_id);
    const verified = JSON.parse(bob.decrypt_envelope_verified_json(envJson, now + 21));
    expect(verified.sender_member_id).toBe(created.snapshot.local_member_id);
    expect(verified.payload.text).toBe('verified-group-sender');

    // 2. Malicious filename sanitization
    expect(sanitize_filename_wasm('../../etc/passwd')).toBe('passwd');
    expect(sanitize_filename_wasm('report\u202Egpj.exe')).toBe('reportgpj.exe');
    expect(sanitize_filename_wasm('CON.txt')).toBe('file_CON.txt');

    // 3. COCOON Drop streaming encrypted file transfer (150 KiB across 3 chunks)
    const fileBytes = new Uint8Array(150 * 1024);
    for (let i = 0; i < fileBytes.length; i++) fileBytes[i] = (i * 19 + 7) & 0xff;

    const offer = JSON.parse(
      alice.start_file_offer_json('../../bundle.bin', 'application/octet-stream', fileBytes.length, 65536, now + 30),
    );
    expect(offer.file_name).toBe('bundle.bin');
    expect(offer.total_chunks).toBe(3);

    const bobSnap = JSON.parse(bob.snapshot_json());
    const grantEnv = alice.grant_file_key_json(offer.transfer_id, bobSnap.local_member_id, now + 31);
    const grantVerified = JSON.parse(bob.decrypt_envelope_verified_json(grantEnv, now + 32));
    expect(grantVerified.payload.kind).toBe('file_key_grant');

    bob.accept_file_key_grant(
      JSON.stringify(grantVerified.payload),
      grantVerified.sender_member_id,
      offer.file_name,
      offer.total_bytes,
      offer.chunk_size,
      offer.total_chunks,
      now + 33,
    );

    const recovered = new Uint8Array(fileBytes.length);
    let offset = 0;
    for (let idx = 0; idx < offer.total_chunks; idx++) {
      const slice = fileBytes.subarray(idx * offer.chunk_size, Math.min(fileBytes.length, (idx + 1) * offer.chunk_size));
      const chunkJson = alice.encrypt_file_chunk_json(offer.transfer_id, idx, slice);

      // Tampering a chunk MUST fail authentication without corrupting receiver state
      if (idx === 0) {
        const bad = JSON.parse(chunkJson);
        bad.ct_b64 = 'AAAA' + bad.ct_b64.slice(4);
        expect(() => bob.decrypt_file_chunk_bytes(JSON.stringify(bad))).toThrow();
      }

      const plain = bob.decrypt_file_chunk_bytes(chunkJson);
      recovered.set(plain, offset);
      offset += plain.length;
    }

    const done = JSON.parse(alice.finish_file_send_json(offer.transfer_id, now + 40));
    expect(bob.verify_file_complete(offer.transfer_id, done.sha384_hex)).toBe(true);
    expect(recovered).toEqual(fileBytes);

    // 4. Local wipe/lock makes subsequent encryption fail closed
    alice.leave_and_wipe();
    expect(() =>
      alice.encrypt_payload_json(
        JSON.stringify({ kind: 'delivery_ack', msg_id: 'x' }),
        now + 50,
      ),
    ).toThrow();
    alice.free();
    bob.free();
  });
});
