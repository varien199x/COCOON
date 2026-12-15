import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { readTourCompleted, TOUR_STORAGE_KEY, writeTourCompleted } from '../components/TourTooltip';
import { parseCocoonError, userFacingErrorMessage } from './errors';
import { classifyReachability, isAllowedP2pFrameType, LOCAL_MESH_URL, RoomTransport } from './transport';
import initWasm, {
  create_client_attest_challenge_json,
  export_archive_passphrase_json,
  export_archive_recovery_json,
  generate_archive_recovery_secret,
  inspect_invite_token_json,
  open_archive_json,
  protocol_info_json,
  sanitize_filename_wasm,
  verify_relay_attestation_v41_json,
  WasmPendingJoin,
  WasmRoom,
} from '../wasm/cocoon_wasm.js';

describe('COCOON v4 Rust/WASM Production Engine & Adversarial Regressions', () => {
  beforeAll(async () => {
    const wasmBytes = readFileSync(resolve(__dirname, '../wasm/cocoon_wasm_bg.wasm'));
    await initWasm({ module_or_path: wasmBytes });
  });

  it('exposes production protocol info without unexercised research exports', () => {
    const info = JSON.parse(protocol_info_json()) as {
      version: number;
      legacy_version: number;
      suite_id: string;
    };
    expect(info.version).toBe(41);
    expect(info.legacy_version).toBe(4);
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
    expect(created.invite_fragment_token.length).toBeLessThanOrEqual(200);
    expect(Number.isSafeInteger(created.snapshot.members[0].key_id)).toBe(true);

    const inspected = JSON.parse(
      inspect_invite_token_json(`https://cocoon.local/#room=${created.invite_fragment_token}`),
    ) as { routing_token: string; single_use: boolean; version: number };
    expect(inspected.routing_token).toBe(created.snapshot.routing_token);
    expect(inspected.version).toBe(41);
    expect(inspected.single_use).toBe(true);

    // Mint an explicit 2-use host-bound invite to test concurrent Alice + Bob admission
    const multiInvite = JSON.parse(host.mint_invite_with_uses_json(false, 2, 300_000, now + 5)) as {
      invite_fragment_token: string;
      invite_id_hex: string;
      single_use: boolean;
      remaining_uses: number;
    };
    expect(multiInvite.single_use).toBe(false);
    expect(multiInvite.remaining_uses).toBe(2);

    // Joiner prepares encrypted join blob in separate WASM handle
    const pending = new WasmPendingJoin(multiInvite.invite_fragment_token, 'Alice', now + 10);
    const joinBundle = JSON.parse(pending.join_bundle_json()) as {
      sealed_join_blob: Record<string, unknown>;
      member_id: string;
    };
    expect(JSON.stringify(joinBundle.sealed_join_blob)).not.toContain('Alice');

    // Host unwraps & admits Alice; verify SealedRoomCommit conceals ALL sensitive metadata on wire!
    const pkgJson = host.unwrap_join_request_json(JSON.stringify(joinBundle.sealed_join_blob), now + 20);
    const commitRaw = host.admit_member_json(pkgJson, multiInvite.invite_id_hex, now + 30);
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
    const pendingBob = new WasmPendingJoin(multiInvite.invite_fragment_token, 'Bob', now + 35);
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
    const commitE3 = host.admit_member_json(bobPkgJson, multiInvite.invite_id_hex, now + 42);
    alice.apply_commit_json(commitE3, now + 43);
    const bob = pendingBob.complete_join(commitE3, now + 43);
    pendingBob.free();

    // Authenticated v4.1 fork-readable EpochConfirm updates confirmed_member_ids
    const confHostV41 = host.create_epoch_confirm_v41_json(now + 44);
    const outcomeV41 = JSON.parse(alice.apply_epoch_confirm_v41_json(confHostV41, now + 45)) as {
      status: string;
      sender_member_id: string;
    };
    expect(outcomeV41.status).toBe('confirmed');
    expect(outcomeV41.sender_member_id).toBe(created.snapshot.local_member_id);
    // Exact duplicate is idempotent
    const dupV41 = JSON.parse(alice.apply_epoch_confirm_v41_json(confHostV41, now + 45)) as {
      status: string;
    };
    expect(dupV41.status).toBe('duplicate');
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
    expect(alice.secrets_wiped()).toBe(true);
    expect(() =>
      alice.encrypt_payload_json(
        JSON.stringify({ kind: 'delivery_ack', msg_id: 'x' }),
        now + 50,
      ),
    ).toThrow();
    alice.free();
    bob.free();
  });

  it('propagates real Error instances with structured CocoonError codes across WASM (C-01, C-03, C-06, C-07)', () => {
    const now = Date.now();
    const host = new WasmRoom('Error Taxonomy', 'Host', 300_000, false, now);
    const created = JSON.parse(host.take_creation_bundle_json()) as {
      invite_fragment_token: string;
      invite_id_hex: string;
      invite_single_use: boolean;
      snapshot: { local_member_id: string };
    };
    expect(created.invite_single_use).toBe(true);

    // 1. Single-use invite consumed on first join; 2nd attempt throws real Error with code INVITE_CONSUMED
    const p1 = new WasmPendingJoin(created.invite_fragment_token, 'Alice', now + 5);
    const b1 = JSON.parse(p1.join_bundle_json());
    const p2 = new WasmPendingJoin(created.invite_fragment_token, 'Mallory', now + 6);
    const b2 = JSON.parse(p2.join_bundle_json());

    const pkg1 = host.unwrap_join_request_json(JSON.stringify(b1.sealed_join_blob), now + 10);
    const commit2 = host.admit_member_json(pkg1, created.invite_id_hex, now + 11);
    const alice = p1.complete_join(commit2, now + 12);
    p1.free();

    let caught: unknown;
    try {
      host.unwrap_join_request_json(JSON.stringify(b2.sealed_join_blob), now + 15);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(Error);
    expect(parseCocoonError(caught).code).toBe('INVITE_CONSUMED');
    expect(userFacingErrorMessage(parseCocoonError(caught).code)).toBe('Invite already used');
    p2.free();

    // 2. Removal produces MEMBER_REMOVED + wipes Alice's WASM secrets completely
    const removeCommit = host.remove_member_json(b1.member_id, now + 20);
    let rmErr: unknown;
    try {
      alice.apply_commit_json(removeCommit, now + 21);
    } catch (e) {
      rmErr = e;
    }
    expect(rmErr).toBeInstanceOf(Error);
    expect(parseCocoonError(rmErr).code).toBe('MEMBER_REMOVED');
    expect(alice.secrets_wiped()).toBe(true);

    // 3. Unknown future invite version throws UPGRADE_REQUIRED
    const futureBytes = new Uint8Array(139);
    futureBytes[0] = 99;
    futureBytes[1] = 1;
    let bin = '';
    for (let i = 0; i < futureBytes.length; i++) bin += String.fromCharCode(futureBytes[i]);
    const futureToken = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    let upgErr: unknown;
    try {
      inspect_invite_token_json(futureToken);
    } catch (e) {
      upgErr = e;
    }
    expect(upgErr).toBeInstanceOf(Error);
    expect(parseCocoonError(upgErr).code).toBe('UPGRADE_REQUIRED');

    // 4. TransferExpired code after cancel + Fork lock wipes secrets
    const offer = JSON.parse(
      host.start_file_offer_json('doc.bin', 'application/octet-stream', 1024, 65536, now + 25),
    ) as { transfer_id: string };
    host.cancel_file_transfer(offer.transfer_id);
    let txErr: unknown;
    try {
      host.encrypt_file_chunk_json(offer.transfer_id, 0, new Uint8Array(1024));
    } catch (e) {
      txErr = e;
    }
    expect(txErr).toBeInstanceOf(Error);
    expect(parseCocoonError(txErr).code).toBe('TRANSFER_EXPIRED');

    host.lock_for_fork_and_wipe();
    expect(host.secrets_wiped()).toBe(true);
    let forkErr: unknown;
    try {
      host.encrypt_payload_json(JSON.stringify({ kind: 'delivery_ack', msg_id: 'z' }), now + 30);
    } catch (e) {
      forkErr = e;
    }
    expect(parseCocoonError(forkErr).code).toBe('ROOM_FORK');

    host.free();
    alice.free();
  });

  it('rejects live P2P control-frame injection over WebRTC DataChannel (C-09) and verifies v4.1 client-challenge attestation (C-10)', () => {
    // 1. P2P frame filter strictly blocks relay control frames
    expect(isAllowedP2pFrameType('room_msg')).toBe(true);
    expect(isAllowedP2pFrameType('room_chunk')).toBe(true);
    expect(isAllowedP2pFrameType('room_epoch_confirm')).toBe(true);
    for (const forbidden of [
      'room_expired',
      'room_ready',
      'slot_count',
      'err',
      'room_commit',
      'join_request',
      'hello',
      'challenge_ready',
    ]) {
      expect(isAllowedP2pFrameType(forbidden)).toBe(false);
    }

    // Exercise actual RoomTransport.wireDataChannel against injected control frames
    const transport = new RoomTransport();
    const received: string[] = [];
    (transport as unknown as { callbacks: unknown }).callbacks = {
      pinnedRelay: null,
      privacyMode: 'auto',
      onStatus: () => undefined,
      onAttestation: () => undefined,
      onReady: () => undefined,
      onRoomReady: () => received.push('room_ready'),
      onSlotCount: () => received.push('slot_count'),
      onJoinRequest: () => received.push('join_request'),
      onRoomCommit: () => received.push('room_commit'),
      onRoomEpochConfirm: () => received.push('room_epoch_confirm'),
      onRoomMsg: () => received.push('room_msg'),
      onRoomChunk: () => received.push('room_chunk'),
      onRoomExpired: () => received.push('room_expired'),
      onError: () => received.push('err'),
      onWireTap: () => undefined,
    };
    const fakeDc: {
      onopen: (() => void) | null;
      onclose: (() => void) | null;
      onmessage: ((ev: { data: string }) => void) | null;
    } = { onopen: null, onclose: null, onmessage: null };
    (transport as unknown as { wireDataChannel: (id: string, dc: unknown) => void }).wireDataChannel(
      'peer-evil',
      fakeDc,
    );
    // Inject spoofed control frames from a malicious peer
    fakeDc.onmessage?.({ data: JSON.stringify({ t: 'room_expired', routing_token: 'aa' }) });
    fakeDc.onmessage?.({ data: JSON.stringify({ t: 'room_ready', routing_token: 'aa', online_slots: 99 }) });
    fakeDc.onmessage?.({ data: JSON.stringify({ t: 'slot_count', routing_token: 'aa', online_slots: 0 }) });
    fakeDc.onmessage?.({ data: JSON.stringify({ t: 'err', code: 'expired', error: 'spoof' }) });
    fakeDc.onmessage?.({ data: JSON.stringify({ t: 'room_commit', routing_token: 'aa', commit: {} }) });
    expect(received).toEqual([]);
    // Legitimate encrypted app frame & EpochConfirmV41 are allowed
    fakeDc.onmessage?.({ data: JSON.stringify({ t: 'room_msg', routing_token: 'aa', envelope: {} }) });
    fakeDc.onmessage?.({ data: JSON.stringify({ t: 'room_epoch_confirm', routing_token: 'aa', confirm: {} }) });
    expect(received).toEqual(['room_msg', 'room_epoch_confirm']);

    // 2. Client-challenge attestation rejects v4.0 server-chosen nonce quotes
    const now = Date.now();
    const chJson = create_client_attest_challenge_json(now);
    const ch = JSON.parse(chJson) as { version: number; random_128_bit_nonce: string; issued_at_ms: number };
    expect(ch.version).toBe(41);
    expect(ch.random_128_bit_nonce.length).toBeGreaterThanOrEqual(22);
    const badRes = JSON.parse(
      verify_relay_attestation_v41_json(
        JSON.stringify({
          v: 4,
          claimed_mode: 'SOFTWARE_SELF_SIGNED',
          platform: 'test',
          relay_id: '0'.repeat(24),
          code_measurement_sha384: 'a'.repeat(96),
          ephemeral_kem_pub_b64: '',
          attestation_dsa_pub_b64: '',
          challenge_nonce: ch.random_128_bit_nonce,
          issued_at_ms: now,
          expires_at_ms: now + 60_000,
          sig_b64: '',
        }),
        chJson,
        'conn-1',
        'inst-1',
        undefined,
        now + 10,
      ),
    ) as { signature_valid: boolean };
    expect(badRes.signature_valid).toBe(false);
  });

  it('roundtrips multi-MiB encrypted .cocoon archives inside WASM (C-15)', () => {
    const bigText = 'Z'.repeat(1_500_000); // 1.5 MiB transcript payload
    const payload = {
      room_name: 'Multi-MiB Archive Room',
      exported_at_ms: Date.now(),
      participants: ['Alice', 'Bob'],
      messages: [
        {
          sender_name: 'Alice',
          text: bigText,
          sent_at_ms: Date.now(),
        },
      ],
    };
    const secret = generate_archive_recovery_secret();
    const archiveJson = export_archive_recovery_json(JSON.stringify(payload), secret);
    expect(archiveJson).not.toContain('Multi-MiB Archive Room');
    const reopened = JSON.parse(open_archive_json(archiveJson, secret)) as typeof payload;
    expect(reopened.messages[0].text.length).toBe(bigText.length);
  });
});
