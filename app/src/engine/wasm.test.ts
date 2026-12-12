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
  run_wasm_crypto_selftest_json,
  simulate_lora_hop_json,
  WasmPendingJoin,
  WasmRoom,
} from '../wasm/cocoon_wasm.js';

describe('COCOON v4 Rust/WASM Browser Engine & Simplification Regressions', () => {
  beforeAll(async () => {
    const wasmBytes = readFileSync(resolve(__dirname, '../wasm/cocoon_wasm_bg.wasm'));
    await initWasm({ module_or_path: wasmBytes });
  });

  it('exposes protocol info and passes full in-WASM Triple Ratchet self-test', () => {
    const info = JSON.parse(protocol_info_json()) as { version: number; suite_id: string };
    expect(info.version).toBe(4);
    expect(info.suite_id).toContain('ML-KEM-1024');
    expect(info.suite_id).toContain('ML-DSA-87');

    const res = JSON.parse(run_wasm_crypto_selftest_json(Date.now())) as {
      ok: boolean;
      pq_epoch: number;
      padded_ct_bytes: number;
    };
    expect(res.ok).toBe(true);
    expect(res.pq_epoch).toBe(2);
    expect(res.padded_ct_bytes).toBeGreaterThanOrEqual(256);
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

    // Host unwraps & admits Alice; explicitly roundtrip commit through JS JSON.parse -> JSON.stringify!
    const pkgJson = host.unwrap_join_request_json(JSON.stringify(joinBundle.sealed_join_blob), now + 20);
    const commitObj = JSON.parse(host.admit_member_json(pkgJson, created.invite_id_hex, now + 30)) as {
      roster: Array<{ key_id: number }>;
    };
    for (const m of commitObj.roster) {
      expect(Number.isSafeInteger(m.key_id)).toBe(true);
    }
    const commitRoundtripped = JSON.stringify(commitObj);

    // Alice completes join from the JS-roundtripped commit JSON
    const alice = pending.complete_join(commitRoundtripped, now + 40);
    pending.free();
    expect(host.room_safety_fingerprint()).toBe(alice.room_safety_fingerprint());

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

    // Host removes Alice -> Epoch 3 -> Alice cannot decrypt post-removal ciphertext
    const commitE3 = JSON.stringify(JSON.parse(host.remove_member_json(joinBundle.member_id, now + 70)));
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
    expect(() => alice.apply_commit_json(commitE3, now + 95)).toThrow(/removed/i);

    // LoRa 230B binary simulation inside WASM
    const sim = JSON.parse(simulate_lora_hop_json(new TextEncoder().encode(commitE3))) as {
      byte_exact_match: boolean;
      max_chunk_bytes: number;
      corrupted_frames_dropped: number;
    };
    expect(sim.byte_exact_match).toBe(true);
    expect(sim.max_chunk_bytes).toBeLessThanOrEqual(230);
    expect(sim.corrupted_frames_dropped).toBe(1);

    host.leave_and_wipe();
    host.free();
    alice.leave_and_wipe();
    alice.free();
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
});
