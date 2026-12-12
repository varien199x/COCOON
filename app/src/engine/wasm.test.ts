import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import initWasm, {
  inspect_invite_token_json,
  protocol_info_json,
  run_wasm_crypto_selftest_json,
  simulate_lora_hop_json,
  WasmPendingJoin,
  WasmRoom,
} from '../wasm/cocoon_wasm.js';

describe('COCOON v4 Rust/WASM Browser Engine Interop', () => {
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

  it('runs complete disposable encrypted room flow across WASM handles with removal exclusion and expiration', () => {
    const now = Date.now();
    const host = new WasmRoom('WASM Test Room', 'Host', 300_000, false, now);
    const created = JSON.parse(host.take_creation_bundle_json()) as {
      invite_fragment_token: string;
      invite_id_hex: string;
      snapshot: { epoch: number; routing_token: string; local_member_id: string };
    };
    expect(created.invite_fragment_token.length).toBeLessThanOrEqual(96);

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

    // Host unwraps & admits Alice
    const pkgJson = host.unwrap_join_request_json(JSON.stringify(joinBundle.sealed_join_blob), now + 20);
    const commitE2 = host.admit_member_json(pkgJson, created.invite_id_hex, now + 30);

    // Alice completes join
    const alice = pending.complete_join(commitE2, now + 40);
    pending.free();
    expect(host.room_safety_fingerprint()).toBe(alice.room_safety_fingerprint());

    // Host encrypts padded message -> Alice decrypts
    const envJson = host.encrypt_payload_json(
      JSON.stringify({
        kind: 'text',
        msg_id: 'm1',
        text: 'Hello from Rust WASM',
        display_name: 'Host',
        sent_at_ms: now + 50,
      }),
      now + 50,
    );
    expect(envJson).not.toContain('Hello from Rust WASM');
    const dec = JSON.parse(alice.decrypt_envelope_json(envJson, now + 60)) as {
      kind: string;
      text: string;
    };
    expect(dec.kind).toBe('text');
    expect(dec.text).toBe('Hello from Rust WASM');

    // Host removes Alice -> Epoch 3 -> Alice cannot decrypt post-removal ciphertext
    const commitE3 = host.remove_member_json(joinBundle.member_id, now + 70);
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
    const sim = JSON.parse(
      simulate_lora_hop_json(new TextEncoder().encode(commitE3)),
    ) as { byte_exact_match: boolean; max_chunk_bytes: number; corrupted_frames_dropped: number };
    expect(sim.byte_exact_match).toBe(true);
    expect(sim.max_chunk_bytes).toBeLessThanOrEqual(230);
    expect(sim.corrupted_frames_dropped).toBe(1);

    host.leave_and_wipe();
    host.free();
    alice.leave_and_wipe();
    alice.free();
  });
});
