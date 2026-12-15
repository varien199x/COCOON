/* tslint:disable */
/* eslint-disable */

export class WasmPendingJoin {
    free(): void;
    [Symbol.dispose](): void;
    complete_join(commit_json: string, now_ms: number): WasmRoom;
    join_bundle_json(): string;
    constructor(raw_invite_input: string, display_name: string | null | undefined, now_ms: number);
}

export class WasmRoom {
    free(): void;
    [Symbol.dispose](): void;
    accept_file_key_grant(grant_payload_json: string, verified_sender_member_id: string, file_name: string, total_bytes: number, chunk_size: number, total_chunks: number, now_ms: number): string;
    /**
     * Host admits a verified `SignedKeyPackage` JSON, advances epoch, and returns signed `RoomCommit` JSON.
     */
    admit_member_json(key_package_json: string, invite_id_hex: string | null | undefined, now_ms: number): string;
    /**
     * Decrypts and applies an incoming `SealedRoomCommit` JSON and returns the updated `RoomSnapshot` JSON.
     * Automatically wipes active file transfer keys on any membership removal, leave, fork, or termination.
     */
    apply_commit_json(commit_json: string, now_ms: number): string;
    /**
     * Processes an incoming `SealedEpochConfirmV41` JSON in normative 6-step order.
     * Locks and wipes all room & transfer secrets on `ROOM_FORK`.
     */
    apply_epoch_confirm_v41_json(confirm_json: string, now_ms: number): string;
    cancel_file_transfer(transfer_id: string): void;
    check_expiration(now_ms: number): boolean;
    /**
     * Creates a new disposable encrypted room with an auto-generated room-scoped ML-DSA-87 identity.
     */
    constructor(room_name: string, display_name: string | null | undefined, ttl_ms: number, require_approval: boolean, now_ms: number);
    /**
     * Creates a legacy v4.0 epoch-keyed `EpochConfirm` envelope.
     */
    create_epoch_confirm_json(now_ms: number): string;
    /**
     * Creates a v4.1 fork-readable, ML-DSA-87 authenticated `SealedEpochConfirmV41` JSON.
     */
    create_epoch_confirm_v41_json(now_ms: number): string;
    /**
     * Decrypts a `RoomMessageEnvelope` JSON into a `RoomAppPayload` JSON (after ML-DSA-87 verification).
     */
    decrypt_envelope_json(envelope_json: string, now_ms: number): string;
    /**
     * Decrypts a `RoomMessageEnvelope` JSON and returns `{ sender_member_id, seq, epoch, payload }`
     * where `sender_member_id` is cryptographically verified by ML-DSA-87.
     */
    decrypt_envelope_verified_json(envelope_json: string, now_ms: number): string;
    decrypt_file_chunk_bytes(chunk_json: string): Uint8Array;
    encrypt_file_chunk_json(transfer_id: string, chunk_index: number, plaintext: Uint8Array | number[]): string;
    /**
     * Encrypts a `RoomAppPayload` JSON into a sealed-sender, ML-DSA-87 signed `RoomMessageEnvelope` JSON.
     */
    encrypt_payload_json(payload_json: string, now_ms: number): string;
    finish_file_send_json(transfer_id: string, now_ms: number): string;
    grant_file_key_json(transfer_id: string, recipient_member_id: string, now_ms: number): string;
    leave_and_wipe(): void;
    local_fingerprint(): string;
    lock_for_fork_and_wipe(): void;
    mint_invite_json(single_use: boolean, invite_ttl_ms: number, now_ms: number): string;
    mint_invite_with_uses_json(single_use: boolean, max_uses: number, invite_ttl_ms: number, now_ms: number): string;
    /**
     * Host-serialized post-compromise security (PCS) rekey across all active members.
     */
    rekey_room_json(now_ms: number): string;
    /**
     * Host cryptographically removes a member, cancels active transfers, and returns the signed rekeyed `RoomCommit` JSON.
     */
    remove_member_json(member_id: string, now_ms: number): string;
    revoke_all_invites(): void;
    revoke_invite(invite_id_hex: string): boolean;
    room_safety_fingerprint(): string;
    /**
     * Generates a fresh ephemeral prekey and returns an encrypted, ML-DSA-87 signed
     * `PrekeyUpdate` envelope so non-host members rotate prekeys without epoch contention.
     */
    rotate_local_prekey_json(now_ms: number): string;
    routing_token(): string;
    safety_number_with_json(peer_member_id: string): string;
    secrets_wiped(): boolean;
    /**
     * Changes local display name without altering cryptographic identity; returns encrypted Rename envelope.
     */
    set_display_name_json(name: string, now_ms: number): string;
    snapshot_json(): string;
    start_file_offer_json(file_name: string, mime: string, total_bytes: number, chunk_size: number, now_ms: number): string;
    /**
     * Returns creation metadata (initial host-bound single-use invite token, auth token, snapshot).
     */
    take_creation_bundle_json(): string;
    /**
     * Host explicitly terminates the room, wipes all secrets, and returns sealed termination commit JSON.
     */
    terminate_room_json(now_ms: number): string;
    /**
     * Host unwraps an encrypted `SealedInviteBlob` join request into a verified `SignedKeyPackage` JSON.
     */
    unwrap_join_request_json(blob_json: string, now_ms: number): string;
    verify_file_complete(transfer_id: string, expected_sha384_hex: string): boolean;
}

export function create_client_attest_challenge_json(now_ms: number): string;

export function export_archive_passphrase_json(payload_json: string, passphrase: string): string;

export function export_archive_recovery_json(payload_json: string, recovery_secret: string): string;

export function generate_archive_recovery_secret(): string;

export function inspect_invite_token_json(raw_input: string): string;

export function open_archive_json(archive_json: string, secret: string): string;

export function protocol_info_json(): string;

export function sanitize_filename_wasm(raw: string): string;

export function verify_relay_attestation_json(quote_json: string, expected_nonce: string, pinned_json: string | null | undefined, now_ms: number): string;

export function verify_relay_attestation_v41_json(quote_json: string, challenge_json: string, expected_conn_id: string, expected_relay_instance_id: string | null | undefined, pinned_json: string | null | undefined, now_ms: number): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_wasmpendingjoin_free: (a: number, b: number) => void;
    readonly __wbg_wasmroom_free: (a: number, b: number) => void;
    readonly create_client_attest_challenge_json: (a: number, b: number) => void;
    readonly export_archive_passphrase_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly export_archive_recovery_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly generate_archive_recovery_secret: (a: number) => void;
    readonly inspect_invite_token_json: (a: number, b: number, c: number) => void;
    readonly open_archive_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly protocol_info_json: (a: number) => void;
    readonly sanitize_filename_wasm: (a: number, b: number, c: number) => void;
    readonly verify_relay_attestation_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly verify_relay_attestation_v41_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number) => void;
    readonly wasmpendingjoin_complete_join: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmpendingjoin_join_bundle_json: (a: number, b: number) => void;
    readonly wasmpendingjoin_prepare: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly wasmroom_accept_file_key_grant: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number) => void;
    readonly wasmroom_admit_member_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly wasmroom_apply_commit_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_apply_epoch_confirm_v41_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_cancel_file_transfer: (a: number, b: number, c: number) => void;
    readonly wasmroom_check_expiration: (a: number, b: number) => number;
    readonly wasmroom_create: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly wasmroom_create_epoch_confirm_json: (a: number, b: number, c: number) => void;
    readonly wasmroom_create_epoch_confirm_v41_json: (a: number, b: number, c: number) => void;
    readonly wasmroom_decrypt_envelope_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_decrypt_envelope_verified_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_decrypt_file_chunk_bytes: (a: number, b: number, c: number, d: number) => void;
    readonly wasmroom_encrypt_file_chunk_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly wasmroom_encrypt_payload_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_finish_file_send_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_grant_file_key_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly wasmroom_leave_and_wipe: (a: number) => void;
    readonly wasmroom_local_fingerprint: (a: number, b: number) => void;
    readonly wasmroom_lock_for_fork_and_wipe: (a: number) => void;
    readonly wasmroom_mint_invite_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_mint_invite_with_uses_json: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly wasmroom_rekey_room_json: (a: number, b: number, c: number) => void;
    readonly wasmroom_remove_member_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_revoke_all_invites: (a: number) => void;
    readonly wasmroom_revoke_invite: (a: number, b: number, c: number) => number;
    readonly wasmroom_room_safety_fingerprint: (a: number, b: number) => void;
    readonly wasmroom_rotate_local_prekey_json: (a: number, b: number, c: number) => void;
    readonly wasmroom_routing_token: (a: number, b: number) => void;
    readonly wasmroom_safety_number_with_json: (a: number, b: number, c: number, d: number) => void;
    readonly wasmroom_secrets_wiped: (a: number) => number;
    readonly wasmroom_set_display_name_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_snapshot_json: (a: number, b: number) => void;
    readonly wasmroom_start_file_offer_json: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => void;
    readonly wasmroom_take_creation_bundle_json: (a: number, b: number) => void;
    readonly wasmroom_terminate_room_json: (a: number, b: number, c: number) => void;
    readonly wasmroom_unwrap_join_request_json: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmroom_verify_file_complete: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly __wbindgen_export: (a: number) => void;
    readonly __wbindgen_export2: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export3: (a: number) => void;
    readonly __wbindgen_export4: (a: number, b: number, c: number) => void;
    readonly __wbindgen_export5: (a: number, b: number) => number;
    readonly __wbindgen_export6: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
