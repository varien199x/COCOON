import initWasm, {
  export_archive_passphrase_json,
  export_archive_recovery_json,
  generate_archive_recovery_secret,
  inspect_invite_token_json,
  open_archive_json,
  protocol_info_json,
  sanitize_filename_wasm,
  verify_relay_attestation_json,
  WasmPendingJoin,
  WasmRoom,
} from '../wasm/cocoon_wasm.js';
import wasmUrl from '../wasm/cocoon_wasm_bg.wasm?url';

export interface ProtocolInfo {
  version: number;
  suite_id: string;
  engine: string;
  primitives: string[];
}

export interface RoomMemberPublic {
  member_id: string;
  display_name: string;
  key_id: number;
  dsa_pub_b64: string;
  x25519_pub_b64: string;
  ml_kem_pub_b64: string;
  is_host: boolean;
}

export interface RoomSnapshot {
  room_id_hex: string;
  routing_token: string;
  room_name: string;
  epoch: number;
  host_member_id: string;
  local_member_id: string;
  is_host: boolean;
  require_approval: boolean;
  expires_at_ms: number;
  terminated: boolean;
  transcript_hash_hex: string;
  members: RoomMemberPublic[];
  confirmed_member_ids: string[];
  active_invites: number;
  needs_prekey_rotation: boolean;
}

export interface CreatedRoomBundle {
  snapshot: RoomSnapshot;
  invite_fragment_token: string;
  invite_id_hex: string;
  invite_auth_token: string;
  invite_single_use: boolean;
  invite_expires_at_ms: number;
  room_safety_fingerprint: string;
}

export interface MintedInvite {
  invite_fragment_token: string;
  invite_id_hex: string;
  invite_auth_token: string;
  single_use: boolean;
  expires_at_ms: number;
}

export interface PendingJoinBundle {
  room_id_hex: string;
  routing_token: string;
  invite_id_hex: string;
  invite_auth_token: string;
  member_id: string;
  display_name: string;
  expires_at_ms: number;
  sealed_join_blob: Record<string, unknown>;
}

export interface DecodedInvitePublic {
  room_id_hex: string;
  routing_token: string;
  invite_id_hex: string;
  invite_auth_token: string;
  single_use: boolean;
  expires_at_ms: number;
}

export interface RoomAttachment {
  name: string;
  mime: string;
  size: number;
  data_b64: string;
}

export type RoomAppPayload =
  | {
      kind: 'text';
      msg_id: string;
      text: string;
      display_name: string;
      sent_at_ms: number;
      attachment?: RoomAttachment;
    }
  | {
      kind: 'rename';
      display_name: string;
      sent_at_ms: number;
    }
  | {
      kind: 'delivery_ack';
      msg_id: string;
    }
  | {
      kind: 'file_offer';
      transfer_id: string;
      file_name: string;
      mime: string;
      total_bytes: number;
      chunk_size: number;
      total_chunks: number;
    }
  | {
      kind: 'file_accept';
      transfer_id: string;
    }
  | {
      kind: 'file_decline';
      transfer_id: string;
    }
  | {
      kind: 'file_key_grant';
      transfer_id: string;
      recipient_member_id: string;
      recipient_key_id: number;
      ephemeral_x25519_pub_b64: string;
      ml_kem_ct_b64: string;
      nonce_b64: string;
      wrapped_key_b64: string;
    }
  | {
      kind: 'file_ack';
      transfer_id: string;
      next_expected_chunk: number;
      window_chunks: number;
    }
  | {
      kind: 'file_complete';
      transfer_id: string;
      total_bytes: number;
      total_chunks: number;
      sha384_hex: string;
    }
  | {
      kind: 'file_cancel';
      transfer_id: string;
      reason: string;
    }
  | {
      kind: 'prekey_update';
      key_id: number;
      x25519_pub_b64: string;
      ml_kem_pub_b64: string;
    }
  | {
      kind: 'epoch_confirm';
      epoch: number;
      transcript_hash_hex: string;
      roster_fingerprint: string;
    };

export interface VerifiedRoomMessage {
  sender_member_id: string;
  seq: number;
  epoch: number;
  payload: RoomAppPayload;
}

export interface FileOfferBundle {
  transfer_id: string;
  file_name: string;
  mime: string;
  total_bytes: number;
  chunk_size: number;
  total_chunks: number;
  envelope: Record<string, unknown>;
}

export interface FileCompleteBundle {
  sha384_hex: string;
  envelope: Record<string, unknown>;
}

export type AttestationTrustLevel =
  | 'SOFTWARE_SELF_SIGNED'
  | 'HARDWARE_REPORT_UNVERIFIED_CHAIN'
  | 'HARDWARE_TEE_VERIFIED';

export interface RelayAttestationQuote {
  v: number;
  claimed_mode: string;
  platform: string;
  relay_id: string;
  code_measurement_sha384: string;
  ephemeral_kem_pub_b64: string;
  attestation_dsa_pub_b64: string;
  challenge_nonce: string;
  issued_at_ms: number;
  expires_at_ms: number;
  sev_snp_report_b64?: string;
  sig_b64: string;
}

export interface PinnedRelay {
  relay_url: string;
  relay_id: string;
  attestation_dsa_pub_b64: string;
  code_measurement_sha384: string;
  pinned_at_ms: number;
}

export interface AttestationVerification {
  signature_valid: boolean;
  trust_level: AttestationTrustLevel;
  pin_mismatch: boolean;
  reason: string;
  relay_id?: string;
  kem_digest_hex?: string;
}

export interface SafetyNumber {
  blocks: string[];
  formatted: string;
  digest_hex: string;
}

export interface ArchiveMessage {
  sender_name: string;
  text: string;
  sent_at_ms: number;
  attachment?: RoomAttachment;
}

export interface ArchivePayload {
  room_name: string;
  exported_at_ms: number;
  participants: string[];
  messages: ArchiveMessage[];
}

let wasmInitPromise: Promise<void> | null = null;

export async function ensureWasmReady(): Promise<void> {
  if (!wasmInitPromise) {
    wasmInitPromise = initWasm({ module_or_path: wasmUrl }).then(() => undefined);
  }
  return wasmInitPromise;
}

export function getProtocolInfo(): ProtocolInfo {
  return JSON.parse(protocol_info_json()) as ProtocolInfo;
}

export function inspectInviteToken(raw: string): DecodedInvitePublic {
  return JSON.parse(inspect_invite_token_json(raw)) as DecodedInvitePublic;
}

export function verifyRelayAttestationWasm(
  quote: RelayAttestationQuote,
  expectedNonce: string,
  pinned: PinnedRelay | null,
  nowMs = Date.now(),
): AttestationVerification {
  return JSON.parse(
    verify_relay_attestation_json(
      JSON.stringify(quote),
      expectedNonce,
      pinned ? JSON.stringify(pinned) : undefined,
      nowMs,
    ),
  ) as AttestationVerification;
}

export function generateRecoverySecretWasm(): string {
  return generate_archive_recovery_secret();
}

export function exportArchivePassphraseWasm(payload: ArchivePayload, passphrase: string): string {
  return export_archive_passphrase_json(JSON.stringify(payload), passphrase);
}

export function exportArchiveRecoveryWasm(payload: ArchivePayload, recoverySecret: string): string {
  return export_archive_recovery_json(JSON.stringify(payload), recoverySecret);
}

export function openArchiveWasm(archiveJson: string, secret: string): ArchivePayload {
  return JSON.parse(open_archive_json(archiveJson, secret)) as ArchivePayload;
}

export function sanitizeFilenameWasm(raw: string): string {
  return sanitize_filename_wasm(raw);
}

export { WasmPendingJoin, WasmRoom };
