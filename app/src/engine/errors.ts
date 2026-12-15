export const COCOON_ERROR_WIRE_PREFIX = 'COCOON_ERR:';

export type CocoonErrorCode =
  | 'ROOM_FORK'
  | 'STALE_EPOCH'
  | 'MEMBER_REMOVED'
  | 'INVITE_CONSUMED'
  | 'INVITE_REVOKED'
  | 'INVALID_INVITE_HOST'
  | 'ATTESTATION_FAILED'
  | 'UNAUTHENTICATED'
  | 'TRANSFER_EXPIRED'
  | 'UPGRADE_REQUIRED'
  | 'EXPIRED_OR_TERMINATED'
  | 'REPLAY_DETECTED'
  | 'OUT_OF_WINDOW'
  | 'SKIPPED_KEY_CAP_EXCEEDED'
  | 'INVALID_KEY'
  | 'MALFORMED_INPUT'
  | 'CRC_MISMATCH'
  | 'RNG_ERROR'
  | 'UNKNOWN';

const KNOWN_CODES = new Set<CocoonErrorCode>([
  'ROOM_FORK',
  'STALE_EPOCH',
  'MEMBER_REMOVED',
  'INVITE_CONSUMED',
  'INVITE_REVOKED',
  'INVALID_INVITE_HOST',
  'ATTESTATION_FAILED',
  'UNAUTHENTICATED',
  'TRANSFER_EXPIRED',
  'UPGRADE_REQUIRED',
  'EXPIRED_OR_TERMINATED',
  'REPLAY_DETECTED',
  'OUT_OF_WINDOW',
  'SKIPPED_KEY_CAP_EXCEEDED',
  'INVALID_KEY',
  'MALFORMED_INPUT',
  'CRC_MISMATCH',
  'RNG_ERROR',
  'UNKNOWN',
]);

export class CocoonError extends Error {
  public readonly code: CocoonErrorCode;
  public readonly details?: Record<string, unknown>;

  constructor(code: CocoonErrorCode, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'CocoonError';
    this.code = code;
    this.details = details;
  }
}

export function normalizeRelayErrorCode(rawCode: string): CocoonErrorCode {
  const upper = rawCode.trim().toUpperCase() as CocoonErrorCode;
  if (KNOWN_CODES.has(upper)) return upper;
  switch (rawCode.trim().toLowerCase()) {
    case 'invite_used':
      return 'INVITE_CONSUMED';
    case 'invalid_invite':
      return 'INVITE_REVOKED';
    case 'invite_expired':
    case 'expired':
      return 'EXPIRED_OR_TERMINATED';
    case 'forbidden':
      return 'UNAUTHENTICATED';
    default:
      return 'UNKNOWN';
  }
}

/**
 * Parses a cross-runtime error thrown from Rust/WASM (`COCOON_ERR:{json}`) or an already-typed
 * `CocoonError` into a structured `CocoonError` instance without substring heuristics.
 */
export function parseCocoonError(err: unknown): CocoonError {
  if (err instanceof CocoonError) return err;
  const raw = err instanceof Error ? err.message : typeof err === 'string' ? err : String(err ?? '');
  const idx = raw.indexOf(COCOON_ERROR_WIRE_PREFIX);
  if (idx !== -1) {
    try {
      const parsed = JSON.parse(raw.slice(idx + COCOON_ERROR_WIRE_PREFIX.length)) as {
        code?: string;
        message?: string;
        details?: Record<string, unknown>;
      };
      const code = normalizeRelayErrorCode(String(parsed.code ?? 'UNKNOWN'));
      return new CocoonError(code, String(parsed.message ?? raw), parsed.details);
    } catch {
      // fall through to UNKNOWN
    }
  }
  return new CocoonError('UNKNOWN', raw || 'Unexpected error');
}

/**
 * Plain-language user-facing descriptions for exceptional v4.1 security & lifecycle states.
 */
export function userFacingErrorMessage(code: CocoonErrorCode, fallback?: string): string {
  switch (code) {
    case 'ROOM_FORK':
      return 'Room history conflict — session locked';
    case 'INVITE_CONSUMED':
      return 'Invite already used';
    case 'INVITE_REVOKED':
      return 'Invite already used or revoked';
    case 'INVALID_INVITE_HOST':
      return 'Invite host identity could not be verified';
    case 'ATTESTATION_FAILED':
      return 'Relay identity could not be verified';
    case 'MEMBER_REMOVED':
      return 'Member removed — local keys wiped';
    case 'UPGRADE_REQUIRED':
      return 'Protocol upgrade required';
    case 'STALE_EPOCH':
      return 'Room state is out of sync — rejoin with a fresh invite';
    case 'TRANSFER_EXPIRED':
      return 'File transfer expired or cancelled';
    case 'EXPIRED_OR_TERMINATED':
      return 'Room or invite has expired';
    case 'UNAUTHENTICATED':
      return 'Rejected an unauthenticated or tampered message';
    default:
      return fallback || 'Could not complete operation.';
  }
}
