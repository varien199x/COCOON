import type { WireEnvelope } from './envelope';
import {
  fromBase64,
  toBase64,
  utf8Decode,
  utf8Encode,
  verifySignedBundle,
  type SignedHandshake,
  type SignedIdentityBundle,
} from './pqc';

export interface ParsedInvite {
  bundle: SignedIdentityBundle;
  relayUrl?: string;
}

export interface CompactInviteV3 {
  v: 3;
  u: string; // userId
  d: string; // dsaPubB64
  x: string; // x25519PubB64
  k: string; // mlKem1024PubB64
  c: number; // createdAt
  s: string; // sigB64
  r?: string; // optional relayUrl hint
}

export interface EncryptedAttachment {
  name: string;
  mime: string;
  size: number;
  dataB64: string;
}

export interface DecodedMessagePayload {
  text: string;
  attachment?: EncryptedAttachment;
}

export type SneakernetDrop =
  | { format: 'cocoon-drop-v3'; kind: 'invite'; bundle: SignedIdentityBundle; relayUrl?: string }
  | { format: 'cocoon-drop-v3'; kind: 'handshake'; handshake: SignedHandshake }
  | { format: 'cocoon-drop-v3'; kind: 'envelope'; envelope: WireEnvelope };

export const MAX_ATTACHMENT_BYTES = 256 * 1024; // 256 KiB raw -> ~345 KiB base64 inside 512 KiB relay cap

export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(b64url: string): Uint8Array {
  const normalized = b64url.trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return fromBase64(normalized + pad);
}

export function encodeInviteToken(bundle: SignedIdentityBundle, relayUrl?: string): string {
  if (!verifySignedBundle(bundle)) {
    throw new Error('Cannot encode invite: signed identity bundle failed ML-DSA-87 verification');
  }
  const compact: CompactInviteV3 = {
    v: 3,
    u: bundle.userId,
    d: bundle.dsaPubB64,
    x: bundle.x25519PubB64,
    k: bundle.mlKem1024PubB64,
    c: bundle.createdAt,
    s: bundle.sigB64,
    ...(relayUrl ? { r: relayUrl } : {}),
  };
  return toBase64Url(utf8Encode(JSON.stringify(compact)));
}

export function createInviteUrl(
  bundle: SignedIdentityBundle,
  baseUrl: string,
  relayUrl?: string,
): string {
  const token = encodeInviteToken(bundle, relayUrl);
  const cleanBase = baseUrl.split('#')[0];
  return `${cleanBase}#invite=${token}`;
}

export function createInviteDeepUri(bundle: SignedIdentityBundle, relayUrl?: string): string {
  return `cocoon://invite/${encodeInviteToken(bundle, relayUrl)}`;
}

export function parseInviteInput(raw: string): ParsedInvite {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Invite input is empty');
  }

  // Case 1: Raw SignedIdentityBundle JSON or Sneakernet invite JSON
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed) as Partial<SignedIdentityBundle> & {
      format?: string;
      kind?: string;
      bundle?: SignedIdentityBundle;
      relayUrl?: string;
    };
    const candidate =
      parsed.format === 'cocoon-drop-v3' && parsed.kind === 'invite' && parsed.bundle
        ? parsed.bundle
        : (parsed as SignedIdentityBundle);
    if (!verifySignedBundle(candidate)) {
      throw new Error('ML-DSA-87 signature verification FAILED on identity bundle');
    }
    return { bundle: candidate, relayUrl: parsed.relayUrl };
  }

  // Extract token from #invite=..., full URL, or cocoon://invite/...
  let token = trimmed;
  const hashIdx = trimmed.indexOf('#invite=');
  if (hashIdx !== -1) {
    token = trimmed.slice(hashIdx + '#invite='.length);
  } else if (trimmed.startsWith('invite=')) {
    token = trimmed.slice('invite='.length);
  } else if (trimmed.startsWith('cocoon://invite/')) {
    token = trimmed.slice('cocoon://invite/'.length);
  }

  // Strip any trailing query/fragment noise
  token = token.split('&')[0].trim();

  let compact: Partial<CompactInviteV3>;
  try {
    compact = JSON.parse(utf8Decode(fromBase64Url(token))) as Partial<CompactInviteV3>;
  } catch {
    throw new Error('Malformed COCOON invite link or token');
  }

  if (
    compact.v !== 3 ||
    typeof compact.u !== 'string' ||
    typeof compact.d !== 'string' ||
    typeof compact.x !== 'string' ||
    typeof compact.k !== 'string' ||
    typeof compact.s !== 'string' ||
    typeof compact.c !== 'number'
  ) {
    throw new Error('Invalid invite structure');
  }

  const bundle: SignedIdentityBundle = {
    v: 2,
    userId: compact.u,
    dsaPubB64: compact.d,
    x25519PubB64: compact.x,
    mlKem1024PubB64: compact.k,
    createdAt: compact.c,
    sigB64: compact.s,
  };

  if (!verifySignedBundle(bundle)) {
    throw new Error('Invite rejected: ML-DSA-87 signature verification FAILED');
  }

  return {
    bundle,
    relayUrl: typeof compact.r === 'string' && compact.r.length > 0 ? compact.r : undefined,
  };
}

export function encodeMessagePayload(
  text: string,
  attachment?: EncryptedAttachment,
): Uint8Array {
  if (!attachment) {
    return utf8Encode(text);
  }
  return utf8Encode(
    JSON.stringify({
      _c: 3,
      text,
      attachment,
    }),
  );
}

export function decodeMessagePayload(plaintextBytes: Uint8Array): DecodedMessagePayload {
  const raw = utf8Decode(plaintextBytes);
  if (raw.startsWith('{"_c":3,')) {
    try {
      const parsed = JSON.parse(raw) as {
        _c?: number;
        text?: string;
        attachment?: EncryptedAttachment;
      };
      if (parsed._c === 3 && typeof parsed.text === 'string') {
        return {
          text: parsed.text,
          attachment: parsed.attachment,
        };
      }
    } catch {
      // Fall through to raw UTF-8 text
    }
  }
  return { text: raw };
}

export function exportSneakernetDrop(drop: SneakernetDrop): string {
  return JSON.stringify(drop, null, 2);
}

export function parseSneakernetDrop(raw: string): SneakernetDrop {
  const parsed = JSON.parse(raw.trim()) as Partial<SneakernetDrop>;
  if (parsed.format !== 'cocoon-drop-v3') {
    throw new Error('Unrecognized .cocoon sneakernet drop format (expected cocoon-drop-v3)');
  }
  if (parsed.kind === 'invite' && parsed.bundle) {
    if (!verifySignedBundle(parsed.bundle)) {
      throw new Error('Sneakernet invite failed ML-DSA-87 verification');
    }
    return parsed as SneakernetDrop;
  }
  if (parsed.kind === 'handshake' && parsed.handshake) {
    return parsed as SneakernetDrop;
  }
  if (parsed.kind === 'envelope' && parsed.envelope) {
    return parsed as SneakernetDrop;
  }
  throw new Error('Malformed .cocoon sneakernet drop payload');
}
