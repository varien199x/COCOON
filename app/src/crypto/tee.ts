import { sha384 } from '@noble/hashes/sha2';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  concatBytes,
  fromBase64,
  hashIdentityKey,
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SIG_BYTES,
  ML_KEM_1024_PUB_BYTES,
  toHex,
  u32be,
  utf8Encode,
} from './pqc';

export type AttestationMode = 'HARDWARE_TEE' | 'DEV_ATTESTATION';

export const TEE_ATTESTATION_DOMAIN = 'cocoon/v3/tee-attestation';
export const TEE_PCR0_DOMAIN = 'cocoon/v3/pcr0';

const SHA384_HEX_RE = /^[a-f0-9]{96}$/;
const MAX_CLOCK_SKEW_MS = 30_000;
const MAX_QUOTE_LIFETIME_MS = 600_000;

export interface RelayAttestationQuote {
  v: 3;
  attestation_mode: AttestationMode;
  platform: string;
  relayId: string;
  codeMeasurementSha384: string;
  pcr0Sha384: string;
  mrtdSha384: string;
  hardwareQuoteB64?: string;
  ephemeralKemPubB64: string;
  attestationDsaPubB64: string;
  nonce: string;
  issuedAt: number;
  expiresAt: number;
  sigB64: string;
}

export interface PinnedRelayRecord {
  relayUrl: string;
  relayId: string;
  attestationDsaPubB64: string;
  codeMeasurementSha384: string;
  pcr0Sha384: string;
  mode: AttestationMode;
  pinnedAt: number;
}

export interface AttestationVerificationResult {
  valid: boolean;
  mode: AttestationMode | null;
  pinMismatch: boolean;
  reason?: string;
  quote?: RelayAttestationQuote;
  kemDigestHex?: string;
}

function lpUtf8(value: string): Uint8Array {
  const bytes = utf8Encode(value);
  return concatBytes(u32be(bytes.length), bytes);
}

export function computeExpectedPcr0(
  codeMeasurementSha384: string,
  platform: string,
  mode: AttestationMode,
): string {
  return toHex(sha384(utf8Encode(`${TEE_PCR0_DOMAIN}|${codeMeasurementSha384}|${platform}|${mode}`)));
}

export function buildAttestationTranscript(
  quote: Omit<RelayAttestationQuote, 'sigB64'>,
): Uint8Array {
  return concatBytes(
    utf8Encode(TEE_ATTESTATION_DOMAIN),
    u32be(quote.v),
    lpUtf8(quote.attestation_mode),
    lpUtf8(quote.platform),
    lpUtf8(quote.relayId),
    lpUtf8(quote.codeMeasurementSha384),
    lpUtf8(quote.pcr0Sha384),
    lpUtf8(quote.mrtdSha384),
    lpUtf8(quote.hardwareQuoteB64 ?? ''),
    lpUtf8(quote.ephemeralKemPubB64),
    lpUtf8(quote.attestationDsaPubB64),
    lpUtf8(quote.nonce),
    lpUtf8(String(quote.issuedAt)),
    lpUtf8(String(quote.expiresAt)),
  );
}

export function verifyRelayAttestation(
  quote: RelayAttestationQuote | undefined | null,
  expectedNonce: string,
  pinned?: PinnedRelayRecord | null,
  nowMs = Date.now(),
): AttestationVerificationResult {
  if (!quote || typeof quote !== 'object') {
    return { valid: false, mode: null, pinMismatch: false, reason: 'Missing relay attestation quote' };
  }
  if (quote.v !== 3) {
    return { valid: false, mode: null, pinMismatch: false, reason: `Unsupported attestation version: ${String(quote.v)}` };
  }
  if (quote.attestation_mode !== 'HARDWARE_TEE' && quote.attestation_mode !== 'DEV_ATTESTATION') {
    return { valid: false, mode: null, pinMismatch: false, reason: 'Invalid attestation_mode' };
  }
  if (quote.nonce !== expectedNonce) {
    return {
      valid: false,
      mode: quote.attestation_mode,
      pinMismatch: false,
      reason: 'Attestation quote nonce does not match active WebSocket challenge',
    };
  }
  if (
    !SHA384_HEX_RE.test(quote.codeMeasurementSha384) ||
    !SHA384_HEX_RE.test(quote.pcr0Sha384) ||
    !SHA384_HEX_RE.test(quote.mrtdSha384)
  ) {
    return {
      valid: false,
      mode: quote.attestation_mode,
      pinMismatch: false,
      reason: 'Malformed SHA-384 measurement register in attestation quote',
    };
  }

  // Freshness window check
  if (
    typeof quote.issuedAt !== 'number' ||
    typeof quote.expiresAt !== 'number' ||
    quote.issuedAt > nowMs + MAX_CLOCK_SKEW_MS ||
    quote.expiresAt <= nowMs ||
    quote.expiresAt - quote.issuedAt > MAX_QUOTE_LIFETIME_MS
  ) {
    return {
      valid: false,
      mode: quote.attestation_mode,
      pinMismatch: false,
      reason: 'Attestation quote timestamp is expired or outside freshness window',
    };
  }

  let dsaPub: Uint8Array;
  let kemPub: Uint8Array;
  let sig: Uint8Array;
  try {
    dsaPub = fromBase64(quote.attestationDsaPubB64);
    kemPub = fromBase64(quote.ephemeralKemPubB64);
    sig = fromBase64(quote.sigB64);
  } catch {
    return {
      valid: false,
      mode: quote.attestation_mode,
      pinMismatch: false,
      reason: 'Invalid base64 encoding in attestation quote',
    };
  }

  if (
    dsaPub.length !== ML_DSA_87_PUB_BYTES ||
    kemPub.length !== ML_KEM_1024_PUB_BYTES ||
    sig.length !== ML_DSA_87_SIG_BYTES
  ) {
    return {
      valid: false,
      mode: quote.attestation_mode,
      pinMismatch: false,
      reason: 'Attestation key or ML-DSA-87 signature byte lengths invalid',
    };
  }

  const expectedRelayId = hashIdentityKey(dsaPub).slice(0, 24);
  if (quote.relayId !== expectedRelayId) {
    return {
      valid: false,
      mode: quote.attestation_mode,
      pinMismatch: false,
      reason: 'Relay ID does not match SHA-384 digest of ML-DSA-87 attestation public key',
    };
  }

  const expectedPcr0 = computeExpectedPcr0(
    quote.codeMeasurementSha384,
    quote.platform,
    quote.attestation_mode,
  );
  if (quote.pcr0Sha384 !== expectedPcr0) {
    return {
      valid: false,
      mode: quote.attestation_mode,
      pinMismatch: false,
      reason: 'PCR0 digest mismatch: code measurement or platform was altered',
    };
  }

  if (quote.attestation_mode === 'HARDWARE_TEE') {
    if (!quote.hardwareQuoteB64) {
      return {
        valid: false,
        mode: quote.attestation_mode,
        pinMismatch: false,
        reason: 'HARDWARE_TEE quote missing raw hardwareQuoteB64 report',
      };
    }
    try {
      const hwBytes = fromBase64(quote.hardwareQuoteB64);
      if (hwBytes.length === 0 || toHex(sha384(hwBytes)) !== quote.mrtdSha384) {
        return {
          valid: false,
          mode: quote.attestation_mode,
          pinMismatch: false,
          reason: 'MRTD register does not match SHA-384 digest of hardware TEE quote',
        };
      }
    } catch {
      return {
        valid: false,
        mode: quote.attestation_mode,
        pinMismatch: false,
        reason: 'Malformed hardwareQuoteB64 payload',
      };
    }
  }

  const { sigB64: _sig, ...unsigned } = quote;
  const transcript = buildAttestationTranscript(unsigned);
  let sigOk = false;
  try {
    sigOk = ml_dsa87.verify(dsaPub, transcript, sig);
  } catch {
    sigOk = false;
  }

  if (!sigOk) {
    return {
      valid: false,
      mode: quote.attestation_mode,
      pinMismatch: false,
      reason: 'ML-DSA-87 attestation quote signature verification FAILED',
    };
  }

  const kemDigestHex = toHex(sha384(kemPub));

  // Verify against pinned relay attestation key & code measurement
  if (pinned) {
    if (pinned.attestationDsaPubB64 !== quote.attestationDsaPubB64) {
      return {
        valid: false,
        mode: quote.attestation_mode,
        pinMismatch: true,
        reason: `PIN MISMATCH: Relay ML-DSA-87 attestation key changed (was ${pinned.relayId}, now ${quote.relayId})`,
        quote,
        kemDigestHex,
      };
    }
    if (
      pinned.codeMeasurementSha384 !== quote.codeMeasurementSha384 ||
      pinned.pcr0Sha384 !== quote.pcr0Sha384
    ) {
      return {
        valid: false,
        mode: quote.attestation_mode,
        pinMismatch: true,
        reason: 'PIN MISMATCH: Relay enclave code SHA-384 / PCR0 measurement changed since last pin',
        quote,
        kemDigestHex,
      };
    }
  }

  return {
    valid: true,
    mode: quote.attestation_mode,
    pinMismatch: false,
    quote,
    kemDigestHex,
  };
}

export function createPinnedRelayRecord(
  relayUrl: string,
  quote: RelayAttestationQuote,
): PinnedRelayRecord {
  return {
    relayUrl,
    relayId: quote.relayId,
    attestationDsaPubB64: quote.attestationDsaPubB64,
    codeMeasurementSha384: quote.codeMeasurementSha384,
    pcr0Sha384: quote.pcr0Sha384,
    mode: quote.attestation_mode,
    pinnedAt: Date.now(),
  };
}
