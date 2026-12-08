import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

export type AttestationMode = 'HARDWARE_TEE' | 'DEV_ATTESTATION';

export const TEE_ATTESTATION_DOMAIN = 'cocoon/v3/tee-attestation';
export const TEE_PCR0_DOMAIN = 'cocoon/v3/pcr0';
export const ATTESTATION_TTL_MS = 120_000;

const LINUX_TSM_REPORT_PATHS = [
  '/sys/kernel/config/tsm/report/cocoon/outblob',
  '/sys/kernel/config/tsm/report/outblob',
];

const textEncoder = new TextEncoder();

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

export interface RelayEnclaveOptions {
  teeQuotePath?: string;
  measuredFilePath?: string;
}

function sha384Hex(data: Uint8Array | string): string {
  return createHash('sha384').update(data).digest('hex');
}

function u32be(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function lpUtf8(value: string): Uint8Array {
  const b = textEncoder.encode(value);
  return concatBytes(u32be(b.length), b);
}

export function computePcr0(
  codeMeasurementSha384: string,
  platform: string,
  mode: AttestationMode,
): string {
  return sha384Hex(`${TEE_PCR0_DOMAIN}|${codeMeasurementSha384}|${platform}|${mode}`);
}

export function buildAttestationTranscript(quote: Omit<RelayAttestationQuote, 'sigB64'>): Uint8Array {
  return concatBytes(
    textEncoder.encode(TEE_ATTESTATION_DOMAIN),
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

function measureRelayCode(explicitPath?: string): string {
  const hereDir = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    explicitPath,
    resolve(hereDir, 'relay.ts'),
    resolve(hereDir, 'relay.js'),
  ].filter((p): p is string => Boolean(p));

  for (const filePath of candidates) {
    try {
      if (existsSync(filePath)) {
        const bytes = readFileSync(filePath);
        return sha384Hex(bytes);
      }
    } catch {
      // Try next candidate
    }
  }
  return sha384Hex(`cocoon-relay-fallback|${process.version}|${process.platform}|${process.arch}`);
}

function tryReadHardwareQuote(customPath?: string): { quoteBytes: Uint8Array; platform: string } | null {
  const envPath = customPath ?? process.env.COCOON_TEE_QUOTE_PATH;
  const candidates = envPath
    ? [envPath]
    : process.platform === 'linux'
      ? LINUX_TSM_REPORT_PATHS
      : [];

  for (const path of candidates) {
    try {
      if (!path || !existsSync(path)) continue;
      const raw = readFileSync(path);
      if (raw.byteLength > 0) {
        const lower = path.toLowerCase();
        const platform = lower.includes('tdx')
          ? 'linux-tsm-intel-tdx'
          : lower.includes('sev') || lower.includes('snp')
            ? 'linux-tsm-amd-sev-snp'
            : 'linux-tsm-hardware-tee';
        return { quoteBytes: new Uint8Array(raw), platform };
      }
    } catch {
      // Do not escalate or fake hardware attestation if unreadable
    }
  }
  return null;
}

export class RelayEnclave {
  public readonly mode: AttestationMode;
  public readonly platform: string;
  public readonly relayId: string;
  public readonly codeMeasurementSha384: string;
  public readonly pcr0Sha384: string;
  public readonly mrtdSha384: string;
  public readonly hardwareQuoteB64?: string;
  public readonly attestationDsaPubB64: string;
  private readonly dsaSecretKey: Uint8Array;
  private ephemeralKem: { publicKey: Uint8Array; secretKey: Uint8Array };

  constructor(options: RelayEnclaveOptions = {}) {
    const dsa = ml_dsa87.keygen(randomBytes(32));
    this.dsaSecretKey = dsa.secretKey;
    this.attestationDsaPubB64 = Buffer.from(dsa.publicKey).toString('base64');
    this.relayId = sha384Hex(dsa.publicKey).slice(0, 24);
    this.ephemeralKem = ml_kem1024.keygen();
    this.codeMeasurementSha384 = measureRelayCode(options.measuredFilePath);

    const hw = tryReadHardwareQuote(options.teeQuotePath);
    if (hw) {
      this.mode = 'HARDWARE_TEE';
      this.platform = hw.platform;
      this.hardwareQuoteB64 = Buffer.from(hw.quoteBytes).toString('base64');
      this.mrtdSha384 = sha384Hex(hw.quoteBytes);
    } else {
      this.mode = 'DEV_ATTESTATION';
      this.platform = `local-software-measured (${process.platform}/${process.arch})`;
      this.mrtdSha384 = sha384Hex(
        `cocoon/v3/dev-mrtd|${this.codeMeasurementSha384}|${this.relayId}|${process.version}`,
      );
    }

    this.pcr0Sha384 = computePcr0(this.codeMeasurementSha384, this.platform, this.mode);
  }

  public rotateEphemeralKem(): void {
    this.ephemeralKem.secretKey.fill(0);
    this.ephemeralKem = ml_kem1024.keygen();
  }

  public getEphemeralKemPubB64(): string {
    return Buffer.from(this.ephemeralKem.publicKey).toString('base64');
  }

  public issueQuote(nonce: string, nowMs = Date.now()): RelayAttestationQuote {
    const unsigned: Omit<RelayAttestationQuote, 'sigB64'> = {
      v: 3,
      attestation_mode: this.mode,
      platform: this.platform,
      relayId: this.relayId,
      codeMeasurementSha384: this.codeMeasurementSha384,
      pcr0Sha384: this.pcr0Sha384,
      mrtdSha384: this.mrtdSha384,
      ...(this.hardwareQuoteB64 ? { hardwareQuoteB64: this.hardwareQuoteB64 } : {}),
      ephemeralKemPubB64: this.getEphemeralKemPubB64(),
      attestationDsaPubB64: this.attestationDsaPubB64,
      nonce,
      issuedAt: nowMs,
      expiresAt: nowMs + ATTESTATION_TTL_MS,
    };

    const transcript = buildAttestationTranscript(unsigned);
    const sig = ml_dsa87.sign(this.dsaSecretKey, transcript);

    return {
      ...unsigned,
      sigB64: Buffer.from(sig).toString('base64'),
    };
  }

  public destroy(): void {
    this.dsaSecretKey.fill(0);
    this.ephemeralKem.secretKey.fill(0);
  }
}
