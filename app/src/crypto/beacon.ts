import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  concatBytes,
  fromBase64,
  isValidUserId,
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SIG_BYTES,
  randomBytes,
  toBase64,
  toHex,
  u32be,
  utf8Encode,
  type IdentityKeys,
} from './pqc';

export const BEACON_DOMAIN = 'cocoon/v3/public-beacon';
export const PUBLIC_MESH_CHANNEL = '#public-mesh' as const;

export interface SignedMeshBeacon {
  v: 3;
  id: string;
  channel: typeof PUBLIC_MESH_CHANNEL;
  from: string;
  dsaPubB64: string;
  text: string;
  ts: number;
  sigB64: string;
}

function lpUtf8(value: string): Uint8Array {
  const bytes = utf8Encode(value);
  return concatBytes(u32be(bytes.length), bytes);
}

function buildBeaconTranscript(beacon: Omit<SignedMeshBeacon, 'sigB64' | 'dsaPubB64' | 'v'>): Uint8Array {
  return concatBytes(
    utf8Encode(BEACON_DOMAIN),
    lpUtf8(beacon.id),
    lpUtf8(beacon.channel),
    lpUtf8(beacon.from),
    lpUtf8(beacon.text),
    lpUtf8(String(beacon.ts)),
  );
}

export function createSignedBeacon(identity: IdentityKeys, text: string): SignedMeshBeacon {
  const clean = text.trim();
  if (!clean || clean.length > 1000) {
    throw new Error('Mesh beacon text must be 1-1000 characters');
  }
  const id = `bcn-${toHex(randomBytes(6))}`;
  const ts = Date.now();
  const transcript = buildBeaconTranscript({
    id,
    channel: PUBLIC_MESH_CHANNEL,
    from: identity.userId,
    text: clean,
    ts,
  });
  const sig = ml_dsa87.sign(identity.dsa.secretKey, transcript);
  return {
    v: 3,
    id,
    channel: PUBLIC_MESH_CHANNEL,
    from: identity.userId,
    dsaPubB64: toBase64(identity.dsa.publicKey),
    text: clean,
    ts,
    sigB64: toBase64(sig),
  };
}

export function verifySignedBeacon(beacon: SignedMeshBeacon): boolean {
  try {
    if (!beacon || beacon.v !== 3 || beacon.channel !== PUBLIC_MESH_CHANNEL) return false;
    if (!isValidUserId(beacon.from)) return false;
    if (typeof beacon.text !== 'string' || beacon.text.length === 0 || beacon.text.length > 1000) {
      return false;
    }
    const dsaPub = fromBase64(beacon.dsaPubB64);
    const sig = fromBase64(beacon.sigB64);
    if (dsaPub.length !== ML_DSA_87_PUB_BYTES || sig.length !== ML_DSA_87_SIG_BYTES) {
      return false;
    }
    const transcript = buildBeaconTranscript({
      id: beacon.id,
      channel: beacon.channel,
      from: beacon.from,
      text: beacon.text,
      ts: beacon.ts,
    });
    return ml_dsa87.verify(dsaPub, transcript, sig);
  } catch {
    return false;
  }
}
