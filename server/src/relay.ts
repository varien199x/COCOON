import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { WebSocket, WebSocketServer, type RawData } from 'ws';

export const MAX_FRAME_BYTES = 64 * 1024; // 64 KiB cap (accommodates ML-KEM-1024 + ML-DSA-87 handshakes)
const ML_DSA_87_PUB_BYTES = 2592;
const ML_DSA_87_SIG_BYTES = 4627;
const ML_KEM_1024_PUB_BYTES = 1568;
const X25519_KEY_BYTES = 32;
const AUTH_TIMEOUT_MS = 15_000;

const BUNDLE_DOMAIN = 'cocoon/v2/identity-bundle';
const RELAY_AUTH_DOMAIN = 'cocoon/v2/relay-auth';
const USER_ID_RE = /^[a-zA-Z0-9._-]{1,48}$/;

const textEncoder = new TextEncoder();

export interface SignedIdentityBundle {
  v: 2;
  userId: string;
  dsaPubB64: string;
  x25519PubB64: string;
  mlKem1024PubB64: string;
  createdAt: number;
  sigB64: string;
}

export interface RelayOptions {
  host?: string;
  ratePerSec?: number;
  burst?: number;
  authTimeoutMs?: number;
  quiet?: boolean;
}

export interface RelayStats {
  onlineUsers: number;
  pinnedIdentities: number;
  relayedHandshakes: number;
  relayedMessages: number;
  rejectedAuths: number;
}

export interface RelayHandle {
  wss: WebSocketServer;
  port: number;
  url: string;
  getStats: () => RelayStats;
  close: () => Promise<void>;
}

type ServerFrame =
  | { t: 'challenge'; nonce: string }
  | { t: 'ack'; userId: string; onlineCount: number }
  | { t: 'bundle'; userId: string; online: boolean; bundle: SignedIdentityBundle }
  | { t: 'peers'; peers: string[] }
  | { t: 'handshake'; from: string; handshake: Record<string, unknown> }
  | { t: 'msg'; from: string; envelope: Record<string, unknown> }
  | { t: 'err'; code: string; error: string };

function isValidUserId(value: unknown): value is string {
  return typeof value === 'string' && USER_ID_RE.test(value);
}

function decodeBase64(b64: unknown): Uint8Array | null {
  if (typeof b64 !== 'string' || b64.length === 0) return null;
  try {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  } catch {
    return null;
  }
}

function u32be(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function verifyBundle(bundle: unknown, expectedUserId: string, expectedDsaPubB64: string): bundle is SignedIdentityBundle {
  if (!bundle || typeof bundle !== 'object') return false;
  const b = bundle as Partial<SignedIdentityBundle>;
  if (b.v !== 2 || b.userId !== expectedUserId || b.dsaPubB64 !== expectedDsaPubB64) {
    return false;
  }
  const dsaPub = decodeBase64(b.dsaPubB64);
  const x25519Pub = decodeBase64(b.x25519PubB64);
  const mlKemPub = decodeBase64(b.mlKem1024PubB64);
  const sig = decodeBase64(b.sigB64);

  if (
    !dsaPub || dsaPub.length !== ML_DSA_87_PUB_BYTES ||
    !x25519Pub || x25519Pub.length !== X25519_KEY_BYTES ||
    !mlKemPub || mlKemPub.length !== ML_KEM_1024_PUB_BYTES ||
    !sig || sig.length !== ML_DSA_87_SIG_BYTES
  ) {
    return false;
  }

  const userBytes = textEncoder.encode(expectedUserId);
  const transcript = concatBytes(
    textEncoder.encode(BUNDLE_DOMAIN),
    u32be(userBytes.length),
    userBytes,
    x25519Pub,
    mlKemPub,
  );
  try {
    return ml_dsa87.verify(dsaPub, transcript, sig);
  } catch {
    return false;
  }
}

function verifyAuthSignature(userId: string, nonce: string, dsaPubB64: string, sigB64: string): boolean {
  const dsaPub = decodeBase64(dsaPubB64);
  const sig = decodeBase64(sigB64);
  if (!dsaPub || dsaPub.length !== ML_DSA_87_PUB_BYTES || !sig || sig.length !== ML_DSA_87_SIG_BYTES) {
    return false;
  }
  const msg = textEncoder.encode(`${RELAY_AUTH_DOMAIN}|${userId}|${nonce}`);
  try {
    return ml_dsa87.verify(dsaPub, msg, sig);
  } catch {
    return false;
  }
}

function safeSend(ws: WebSocket, frame: ServerFrame): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(frame));
  }
}

function rawByteLength(raw: RawData): number {
  if (Buffer.isBuffer(raw)) return raw.byteLength;
  if (Array.isArray(raw)) return raw.reduce((acc, chunk) => acc + chunk.byteLength, 0);
  return raw.byteLength;
}

export async function createRelayServer(
  port = 8787,
  options: RelayOptions = {},
): Promise<RelayHandle> {
  const host = options.host ?? '127.0.0.1';
  const ratePerSec = options.ratePerSec ?? 25;
  const burst = options.burst ?? 50;
  const authTimeoutMs = options.authTimeoutMs ?? AUTH_TIMEOUT_MS;

  const clients = new Map<string, WebSocket>();
  const pinnedKeys = new Map<string, string>(); // userId -> dsaPubB64 (anti-spoofing key pin)
  const bundles = new Map<string, SignedIdentityBundle>();
  const buckets = new Map<string, { t: number; tokens: number }>();

  let relayedHandshakes = 0;
  let relayedMessages = 0;
  let rejectedAuths = 0;

  function allow(key: string): boolean {
    const now = Date.now() / 1000;
    const prev = buckets.get(key) ?? { t: now, tokens: burst };
    const tokens = Math.min(burst, prev.tokens + (now - prev.t) * ratePerSec);
    if (tokens < 1) {
      buckets.set(key, { t: now, tokens });
      return false;
    }
    buckets.set(key, { t: now, tokens: tokens - 1 });
    return true;
  }

  const wss = new WebSocketServer({
    host,
    port,
    maxPayload: MAX_FRAME_BYTES,
  });

  wss.on('connection', (ws, req) => {
    const rlKey = `${req.socket.remoteAddress ?? 'unknown'}:${req.socket.remotePort ?? 0}`;
    const challengeNonce = randomBytes(32).toString('base64');
    let authedUserId: string | null = null;
    let challengeConsumed = false;

    const authTimer = setTimeout(() => {
      if (!authedUserId) {
        safeSend(ws, { t: 'err', code: 'auth_timeout', error: 'Authentication challenge timed out' });
        ws.close(4001, 'auth_timeout');
      }
    }, authTimeoutMs);

    safeSend(ws, { t: 'challenge', nonce: challengeNonce });

    ws.on('message', (raw) => {
      if (!allow(rlKey)) {
        safeSend(ws, { t: 'err', code: 'rate_limited', error: 'Rate limit exceeded' });
        return;
      }
      if (rawByteLength(raw) > MAX_FRAME_BYTES) {
        safeSend(ws, { t: 'err', code: 'frame_too_large', error: `Frame exceeds ${MAX_FRAME_BYTES} byte cap` });
        ws.close(1009, 'frame_too_large');
        return;
      }

      let msg: Record<string, unknown>;
      try {
        const parsed = JSON.parse(raw.toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('non-object');
        }
        msg = parsed as Record<string, unknown>;
      } catch {
        safeSend(ws, { t: 'err', code: 'malformed_json', error: 'Invalid JSON frame' });
        return;
      }

      if (msg.t === 'auth') {
        if (challengeConsumed) {
          safeSend(ws, { t: 'err', code: 'already_authenticated', error: 'Challenge already consumed' });
          return;
        }
        challengeConsumed = true;

        const userId = msg.userId;
        const dsaPubB64 = msg.dsaPubB64;
        const sigB64 = msg.sigB64;
        const bundle = msg.bundle;

        if (!isValidUserId(userId) || typeof dsaPubB64 !== 'string' || typeof sigB64 !== 'string') {
          rejectedAuths += 1;
          safeSend(ws, { t: 'err', code: 'invalid_auth', error: 'Malformed auth frame' });
          ws.close(4002, 'invalid_auth');
          return;
        }

        // Enforce ML-DSA-87 public-key pinning per userId (prevents identity spoofing/takeover)
        const existingPin = pinnedKeys.get(userId);
        if (existingPin && existingPin !== dsaPubB64) {
          rejectedAuths += 1;
          safeSend(ws, {
            t: 'err',
            code: 'key_mismatch',
            error: `Identity key mismatch: "${userId}" is pinned to a different ML-DSA-87 public key`,
          });
          ws.close(4003, 'key_mismatch');
          return;
        }

        if (!verifyAuthSignature(userId, challengeNonce, dsaPubB64, sigB64)) {
          rejectedAuths += 1;
          safeSend(ws, {
            t: 'err',
            code: 'invalid_signature',
            error: 'ML-DSA-87 challenge-response signature verification failed',
          });
          ws.close(4004, 'invalid_signature');
          return;
        }

        if (!verifyBundle(bundle, userId, dsaPubB64)) {
          rejectedAuths += 1;
          safeSend(ws, {
            t: 'err',
            code: 'invalid_bundle',
            error: 'Signed identity bundle failed ML-DSA-87 verification',
          });
          ws.close(4005, 'invalid_bundle');
          return;
        }

        // Replace stale socket only for the SAME verified cryptographic key
        const previousWs = clients.get(userId);
        if (previousWs && previousWs !== ws && previousWs.readyState === WebSocket.OPEN) {
          previousWs.close(4006, 'superseded_by_same_identity');
        }

        clearTimeout(authTimer);
        authedUserId = userId;
        pinnedKeys.set(userId, dsaPubB64);
        bundles.set(userId, bundle);
        clients.set(userId, ws);

        safeSend(ws, { t: 'ack', userId, onlineCount: clients.size });
        return;
      }

      if (!authedUserId) {
        safeSend(ws, {
          t: 'err',
          code: 'not_authenticated',
          error: 'Complete ML-DSA-87 challenge-response authentication first',
        });
        return;
      }

      if (msg.t === 'lookup') {
        if (!isValidUserId(msg.userId)) {
          safeSend(ws, { t: 'err', code: 'invalid_user_id', error: 'Invalid lookup userId' });
          return;
        }
        const found = bundles.get(msg.userId);
        if (!found) {
          safeSend(ws, {
            t: 'err',
            code: 'not_found',
            error: `No signed identity bundle found for "${msg.userId}"`,
          });
          return;
        }
        safeSend(ws, {
          t: 'bundle',
          userId: msg.userId,
          online: clients.has(msg.userId),
          bundle: found,
        });
        return;
      }

      if (msg.t === 'peers') {
        const peers = Array.from(clients.keys()).filter((id) => id !== authedUserId);
        safeSend(ws, { t: 'peers', peers });
        return;
      }

      if (msg.t === 'handshake') {
        const to = msg.to;
        const handshake = msg.handshake;
        if (!isValidUserId(to) || !handshake || typeof handshake !== 'object' || Array.isArray(handshake)) {
          safeSend(ws, { t: 'err', code: 'invalid_handshake', error: 'Malformed handshake frame' });
          return;
        }
        const hsObj = handshake as Record<string, unknown>;
        if (hsObj.from !== authedUserId || hsObj.to !== to) {
          safeSend(ws, {
            t: 'err',
            code: 'spoofed_header',
            error: 'Handshake routing header does not match authenticated identity',
          });
          return;
        }
        const dest = clients.get(to);
        if (!dest || dest.readyState !== WebSocket.OPEN) {
          safeSend(ws, { t: 'err', code: 'recipient_offline', error: `Peer "${to}" is offline` });
          return;
        }
        relayedHandshakes += 1;
        safeSend(dest, { t: 'handshake', from: authedUserId, handshake: hsObj });
        return;
      }

      if (msg.t === 'msg') {
        const to = msg.to;
        const envelope = msg.envelope;
        if (!isValidUserId(to) || !envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
          safeSend(ws, { t: 'err', code: 'invalid_msg', error: 'Malformed encrypted message frame' });
          return;
        }
        const envObj = envelope as Record<string, unknown>;
        if (envObj.from !== authedUserId || envObj.to !== to) {
          safeSend(ws, {
            t: 'err',
            code: 'spoofed_header',
            error: 'Envelope routing header does not match authenticated identity',
          });
          return;
        }
        const dest = clients.get(to);
        if (!dest || dest.readyState !== WebSocket.OPEN) {
          safeSend(ws, { t: 'err', code: 'recipient_offline', error: `Peer "${to}" is offline` });
          return;
        }
        relayedMessages += 1;
        safeSend(dest, { t: 'msg', from: authedUserId, envelope: envObj });
        return;
      }

      safeSend(ws, { t: 'err', code: 'unknown_type', error: `Unsupported frame type: ${String(msg.t)}` });
    });

    ws.on('close', () => {
      clearTimeout(authTimer);
      buckets.delete(rlKey);
      if (authedUserId && clients.get(authedUserId) === ws) {
        clients.delete(authedUserId);
      }
    });

    ws.on('error', () => {
      clearTimeout(authTimer);
    });
  });

  const actualPort = await new Promise<number>((resolvePort, rejectPort) => {
    wss.once('listening', () => {
      const addr = wss.address();
      if (addr && typeof addr === 'object') {
        resolvePort(addr.port);
      } else {
        resolvePort(port);
      }
    });
    wss.once('error', rejectPort);
  });

  const url = `ws://${host}:${actualPort}`;
  if (!options.quiet) {
    console.log(`[cocoon-relay] listening on ${url} (ML-DSA-87 auth, 64 KiB cap)`);
  }

  return {
    wss,
    port: actualPort,
    url,
    getStats: () => ({
      onlineUsers: clients.size,
      pinnedIdentities: pinnedKeys.size,
      relayedHandshakes,
      relayedMessages,
      rejectedAuths,
    }),
    close: async () => {
      for (const client of wss.clients) {
        client.terminate();
      }
      clients.clear();
      await new Promise<void>((resolveClose) => wss.close(() => resolveClose()));
    },
  };
}

const isMain =
  typeof process.argv[1] === 'string' &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const port = process.env.PORT ? Number(process.env.PORT) : 8787;
  const host = process.env.HOST ?? '0.0.0.0';
  void createRelayServer(port, { host });
}
