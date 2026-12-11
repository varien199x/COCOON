import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { WebSocket, WebSocketServer, type RawData } from 'ws';
import {
  RelayEnclave,
  type AttestationMode,
  type RelayAttestationQuote,
} from './attestation.js';

export const MAX_FRAME_BYTES = 512 * 1024; // 512 KiB cap (accommodates PQC handshakes + E2EE attachments)
export const MAILBOX_MAX_FRAMES = 50;
export const MAILBOX_TTL_MS = 24 * 60 * 60 * 1000;
export const MAILBOX_MAX_BYTES_PER_USER = 2 * 1024 * 1024; // 2 MiB per offline recipient

const ML_DSA_87_PUB_BYTES = 2592;
const ML_DSA_87_SIG_BYTES = 4627;
const ML_KEM_1024_PUB_BYTES = 1568;
const X25519_KEY_BYTES = 32;
const AUTH_TIMEOUT_MS = 15_000;
const MAX_RECENT_BEACONS = 30;
const MAX_SEEN_MESH_PACKETS = 512;

const BUNDLE_DOMAIN = 'cocoon/v2/identity-bundle';
const RELAY_AUTH_DOMAIN = 'cocoon/v2/relay-auth';
const BEACON_DOMAIN = 'cocoon/v3/public-beacon';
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

export interface SignedMeshBeacon {
  v: 3;
  id: string;
  channel: '#public-mesh';
  from: string;
  dsaPubB64: string;
  text: string;
  ts: number;
  sigB64: string;
}

export interface MeshPacketWire {
  v: 3;
  packetId: string;
  destHint: string;
  kind: 'envelope' | 'handshake' | 'beacon';
  ttl: number;
  hopCount: number;
  maxHops: number;
  routeTrace?: string[];
  payloadB64: string;
  createdAt: number;
}

export interface RelayOptions {
  host?: string;
  ratePerSec?: number;
  burst?: number;
  authTimeoutMs?: number;
  mailboxMaxFrames?: number;
  mailboxTtlMs?: number;
  teeQuotePath?: string;
  staticDir?: string;
  quiet?: boolean;
}

export interface RelayStats {
  onlineUsers: number;
  pinnedIdentities: number;
  relayedHandshakes: number;
  relayedMessages: number;
  relayedSignals: number;
  relayedMeshPackets: number;
  relayedBeacons: number;
  queuedMailboxFrames: number;
  rejectedAuths: number;
  attestationMode: AttestationMode;
  relayId: string;
}

export interface RelayHandle {
  server: Server;
  wss: WebSocketServer;
  port: number;
  url: string;
  httpUrl: string;
  enclave: RelayEnclave;
  getStats: () => RelayStats;
  close: () => Promise<void>;
}

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.webp': 'image/webp',
  '.woff2': 'font/woff2',
  '.ico': 'image/x-icon',
};

interface QueuedFrame {
  frame: ServerFrame;
  bytes: number;
  queuedAt: number;
  expiresAt: number;
}

type ServerFrame =
  | { t: 'challenge'; nonce: string; attestation: RelayAttestationQuote }
  | { t: 'ack'; userId: string; onlineCount: number; queuedDelivered: number }
  | { t: 'bundle'; userId: string; online: boolean; bundle: SignedIdentityBundle }
  | { t: 'peers'; peers: string[] }
  | { t: 'handshake'; from: string; handshake: Record<string, unknown>; queued?: boolean }
  | { t: 'msg'; from: string; envelope: Record<string, unknown>; queued?: boolean }
  | { t: 'queued'; to: string; frameType: 'handshake' | 'msg'; queuedCount: number }
  | { t: 'signal'; from: string; signal: Record<string, unknown> }
  | { t: 'mesh'; fromRelay: true; packet: MeshPacketWire }
  | { t: 'beacon'; beacon: SignedMeshBeacon }
  | { t: 'beacons'; beacons: SignedMeshBeacon[] }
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

function lpUtf8(value: string): Uint8Array {
  const bytes = textEncoder.encode(value);
  return concatBytes(u32be(bytes.length), bytes);
}

function verifyBundle(
  bundle: unknown,
  expectedUserId: string,
  expectedDsaPubB64: string,
): bundle is SignedIdentityBundle {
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

function verifyBeacon(
  beacon: unknown,
  expectedUserId: string,
  expectedDsaPubB64: string,
): beacon is SignedMeshBeacon {
  if (!beacon || typeof beacon !== 'object') return false;
  const b = beacon as Partial<SignedMeshBeacon>;
  if (
    b.v !== 3 ||
    b.channel !== '#public-mesh' ||
    b.from !== expectedUserId ||
    b.dsaPubB64 !== expectedDsaPubB64 ||
    typeof b.id !== 'string' ||
    b.id.length < 4 ||
    b.id.length > 64 ||
    typeof b.text !== 'string' ||
    b.text.length === 0 ||
    b.text.length > 1000 ||
    typeof b.ts !== 'number'
  ) {
    return false;
  }
  const dsaPub = decodeBase64(b.dsaPubB64);
  const sig = decodeBase64(b.sigB64);
  if (!dsaPub || dsaPub.length !== ML_DSA_87_PUB_BYTES || !sig || sig.length !== ML_DSA_87_SIG_BYTES) {
    return false;
  }
  const transcript = concatBytes(
    textEncoder.encode(BEACON_DOMAIN),
    lpUtf8(b.id),
    lpUtf8(b.channel),
    lpUtf8(b.from),
    lpUtf8(b.text),
    lpUtf8(String(b.ts)),
  );
  try {
    return ml_dsa87.verify(dsaPub, transcript, sig);
  } catch {
    return false;
  }
}

function isValidMeshPacket(packet: unknown): packet is MeshPacketWire {
  if (!packet || typeof packet !== 'object') return false;
  const p = packet as Partial<MeshPacketWire>;
  return (
    p.v === 3 &&
    typeof p.packetId === 'string' &&
    p.packetId.length >= 8 &&
    p.packetId.length <= 64 &&
    typeof p.destHint === 'string' &&
    /^[a-f0-9]{16}$/.test(p.destHint) &&
    (p.kind === 'envelope' || p.kind === 'handshake' || p.kind === 'beacon') &&
    typeof p.ttl === 'number' &&
    Number.isInteger(p.ttl) &&
    p.ttl >= 0 &&
    p.ttl <= 12 &&
    typeof p.hopCount === 'number' &&
    Number.isInteger(p.hopCount) &&
    p.hopCount >= 0 &&
    typeof p.maxHops === 'number' &&
    Number.isInteger(p.maxHops) &&
    p.maxHops >= 1 &&
    p.maxHops <= 12 &&
    typeof p.payloadB64 === 'string' &&
    p.payloadB64.length > 0 &&
    typeof p.createdAt === 'number'
  );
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
  const ratePerSec = options.ratePerSec ?? 30;
  const burst = options.burst ?? 60;
  const authTimeoutMs = options.authTimeoutMs ?? AUTH_TIMEOUT_MS;
  const mailboxMaxFrames = options.mailboxMaxFrames ?? MAILBOX_MAX_FRAMES;
  const mailboxTtlMs = options.mailboxTtlMs ?? MAILBOX_TTL_MS;

  const enclave = new RelayEnclave({ teeQuotePath: options.teeQuotePath });

  const clients = new Map<string, WebSocket>();
  const pinnedKeys = new Map<string, string>(); // userId -> dsaPubB64
  const bundles = new Map<string, SignedIdentityBundle>();
  const mailbox = new Map<string, QueuedFrame[]>(); // recipient userId -> opaque queued frames
  const buckets = new Map<string, { t: number; tokens: number }>();
  const seenMeshPackets = new Set<string>();
  const recentBeacons: SignedMeshBeacon[] = [];

  let relayedHandshakes = 0;
  let relayedMessages = 0;
  let relayedSignals = 0;
  let relayedMeshPackets = 0;
  let relayedBeacons = 0;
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

  function pruneMailboxFor(userId: string): QueuedFrame[] {
    const now = Date.now();
    const list = mailbox.get(userId);
    if (!list) return [];
    const active = list.filter((entry) => entry.expiresAt > now);
    if (active.length === 0) {
      mailbox.delete(userId);
    } else if (active.length !== list.length) {
      mailbox.set(userId, active);
    }
    return active;
  }

  function enqueueOfflineFrame(
    to: string,
    frame: ServerFrame,
  ): { ok: true; count: number } | { ok: false; error: string } {
    const active = pruneMailboxFor(to);
    const bytes = Buffer.byteLength(JSON.stringify(frame), 'utf8');
    if (active.length >= mailboxMaxFrames) {
      return { ok: false, error: `Offline mailbox full for "${to}" (${mailboxMaxFrames} frame cap)` };
    }
    const existingBytes = active.reduce((sum, item) => sum + item.bytes, 0);
    if (existingBytes + bytes > MAILBOX_MAX_BYTES_PER_USER) {
      return { ok: false, error: `Offline mailbox byte cap exceeded for "${to}"` };
    }
    const now = Date.now();
    active.push({
      frame,
      bytes,
      queuedAt: now,
      expiresAt: now + mailboxTtlMs,
    });
    mailbox.set(to, active);
    return { ok: true, count: active.length };
  }

  function totalMailboxFrames(): number {
    let total = 0;
    for (const userId of mailbox.keys()) {
      total += pruneMailboxFor(userId).length;
    }
    return total;
  }

  function rememberMeshPacket(packetId: string): boolean {
    if (seenMeshPackets.has(packetId)) return false;
    seenMeshPackets.add(packetId);
    if (seenMeshPackets.size > MAX_SEEN_MESH_PACKETS) {
      const oldest = seenMeshPackets.values().next().value;
      if (oldest) seenMeshPackets.delete(oldest);
    }
    return true;
  }

  const resolvedStaticDir = options.staticDir ? resolve(options.staticDir) : null;
  const serveStatic = resolvedStaticDir !== null && existsSync(join(resolvedStaticDir, 'index.html'));

  const httpServer = createServer((req: IncomingMessage, res: ServerResponse) => {
    const reqUrl = new URL(req.url ?? '/', 'http://localhost');
    if (reqUrl.pathname === '/health') {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(
        JSON.stringify({
          ok: true,
          relayId: enclave.relayId,
          attestationMode: enclave.mode,
          onlineUsers: clients.size,
          servingApp: serveStatic,
        }),
      );
      return;
    }

    if (!serveStatic || !resolvedStaticDir || (req.method !== 'GET' && req.method !== 'HEAD')) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('COCOON v3 blind relay — connect via WebSocket (ws:// or wss://)\n');
      return;
    }

    const cleanPath = decodeURIComponent(reqUrl.pathname).replace(/^\/+/, '');
    let targetPath = resolve(resolvedStaticDir, cleanPath || 'index.html');
    if (!targetPath.startsWith(resolvedStaticDir)) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }
    if (!existsSync(targetPath) || statSync(targetPath).isDirectory()) {
      targetPath = join(resolvedStaticDir, 'index.html');
    }
    try {
      const body = readFileSync(targetPath);
      const mime = MIME_TYPES[extname(targetPath).toLowerCase()] ?? 'application/octet-stream';
      res.writeHead(200, {
        'content-type': mime,
        'cache-control': targetPath.endsWith('index.html') ? 'no-cache' : 'public, max-age=31536000, immutable',
      });
      res.end(req.method === 'HEAD' ? undefined : body);
    } catch {
      res.writeHead(404);
      res.end('Not found');
    }
  });

  const wss = new WebSocketServer({
    server: httpServer,
    maxPayload: MAX_FRAME_BYTES,
  });

  wss.on('connection', (ws, req) => {
    const rlKey = `${req.socket.remoteAddress ?? 'unknown'}:${req.socket.remotePort ?? 0}`;
    const challengeNonce = randomBytes(32).toString('base64');
    const attestation = enclave.issueQuote(challengeNonce);
    let authedUserId: string | null = null;
    let authedDsaPubB64: string | null = null;
    let challengeConsumed = false;

    const authTimer = setTimeout(() => {
      if (!authedUserId) {
        safeSend(ws, { t: 'err', code: 'auth_timeout', error: 'Authentication challenge timed out' });
        ws.close(4001, 'auth_timeout');
      }
    }, authTimeoutMs);

    safeSend(ws, { t: 'challenge', nonce: challengeNonce, attestation });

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

        const previousWs = clients.get(userId);
        if (previousWs && previousWs !== ws && previousWs.readyState === WebSocket.OPEN) {
          previousWs.close(4006, 'superseded_by_same_identity');
        }

        clearTimeout(authTimer);
        authedUserId = userId;
        authedDsaPubB64 = dsaPubB64;
        pinnedKeys.set(userId, dsaPubB64);
        bundles.set(userId, bundle);
        clients.set(userId, ws);

        // Flush Zero-Knowledge Offline Store-and-Forward Mailbox in FIFO order
        const queued = pruneMailboxFor(userId);
        mailbox.delete(userId);

        safeSend(ws, {
          t: 'ack',
          userId,
          onlineCount: clients.size,
          queuedDelivered: queued.length,
        });

        for (const item of queued) {
          if (item.frame.t === 'handshake') relayedHandshakes += 1;
          if (item.frame.t === 'msg') relayedMessages += 1;
          safeSend(ws, item.frame);
        }
        return;
      }

      if (!authedUserId || !authedDsaPubB64) {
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
          const queuedRes = enqueueOfflineFrame(to, {
            t: 'handshake',
            from: authedUserId,
            handshake: hsObj,
            queued: true,
          });
          if (!queuedRes.ok) {
            safeSend(ws, { t: 'err', code: 'mailbox_full', error: queuedRes.error });
            return;
          }
          safeSend(ws, { t: 'queued', to, frameType: 'handshake', queuedCount: queuedRes.count });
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
          const queuedRes = enqueueOfflineFrame(to, {
            t: 'msg',
            from: authedUserId,
            envelope: envObj,
            queued: true,
          });
          if (!queuedRes.ok) {
            safeSend(ws, { t: 'err', code: 'mailbox_full', error: queuedRes.error });
            return;
          }
          safeSend(ws, { t: 'queued', to, frameType: 'msg', queuedCount: queuedRes.count });
          return;
        }
        relayedMessages += 1;
        safeSend(dest, { t: 'msg', from: authedUserId, envelope: envObj });
        return;
      }

      // Direct P2P WebRTC signaling (ICE/SDP offer/answer forwarding, zero VPN)
      if (msg.t === 'signal') {
        const to = msg.to;
        const signal = msg.signal;
        if (!isValidUserId(to) || !signal || typeof signal !== 'object' || Array.isArray(signal)) {
          safeSend(ws, { t: 'err', code: 'invalid_signal', error: 'Malformed WebRTC signal frame' });
          return;
        }
        const dest = clients.get(to);
        if (!dest || dest.readyState !== WebSocket.OPEN) {
          safeSend(ws, { t: 'err', code: 'recipient_offline', error: `Peer "${to}" is offline for WebRTC signaling` });
          return;
        }
        relayedSignals += 1;
        safeSend(dest, { t: 'signal', from: authedUserId, signal: signal as Record<string, unknown> });
        return;
      }

      // Multi-hop sealed-sender gossip mesh packet forwarding (relay sees only destHint & opaque payloadB64)
      if (msg.t === 'mesh') {
        const packet = msg.packet;
        if (!isValidMeshPacket(packet)) {
          safeSend(ws, { t: 'err', code: 'invalid_mesh', error: 'Malformed mesh gossip packet' });
          return;
        }
        if (packet.ttl < 1 || !rememberMeshPacket(packet.packetId)) {
          return;
        }
        const forwarded: MeshPacketWire = {
          ...packet,
          ttl: packet.ttl - 1,
          hopCount: packet.hopCount + 1,
          routeTrace: packet.routeTrace
            ? [...packet.routeTrace, `relay:${enclave.relayId.slice(0, 6)}`]
            : undefined,
        };
        relayedMeshPackets += 1;
        for (const [peerId, peerWs] of clients.entries()) {
          if (peerId !== authedUserId && peerWs.readyState === WebSocket.OPEN) {
            safeSend(peerWs, { t: 'mesh', fromRelay: true, packet: forwarded });
          }
        }
        return;
      }

      // #public-mesh ML-DSA-87 signed broadcast channel
      if (msg.t === 'beacon') {
        if (!verifyBeacon(msg.beacon, authedUserId, authedDsaPubB64)) {
          safeSend(ws, {
            t: 'err',
            code: 'invalid_beacon',
            error: 'Public mesh beacon failed ML-DSA-87 signature verification',
          });
          return;
        }
        const validBeacon = msg.beacon;
        recentBeacons.push(validBeacon);
        if (recentBeacons.length > MAX_RECENT_BEACONS) {
          recentBeacons.shift();
        }
        relayedBeacons += 1;
        for (const peerWs of clients.values()) {
          if (peerWs.readyState === WebSocket.OPEN) {
            safeSend(peerWs, { t: 'beacon', beacon: validBeacon });
          }
        }
        return;
      }

      if (msg.t === 'beacons') {
        safeSend(ws, { t: 'beacons', beacons: [...recentBeacons] });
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
    httpServer.once('listening', () => {
      const addr = httpServer.address();
      if (addr && typeof addr === 'object') {
        resolvePort(addr.port);
      } else {
        resolvePort(port);
      }
    });
    httpServer.once('error', rejectPort);
    httpServer.listen(port, host);
  });

  const url = `ws://${host}:${actualPort}`;
  const httpUrl = `http://${host === '0.0.0.0' ? 'localhost' : host}:${actualPort}`;
  if (!options.quiet) {
    console.log(
      `[cocoon-relay] listening on ${url} (ML-DSA-87 auth, TEE=${enclave.mode}, 512 KiB cap, offline mailbox=${mailboxMaxFrames})`,
    );
    if (serveStatic) {
      console.log(`[cocoon-app]   serving web UI at ${httpUrl}`);
    }
  }

  return {
    server: httpServer,
    wss,
    port: actualPort,
    url,
    httpUrl,
    enclave,
    getStats: () => ({
      onlineUsers: clients.size,
      pinnedIdentities: pinnedKeys.size,
      relayedHandshakes,
      relayedMessages,
      relayedSignals,
      relayedMeshPackets,
      relayedBeacons,
      queuedMailboxFrames: totalMailboxFrames(),
      rejectedAuths,
      attestationMode: enclave.mode,
      relayId: enclave.relayId,
    }),
    close: async () => {
      for (const client of wss.clients) {
        client.terminate();
      }
      clients.clear();
      mailbox.clear();
      enclave.destroy();
      await new Promise<void>((resolveClose) => wss.close(() => resolveClose()));
      await new Promise<void>((resolveHttp) => httpServer.close(() => resolveHttp()));
    },
  };
}

const isMain =
  typeof process.argv[1] === 'string' &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const port = process.env.PORT ? Number(process.env.PORT) : 8787;
  const host = process.env.HOST ?? '0.0.0.0';
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const defaultStatic = resolve(currentDir, '../../app/dist');
  const staticDir = process.env.STATIC_DIR ?? (existsSync(join(defaultStatic, 'index.html')) ? defaultStatic : undefined);
  void createRelayServer(port, { host, staticDir });
}
