import type { SignedMeshBeacon } from '../crypto/beacon';
import type { WireEnvelope } from '../crypto/envelope';
import {
  signRelayAuth,
  type IdentityKeys,
  type SignedHandshake,
  type SignedIdentityBundle,
} from '../crypto/pqc';
import {
  verifyRelayAttestation,
  type AttestationVerificationResult,
  type PinnedRelayRecord,
  type RelayAttestationQuote,
} from '../crypto/tee';
import type { MeshPacket } from '../mesh/router';
import type { WebRtcSignalPayload } from '../mesh/webrtc';

export type RelayConnectionState =
  | 'disconnected'
  | 'connecting'
  | 'authenticating'
  | 'connected'
  | 'error';

export type ServerFrame =
  | { t: 'challenge'; nonce: string; attestation?: RelayAttestationQuote }
  | { t: 'ack'; userId: string; onlineCount: number; queuedDelivered?: number }
  | { t: 'bundle'; userId: string; online: boolean; bundle: SignedIdentityBundle }
  | { t: 'peers'; peers: string[] }
  | { t: 'handshake'; from: string; handshake: SignedHandshake; queued?: boolean }
  | { t: 'msg'; from: string; envelope: WireEnvelope; queued?: boolean }
  | { t: 'queued'; to: string; frameType: 'handshake' | 'msg'; queuedCount: number }
  | { t: 'signal'; from: string; signal: WebRtcSignalPayload }
  | { t: 'mesh'; fromRelay: true; packet: MeshPacket }
  | { t: 'beacon'; beacon: SignedMeshBeacon }
  | { t: 'beacons'; beacons: SignedMeshBeacon[] }
  | { t: 'err'; code: string; error: string };

export interface WireTapEvent {
  id: string;
  ts: number;
  direction: 'tx' | 'rx';
  transport?: 'relay' | 'p2p' | 'mesh' | 'lora';
  type: string;
  bytes: number;
  summary: string;
  payload: unknown;
}

export interface RelayHandlers {
  pinnedRelay?: PinnedRelayRecord | null;
  onStateChange?: (state: RelayConnectionState, detail?: string) => void;
  onAttestation?: (result: AttestationVerificationResult) => void;
  onAuthenticated?: (userId: string, onlineCount: number, queuedDelivered: number) => void;
  onBundle?: (userId: string, online: boolean, bundle: SignedIdentityBundle) => void;
  onPeers?: (peers: string[]) => void;
  onHandshake?: (from: string, handshake: SignedHandshake, queued: boolean) => void;
  onEnvelope?: (from: string, envelope: WireEnvelope, queued: boolean) => void;
  onQueued?: (to: string, frameType: 'handshake' | 'msg', queuedCount: number) => void;
  onSignal?: (from: string, signal: WebRtcSignalPayload) => void;
  onMeshPacket?: (packet: MeshPacket) => void;
  onBeacon?: (beacon: SignedMeshBeacon) => void;
  onBeacons?: (beacons: SignedMeshBeacon[]) => void;
  onError?: (code: string, error: string) => void;
  onWireFrame?: (event: WireTapEvent) => void;
}

let frameCounter = 0;
export function nextWireFrameId(): string {
  frameCounter += 1;
  return `wf-${Date.now()}-${frameCounter}`;
}

function summarizeFrame(frame: Record<string, unknown>): string {
  switch (frame.t) {
    case 'challenge': {
      const att = frame.attestation as Partial<RelayAttestationQuote> | undefined;
      return att?.attestation_mode
        ? `32B challenge + ${att.attestation_mode} ML-DSA-87 quote`
        : '32B relay nonce challenge';
    }
    case 'auth':
      return `ML-DSA-87 signed auth + identity bundle (${String(frame.userId)})`;
    case 'ack':
      return `Authenticated as ${String(frame.userId)} (${String(frame.onlineCount)} online, ${String(frame.queuedDelivered ?? 0)} queued)`;
    case 'lookup':
      return `Lookup signed bundle for ${String(frame.userId)}`;
    case 'bundle':
      return `Signed bundle for ${String(frame.userId)} (${frame.online ? 'online' : 'offline'})`;
    case 'peers':
      return Array.isArray(frame.peers) ? `Online peers (${frame.peers.length})` : 'Request online peers';
    case 'handshake': {
      const hs = frame.handshake as Partial<SignedHandshake> | undefined;
      return `Hybrid X25519+ML-KEM-1024 handshake (epoch ${hs?.epoch ?? '?'})${frame.queued ? ' [MAILBOX]' : ''}`;
    }
    case 'msg': {
      const env = frame.envelope as Partial<WireEnvelope> | undefined;
      return `XChaCha20-Poly1305 ciphertext (E${env?.epoch ?? '?'} #${env?.seq ?? '?'})${frame.queued ? ' [MAILBOX]' : ''}`;
    }
    case 'queued':
      return `Stored opaque ${String(frame.frameType)} in offline mailbox for ${String(frame.to)} (${String(frame.queuedCount)} queued)`;
    case 'signal': {
      const sig = frame.signal as { kind?: string } | undefined;
      return `WebRTC P2P ${String(sig?.kind ?? 'signal')} (${String(frame.to ?? frame.from ?? '')})`;
    }
    case 'mesh': {
      const pkt = frame.packet as Partial<MeshPacket> | undefined;
      return `Sealed-sender mesh gossip (hint ${String(pkt?.destHint ?? '?')}, hop ${pkt?.hopCount ?? 0}, ttl ${pkt?.ttl ?? 0})`;
    }
    case 'beacon': {
      const b = frame.beacon as Partial<SignedMeshBeacon> | undefined;
      return `#public-mesh ML-DSA-87 beacon from ${String(b?.from ?? '?')}`;
    }
    case 'beacons':
      return Array.isArray(frame.beacons) ? `#public-mesh history (${frame.beacons.length} beacons)` : 'Request #public-mesh history';
    case 'err':
      return `Relay error [${String(frame.code)}]: ${String(frame.error)}`;
    default:
      return String(frame.t ?? 'frame');
  }
}

export const LOCAL_MESH_URL = 'local://browser-mesh';
const LOCAL_MESH_CHANNEL = 'cocoon-v3-local-mesh';

type LocalMeshWireMsg =
  | { kind: 'hello'; bundle: SignedIdentityBundle }
  | { kind: 'hello-ack'; bundle: SignedIdentityBundle }
  | { kind: 'bye'; userId: string }
  | { kind: 'handshake'; from: string; to: string; handshake: SignedHandshake }
  | { kind: 'msg'; from: string; to: string; envelope: WireEnvelope }
  | { kind: 'signal'; from: string; to: string; signal: WebRtcSignalPayload }
  | { kind: 'mesh'; from: string; packet: MeshPacket }
  | { kind: 'beacon'; beacon: SignedMeshBeacon };

export class RelayClient {
  private ws: WebSocket | null = null;
  private localChannel: BroadcastChannel | null = null;
  private localSelfId: string | null = null;
  private localSelfBundle: SignedIdentityBundle | null = null;
  private localPeers = new Map<string, SignedIdentityBundle>();
  private state: RelayConnectionState = 'disconnected';
  private handlers: RelayHandlers = {};
  private generation = 0;

  public getState(): RelayConnectionState {
    return this.state;
  }

  private setState(next: RelayConnectionState, detail?: string): void {
    this.state = next;
    this.handlers.onStateChange?.(next, detail);
  }

  private emitWire(direction: 'tx' | 'rx', raw: string, parsed: Record<string, unknown>): void {
    this.handlers.onWireFrame?.({
      id: nextWireFrameId(),
      ts: Date.now(),
      direction,
      transport: 'relay',
      type: String(parsed.t ?? 'unknown'),
      bytes: new TextEncoder().encode(raw).byteLength,
      summary: summarizeFrame(parsed),
      payload: parsed,
    });
  }

  private emitLocalWire(direction: 'tx' | 'rx', type: string, payload: Record<string, unknown>): void {
    const raw = JSON.stringify(payload);
    this.handlers.onWireFrame?.({
      id: nextWireFrameId(),
      ts: Date.now(),
      direction,
      transport: 'mesh',
      type,
      bytes: new TextEncoder().encode(raw).byteLength,
      summary: `[LOCAL MESH] ${summarizeFrame(payload)}`,
      payload,
    });
  }

  private sendRaw(frame: Record<string, unknown>): boolean {
    if (this.localChannel && this.localSelfId) {
      return this.sendLocalMesh(frame);
    }
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return false;
    }
    const raw = JSON.stringify(frame);
    this.ws.send(raw);
    this.emitWire('tx', raw, frame);
    return true;
  }

  private sendLocalMesh(frame: Record<string, unknown>): boolean {
    if (!this.localChannel || !this.localSelfId) return false;
    const t = String(frame.t ?? '');
    if (t === 'peers') {
      this.handlers.onPeers?.(Array.from(this.localPeers.keys()));
      return true;
    }
    if (t === 'beacons') {
      return true;
    }
    if (t === 'lookup') {
      const uid = String(frame.userId ?? '');
      const b = this.localPeers.get(uid);
      if (b) {
        this.handlers.onBundle?.(uid, true, b);
      } else {
        this.handlers.onError?.('not_found', `Peer "@${uid}" not active in another browser tab yet.`);
      }
      return true;
    }
    if (t === 'handshake') {
      const msg: LocalMeshWireMsg = {
        kind: 'handshake',
        from: this.localSelfId,
        to: String(frame.to),
        handshake: frame.handshake as SignedHandshake,
      };
      this.localChannel.postMessage(msg);
      this.emitLocalWire('tx', 'handshake', frame);
      return true;
    }
    if (t === 'msg') {
      const msg: LocalMeshWireMsg = {
        kind: 'msg',
        from: this.localSelfId,
        to: String(frame.to),
        envelope: frame.envelope as WireEnvelope,
      };
      this.localChannel.postMessage(msg);
      this.emitLocalWire('tx', 'msg', frame);
      return true;
    }
    if (t === 'signal') {
      const msg: LocalMeshWireMsg = {
        kind: 'signal',
        from: this.localSelfId,
        to: String(frame.to),
        signal: frame.signal as WebRtcSignalPayload,
      };
      this.localChannel.postMessage(msg);
      this.emitLocalWire('tx', 'signal', frame);
      return true;
    }
    if (t === 'mesh') {
      const msg: LocalMeshWireMsg = {
        kind: 'mesh',
        from: this.localSelfId,
        packet: frame.packet as MeshPacket,
      };
      this.localChannel.postMessage(msg);
      this.emitLocalWire('tx', 'mesh', frame);
      return true;
    }
    if (t === 'beacon') {
      const beacon = frame.beacon as SignedMeshBeacon;
      const msg: LocalMeshWireMsg = { kind: 'beacon', beacon };
      this.localChannel.postMessage(msg);
      this.emitLocalWire('tx', 'beacon', frame);
      // Echo back to self just like the relay does
      this.handlers.onBeacon?.(beacon);
      return true;
    }
    return false;
  }

  private connectLocalMesh(
    myGen: number,
    identity: IdentityKeys,
    bundle: SignedIdentityBundle,
  ): void {
    if (typeof BroadcastChannel === 'undefined') {
      this.setState('error', 'BroadcastChannel not supported in this browser; configure a ws:// relay.');
      return;
    }
    const ch = new BroadcastChannel(LOCAL_MESH_CHANNEL);
    this.localChannel = ch;
    this.localSelfId = identity.userId;
    this.localSelfBundle = bundle;
    this.localPeers.clear();

    ch.onmessage = (ev: MessageEvent<LocalMeshWireMsg>) => {
      if (this.generation !== myGen) return;
      const msg = ev.data;
      if (!msg || typeof msg !== 'object') return;

      switch (msg.kind) {
        case 'hello': {
          if (msg.bundle.userId === identity.userId) return;
          this.localPeers.set(msg.bundle.userId, msg.bundle);
          this.handlers.onPeers?.(Array.from(this.localPeers.keys()));
          if (this.localSelfBundle) {
            ch.postMessage({ kind: 'hello-ack', bundle: this.localSelfBundle } satisfies LocalMeshWireMsg);
          }
          break;
        }
        case 'hello-ack': {
          if (msg.bundle.userId === identity.userId) return;
          this.localPeers.set(msg.bundle.userId, msg.bundle);
          this.handlers.onPeers?.(Array.from(this.localPeers.keys()));
          break;
        }
        case 'bye': {
          if (this.localPeers.delete(msg.userId)) {
            this.handlers.onPeers?.(Array.from(this.localPeers.keys()));
          }
          break;
        }
        case 'handshake': {
          if (msg.to !== identity.userId) return;
          this.emitLocalWire('rx', 'handshake', { t: 'handshake', from: msg.from, handshake: msg.handshake });
          this.handlers.onHandshake?.(msg.from, msg.handshake, false);
          break;
        }
        case 'msg': {
          if (msg.to !== identity.userId) return;
          this.emitLocalWire('rx', 'msg', { t: 'msg', from: msg.from, envelope: msg.envelope });
          this.handlers.onEnvelope?.(msg.from, msg.envelope, false);
          break;
        }
        case 'signal': {
          if (msg.to !== identity.userId) return;
          this.handlers.onSignal?.(msg.from, msg.signal);
          break;
        }
        case 'mesh': {
          if (msg.from === identity.userId) return;
          this.emitLocalWire('rx', 'mesh', { t: 'mesh', packet: msg.packet });
          this.handlers.onMeshPacket?.(msg.packet);
          break;
        }
        case 'beacon': {
          this.emitLocalWire('rx', 'beacon', { t: 'beacon', beacon: msg.beacon });
          this.handlers.onBeacon?.(msg.beacon);
          break;
        }
      }
    };

    this.setState('connected', `Zero-Server Browser Mesh (${identity.userId})`);
    this.handlers.onAuthenticated?.(identity.userId, 1, 0);
    ch.postMessage({ kind: 'hello', bundle } satisfies LocalMeshWireMsg);
  }

  public connect(
    url: string,
    identity: IdentityKeys,
    bundle: SignedIdentityBundle,
    handlers: RelayHandlers,
  ): void {
    this.disconnect();
    const myGen = ++this.generation;
    this.handlers = handlers;

    if (url.trim() === LOCAL_MESH_URL) {
      this.connectLocalMesh(myGen, identity, bundle);
      return;
    }

    this.setState('connecting', `Dialing ${url}`);

    let ws: WebSocket;
    try {
      ws = new WebSocket(url);
    } catch {
      this.setState('error', `Invalid WebSocket URL: ${url}`);
      return;
    }
    this.ws = ws;

    ws.addEventListener('open', () => {
      if (this.generation !== myGen) return;
      this.setState('authenticating', 'Awaiting TEE attestation & ML-DSA-87 challenge');
    });

    ws.addEventListener('message', (ev) => {
      if (this.generation !== myGen) return;
      const raw = typeof ev.data === 'string' ? ev.data : '';
      if (!raw) return;

      let frame: ServerFrame;
      try {
        frame = JSON.parse(raw) as ServerFrame;
      } catch {
        return;
      }
      this.emitWire('rx', raw, frame as unknown as Record<string, unknown>);

      switch (frame.t) {
        case 'challenge': {
          const attResult = verifyRelayAttestation(
            frame.attestation,
            frame.nonce,
            this.handlers.pinnedRelay,
          );
          this.handlers.onAttestation?.(attResult);

          if (!attResult.valid) {
            this.setState('error', attResult.reason ?? 'Relay TEE attestation failed');
            ws.close(4010, attResult.pinMismatch ? 'tee_pin_mismatch' : 'invalid_tee_quote');
            return;
          }

          this.setState('authenticating', 'Signing 32B challenge with ML-DSA-87');
          const sigB64 = signRelayAuth(identity, frame.nonce);
          this.sendRaw({
            t: 'auth',
            userId: identity.userId,
            dsaPubB64: bundle.dsaPubB64,
            bundle,
            sigB64,
          });
          break;
        }
        case 'ack': {
          this.setState('connected', `Connected as ${frame.userId}`);
          this.handlers.onAuthenticated?.(
            frame.userId,
            frame.onlineCount,
            frame.queuedDelivered ?? 0,
          );
          this.listPeers();
          this.requestBeacons();
          break;
        }
        case 'bundle': {
          this.handlers.onBundle?.(frame.userId, frame.online, frame.bundle);
          break;
        }
        case 'peers': {
          this.handlers.onPeers?.(frame.peers);
          break;
        }
        case 'handshake': {
          this.handlers.onHandshake?.(frame.from, frame.handshake, Boolean(frame.queued));
          break;
        }
        case 'msg': {
          this.handlers.onEnvelope?.(frame.from, frame.envelope, Boolean(frame.queued));
          break;
        }
        case 'queued': {
          this.handlers.onQueued?.(frame.to, frame.frameType, frame.queuedCount);
          break;
        }
        case 'signal': {
          this.handlers.onSignal?.(frame.from, frame.signal);
          break;
        }
        case 'mesh': {
          this.handlers.onMeshPacket?.(frame.packet);
          break;
        }
        case 'beacon': {
          this.handlers.onBeacon?.(frame.beacon);
          break;
        }
        case 'beacons': {
          this.handlers.onBeacons?.(frame.beacons);
          break;
        }
        case 'err': {
          this.handlers.onError?.(frame.code, frame.error);
          break;
        }
      }
    });

    ws.addEventListener('error', () => {
      if (this.generation !== myGen) return;
      this.setState('error', `WebSocket error connecting to ${url}`);
    });

    ws.addEventListener('close', (ev) => {
      if (this.generation !== myGen) return;
      this.ws = null;
      if (this.state !== 'error') {
        const reason = ev.reason ? ` (${ev.reason})` : '';
        this.setState('disconnected', `Socket closed${reason}`);
      }
    });
  }

  public disconnect(): void {
    this.generation += 1;
    if (this.localChannel) {
      try {
        if (this.localSelfId) {
          this.localChannel.postMessage({ kind: 'bye', userId: this.localSelfId } satisfies LocalMeshWireMsg);
        }
        this.localChannel.close();
      } catch {
        // ignore close errors
      }
      this.localChannel = null;
      this.localSelfId = null;
      this.localSelfBundle = null;
      this.localPeers.clear();
    }
    if (this.ws) {
      const sock = this.ws;
      this.ws = null;
      try {
        sock.close(1000, 'client_disconnect');
      } catch {
        // ignore close errors on already-closing sockets
      }
    }
    if (this.state !== 'disconnected') {
      this.setState('disconnected', 'Disconnected');
    }
  }

  public lookupPeer(userId: string): boolean {
    return this.sendRaw({ t: 'lookup', userId });
  }

  public listPeers(): boolean {
    return this.sendRaw({ t: 'peers' });
  }

  public sendHandshake(to: string, handshake: SignedHandshake): boolean {
    return this.sendRaw({ t: 'handshake', to, handshake });
  }

  public sendEnvelope(to: string, envelope: WireEnvelope): boolean {
    return this.sendRaw({ t: 'msg', to, envelope });
  }

  public sendSignal(to: string, signal: WebRtcSignalPayload): boolean {
    return this.sendRaw({ t: 'signal', to, signal });
  }

  public sendMeshPacket(packet: MeshPacket): boolean {
    return this.sendRaw({ t: 'mesh', packet });
  }

  public sendBeacon(beacon: SignedMeshBeacon): boolean {
    return this.sendRaw({ t: 'beacon', beacon });
  }

  public requestBeacons(): boolean {
    return this.sendRaw({ t: 'beacons' });
  }
}

function resolveDefaultWsUrl(): string {
  const envUrl = (import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_WS_URL;
  if (envUrl) return envUrl;
  if (typeof window === 'undefined') return 'ws://localhost:8787';

  const { protocol, hostname, host, port } = window.location;
  // Static hosts like GitHub Pages or file:// default cleanly to zero-server Browser Mesh
  if (protocol === 'file:' || hostname.endsWith('.github.io')) {
    return LOCAL_MESH_URL;
  }
  // Vite dev server on :5173 points at local blind relay on :8787
  if ((hostname === 'localhost' || hostname === '127.0.0.1') && port === '5173') {
    return 'ws://localhost:8787';
  }
  // Single-port deployment (npm start / Docker / reverse proxy): upgrade same host to ws(s)://
  const wsProto = protocol === 'https:' ? 'wss:' : 'ws:';
  return `${wsProto}//${host}`;
}

export const DEFAULT_WS_URL: string = resolveDefaultWsUrl();
