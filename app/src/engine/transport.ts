import {
  verifyRelayAttestationWasm,
  type AttestationVerification,
  type PinnedRelay,
  type RelayAttestationQuote,
} from './wasm';

export const LOCAL_MESH_URL = 'local://browser-mesh';
const LOCAL_MESH_CHANNEL = 'cocoon-v4-local-room-mesh';

export type TransportConnectionState = 'disconnected' | 'connecting' | 'connected' | 'error';
export type ActiveTransportKind = 'relay-ws' | 'local-mesh' | 'webrtc-p2p' | 'lora-230b' | 'offline';

export interface WireTapEntry {
  id: string;
  ts: number;
  direction: 'tx' | 'rx';
  transport: ActiveTransportKind;
  frameType: string;
  bytes: number;
  summary: string;
  preview: string;
}

export type ServerFrame =
  | { t: 'hello'; conn_id: string; nonce: string; attestation: RelayAttestationQuote }
  | {
      t: 'room_ready';
      routing_token: string;
      conn_id: string;
      expires_at_ms: number;
      online_slots: number;
    }
  | { t: 'invite_registered'; routing_token: string }
  | {
      t: 'join_request';
      routing_token: string;
      from_conn_id: string;
      sealed_join_blob: Record<string, unknown>;
    }
  | {
      t: 'room_commit';
      routing_token: string;
      from_conn_id: string;
      commit: Record<string, unknown>;
    }
  | {
      t: 'room_msg';
      routing_token: string;
      from_conn_id: string;
      envelope: Record<string, unknown>;
    }
  | {
      t: 'room_signal';
      routing_token: string;
      from_conn_id: string;
      signal: Record<string, unknown>;
    }
  | { t: 'mesh'; packet: Record<string, unknown> }
  | { t: 'room_expired'; routing_token: string }
  | { t: 'slot_count'; routing_token: string; online_slots: number }
  | { t: 'err'; code: string; error: string };

export interface RoomTransportHandlers {
  pinnedRelay: PinnedRelay | null;
  onStateChange: (state: TransportConnectionState, detail: string) => void;
  onAttestation: (ver: AttestationVerification, quote: RelayAttestationQuote) => void;
  onReady: (connId: string) => void;
  onRoomReady: (routingToken: string, onlineSlots: number, expiresAtMs: number) => void;
  onSlotCount: (routingToken: string, onlineSlots: number) => void;
  onJoinRequest: (routingToken: string, fromConnId: string, sealedBlob: Record<string, unknown>) => void;
  onRoomCommit: (routingToken: string, fromConnId: string, commit: Record<string, unknown>) => void;
  onRoomMsg: (routingToken: string, fromConnId: string, envelope: Record<string, unknown>) => void;
  onRoomExpired: (routingToken: string) => void;
  onError: (code: string, error: string) => void;
  onWireTap: (entry: WireTapEntry) => void;
}

let wireIdSeq = 0;
function nextWireId(): string {
  wireIdSeq += 1;
  return `w-${Date.now()}-${wireIdSeq}`;
}

function summarizeWire(obj: Record<string, unknown>): string {
  const t = String(obj.t ?? 'frame');
  switch (t) {
    case 'hello':
      return 'Relay challenge + ML-DSA-87 attestation quote';
    case 'create_room':
      return 'Register opaque 32B room routing token (no plaintext metadata)';
    case 'join_request':
      return 'Opaque encrypted join request blob';
    case 'room_commit':
      return 'ML-DSA-87 signed Epoch Commit + per-member Hybrid KEM wraps';
    case 'room_msg':
      return 'Padded XChaCha20-Poly1305 ratcheted room ciphertext';
    case 'room_ready':
      return `Room slot active (${String(obj.online_slots ?? 1)} connected)`;
    case 'room_expired':
      return 'Room expired & purged by relay';
    case 'err':
      return `Relay error [${String(obj.code)}]: ${String(obj.error)}`;
    default:
      return t;
  }
}

function compactPreview(obj: unknown): string {
  try {
    return JSON.stringify(
      obj,
      (_k, v) => {
        if (typeof v === 'string' && v.length > 56) {
          return `${v.slice(0, 24)}…[${v.length}c]`;
        }
        return v;
      },
      2,
    );
  } catch {
    return '{}';
  }
}

export function resolveDefaultRelayUrl(): string {
  const envUrl = (import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_WS_URL;
  if (envUrl) return envUrl;
  if (typeof window === 'undefined') return 'ws://127.0.0.1:8787/ws';
  const { protocol, hostname, host, port } = window.location;
  if (protocol === 'file:' || hostname.endsWith('.github.io')) {
    return LOCAL_MESH_URL;
  }
  if ((hostname === 'localhost' || hostname === '127.0.0.1') && port === '5173') {
    return 'ws://127.0.0.1:8787/ws';
  }
  const wsProto = protocol === 'https:' ? 'wss:' : 'ws:';
  return `${wsProto}//${host}/ws`;
}

/**
 * Unified room transport supporting:
 * - Zero-Knowledge Rust WebSocket Relay (with bounded reconnect & queuing)
 * - Zero-Server Local Browser Mesh (BroadcastChannel) for instant offline / multi-tab use
 * - Privacy-preserving Relay-Only default (no silent third-party STUN / peer IP leak)
 */
export class RoomTransport {
  private ws: WebSocket | null = null;
  private bc: BroadcastChannel | null = null;
  private localConnId: string = '';
  private activeKind: ActiveTransportKind = 'offline';
  private state: TransportConnectionState = 'disconnected';
  private handlers: RoomTransportHandlers | null = null;
  private pendingOutbound: string[] = [];
  private generation = 0;
  private targetUrl = '';
  private reconnectTimer: number | null = null;
  private reconnectAttempt = 0;
  private subscribedRoutingToken: string | null = null;

  public getTransportKind(): ActiveTransportKind {
    return this.activeKind;
  }

  public getState(): TransportConnectionState {
    return this.state;
  }

  public connect(url: string, handlers: RoomTransportHandlers): void {
    this.disconnect();
    this.handlers = handlers;
    this.targetUrl = url.trim();
    this.reconnectAttempt = 0;
    const gen = ++this.generation;

    if (this.targetUrl === LOCAL_MESH_URL) {
      this.connectLocalMesh(gen);
    } else {
      this.connectWs(gen);
    }
  }

  private setState(next: TransportConnectionState, detail: string): void {
    this.state = next;
    this.handlers?.onStateChange(next, detail);
  }

  private emitTap(
    direction: 'tx' | 'rx',
    transport: ActiveTransportKind,
    frame: Record<string, unknown>,
    bytes: number,
  ): void {
    this.handlers?.onWireTap({
      id: nextWireId(),
      ts: Date.now(),
      direction,
      transport,
      frameType: String(frame.t ?? 'frame'),
      bytes,
      summary: summarizeWire(frame),
      preview: compactPreview(frame),
    });
  }

  private connectLocalMesh(gen: number): void {
    if (typeof BroadcastChannel === 'undefined') {
      this.setState('error', 'BroadcastChannel unavailable; specify a WebSocket relay URL.');
      return;
    }
    const rnd = new Uint8Array(8);
    crypto.getRandomValues(rnd);
    this.localConnId = `local-${Array.from(rnd, (b) => b.toString(16).padStart(2, '0')).join('')}`;
    const bc = new BroadcastChannel(LOCAL_MESH_CHANNEL);
    this.bc = bc;
    this.activeKind = 'local-mesh';

    bc.onmessage = (ev: MessageEvent<{ fromConnId: string; frame: Record<string, unknown> }>) => {
      if (this.generation !== gen) return;
      const pkt = ev.data;
      if (!pkt || pkt.fromConnId === this.localConnId || !pkt.frame) return;
      const frame = pkt.frame;
      const rawLen = JSON.stringify(frame).length;
      this.emitTap('rx', 'local-mesh', frame, rawLen);

      const t = String(frame.t ?? '');
      const rt = String(frame.routing_token ?? '');
      if (t === 'join_request') {
        this.handlers?.onJoinRequest(
          rt,
          pkt.fromConnId,
          frame.sealed_join_blob as Record<string, unknown>,
        );
      } else if (t === 'room_commit') {
        const target = frame.target_conn_id as string | undefined;
        if (!target || target === this.localConnId) {
          this.handlers?.onRoomCommit(rt, pkt.fromConnId, frame.commit as Record<string, unknown>);
        }
        if (frame.terminate) {
          this.handlers?.onRoomExpired(rt);
        }
      } else if (t === 'room_msg') {
        this.handlers?.onRoomMsg(rt, pkt.fromConnId, frame.envelope as Record<string, unknown>);
      }
    };

    this.setState('connected', 'Local Browser Mesh (Zero Server)');
    this.handlers?.onReady(this.localConnId);
    this.flushOutbound();
  }

  private connectWs(gen: number): void {
    this.activeKind = 'relay-ws';
    this.setState('connecting', `Connecting to ${this.targetUrl}`);

    let ws: WebSocket;
    try {
      ws = new WebSocket(this.targetUrl);
    } catch {
      this.setState('error', `Invalid relay URL: ${this.targetUrl}`);
      return;
    }
    this.ws = ws;

    ws.addEventListener('open', () => {
      if (this.generation !== gen) return;
      this.reconnectAttempt = 0;
      this.setState('connecting', 'Verifying relay ML-DSA-87 attestation quote…');
    });

    ws.addEventListener('message', (ev) => {
      if (this.generation !== gen) return;
      if (typeof ev.data !== 'string') return;
      let frame: ServerFrame;
      try {
        frame = JSON.parse(ev.data) as ServerFrame;
      } catch {
        return;
      }
      this.emitTap('rx', 'relay-ws', frame as unknown as Record<string, unknown>, ev.data.length);

      switch (frame.t) {
        case 'hello': {
          const ver = verifyRelayAttestationWasm(
            frame.attestation,
            frame.nonce,
            this.handlers?.pinnedRelay ?? null,
            Date.now(),
          );
          this.handlers?.onAttestation(ver, frame.attestation);
          if (!ver.signature_valid) {
            this.setState('error', ver.reason);
            ws.close(4010, ver.pin_mismatch ? 'relay_pin_mismatch' : 'invalid_relay_quote');
            return;
          }
          this.localConnId = frame.conn_id;
          this.setState('connected', 'Connected to zero-knowledge relay');
          this.handlers?.onReady(frame.conn_id);
          if (this.subscribedRoutingToken) {
            this.send({ t: 'subscribe_room', routing_token: this.subscribedRoutingToken });
          }
          this.flushOutbound();
          break;
        }
        case 'room_ready':
          this.subscribedRoutingToken = frame.routing_token;
          this.handlers?.onRoomReady(frame.routing_token, frame.online_slots, frame.expires_at_ms);
          break;
        case 'slot_count':
          this.handlers?.onSlotCount(frame.routing_token, frame.online_slots);
          break;
        case 'join_request':
          this.handlers?.onJoinRequest(frame.routing_token, frame.from_conn_id, frame.sealed_join_blob);
          break;
        case 'room_commit':
          this.handlers?.onRoomCommit(frame.routing_token, frame.from_conn_id, frame.commit);
          break;
        case 'room_msg':
          this.handlers?.onRoomMsg(frame.routing_token, frame.from_conn_id, frame.envelope);
          break;
        case 'room_expired':
          this.subscribedRoutingToken = null;
          this.handlers?.onRoomExpired(frame.routing_token);
          break;
        case 'err':
          this.handlers?.onError(frame.code, frame.error);
          break;
      }
    });

    ws.addEventListener('error', () => {
      if (this.generation !== gen) return;
      this.setState('error', `Cannot reach relay at ${this.targetUrl}`);
    });

    ws.addEventListener('close', (ev) => {
      if (this.generation !== gen) return;
      this.ws = null;
      if (ev.code === 4010) {
        // Security abort (pin mismatch / invalid quote) — NEVER auto-reconnect
        return;
      }
      if (this.reconnectAttempt < 5 && this.targetUrl !== LOCAL_MESH_URL) {
        const delayMs = Math.min(1000 * Math.pow(2, this.reconnectAttempt), 12_000);
        this.reconnectAttempt += 1;
        this.setState('connecting', `Connection interrupted — retrying in ${Math.round(delayMs / 1000)}s…`);
        this.reconnectTimer = window.setTimeout(() => {
          if (this.generation === gen) this.connectWs(gen);
        }, delayMs);
      } else {
        this.setState('disconnected', 'Disconnected from relay');
      }
    });
  }

  private flushOutbound(): void {
    if (this.pendingOutbound.length === 0) return;
    const queued = this.pendingOutbound.splice(0, 64);
    for (const raw of queued) {
      try {
        this.send(JSON.parse(raw) as Record<string, unknown>);
      } catch {
        // ignore malformed queued entry
      }
    }
  }

  public send(frame: Record<string, unknown>): boolean {
    const raw = JSON.stringify(frame);
    if (this.bc && this.activeKind === 'local-mesh') {
      if (frame.t === 'create_room' || frame.t === 'subscribe_room') {
        const rt = String(frame.routing_token ?? '');
        this.subscribedRoutingToken = rt;
        this.handlers?.onRoomReady(rt, 1, Number(frame.expires_at_ms ?? Date.now() + 3600_000));
        return true;
      }
      if (frame.t === 'register_invite') {
        return true;
      }
      this.bc.postMessage({ fromConnId: this.localConnId, frame });
      this.emitTap('tx', 'local-mesh', frame, raw.length);
      return true;
    }

    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.state === 'connected') {
      this.ws.send(raw);
      this.emitTap('tx', 'relay-ws', frame, raw.length);
      return true;
    }

    // Bounded offline buffer (max 32 frames) for brief reconnect recovery
    if (this.pendingOutbound.length < 32) {
      this.pendingOutbound.push(raw);
    }
    return false;
  }

  public disconnect(): void {
    this.generation += 1;
    this.subscribedRoutingToken = null;
    this.pendingOutbound = [];
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.bc) {
      try {
        this.bc.close();
      } catch {
        // ignore
      }
      this.bc = null;
    }
    if (this.ws) {
      const sock = this.ws;
      this.ws = null;
      try {
        sock.close(1000, 'client_leave');
      } catch {
        // ignore
      }
    }
    this.activeKind = 'offline';
    this.state = 'disconnected';
  }
}
