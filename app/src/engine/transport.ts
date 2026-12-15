import {
  createClientAttestChallengeWasm,
  verifyRelayAttestationV41Wasm,
  type AttestationVerification,
  type ClientAttestChallenge,
  type PinnedRelay,
  type RelayAttestationQuote,
} from './wasm';

export function isAllowedP2pFrameType(frameType: string): boolean {
  return frameType === 'room_msg' || frameType === 'room_chunk' || frameType === 'room_epoch_confirm';
}

export const LOCAL_MESH_URL = 'local://browser-mesh';
const LOCAL_MESH_CHANNEL = 'cocoon-v4-local-room-mesh';

export type PrivacyMode = 'auto' | 'hide-ip';
export type ConnectionStatus = 'idle' | 'connecting' | 'connected' | 'reconnecting' | 'error';
export type ActiveTransportKind = 'relay-ws' | 'webrtc-p2p' | 'local-mesh' | 'offline';
export type ReachabilityKind = 'same-device-demo' | 'local-only' | 'network';

export interface ReachabilityInfo {
  kind: ReachabilityKind;
  label: string;
  inviteNotice: string;
}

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

type ServerFrame =
  | {
      t: 'challenge_ready';
      conn_id: string;
      relay_protocol_version: number;
      relay_instance_id: string;
      supported_versions?: number[];
    }
  | { t: 'hello'; conn_id: string; nonce: string; attestation: RelayAttestationQuote }
  | {
      t: 'room_ready';
      routing_token: string;
      conn_id: string;
      expires_at_ms: number;
      online_slots: number;
    }
  | { t: 'invite_registered'; routing_token: string }
  | { t: 'invite_revoked'; routing_token: string }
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
      t: 'room_epoch_confirm';
      routing_token: string;
      from_conn_id: string;
      confirm: Record<string, unknown>;
    }
  | {
      t: 'room_msg';
      routing_token: string;
      from_conn_id: string;
      envelope: Record<string, unknown>;
    }
  | {
      t: 'room_chunk';
      routing_token: string;
      from_conn_id: string;
      transfer_id: string;
      chunk_index: number;
      chunk: Record<string, unknown>;
    }
  | {
      t: 'room_signal';
      routing_token: string;
      from_conn_id: string;
      signal: Record<string, unknown>;
    }
  | { t: 'room_expired'; routing_token: string }
  | { t: 'slot_count'; routing_token: string; online_slots: number }
  | { t: 'err'; code: string; error: string };

export interface TransportCallbacks {
  pinnedRelay: PinnedRelay | null;
  privacyMode: PrivacyMode;
  onStatus: (status: ConnectionStatus, detail: string, kind: ActiveTransportKind) => void;
  onAttestation: (ver: AttestationVerification, quote: RelayAttestationQuote) => void;
  onReady: (connId: string) => void;
  onRoomReady: (routingToken: string, onlineSlots: number, expiresAtMs: number) => void;
  onSlotCount: (routingToken: string, onlineSlots: number) => void;
  onJoinRequest: (routingToken: string, fromConnId: string, sealedBlob: Record<string, unknown>) => void;
  onRoomCommit: (routingToken: string, fromConnId: string, commit: Record<string, unknown>) => void;
  onRoomEpochConfirm: (routingToken: string, fromConnId: string, confirm: Record<string, unknown>) => void;
  onRoomMsg: (routingToken: string, fromConnId: string, envelope: Record<string, unknown>) => void;
  onRoomChunk: (
    routingToken: string,
    fromConnId: string,
    transferId: string,
    chunkIndex: number,
    chunk: Record<string, unknown>,
  ) => void;
  onRoomExpired: (routingToken: string) => void;
  onError: (code: string, error: string) => void;
  onWireTap: (entry: WireTapEntry) => void;
}

let wireSeq = 0;

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1';
}

export function resolveDefaultRelayUrl(): string {
  const envUrl = (import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_WS_URL;
  if (envUrl) return envUrl;
  if (typeof window === 'undefined') return 'ws://127.0.0.1:8787/ws';
  const { protocol, hostname, host, port } = window.location;
  if (protocol === 'file:' || hostname.endsWith('.github.io')) return LOCAL_MESH_URL;
  if (isLoopbackHost(hostname) && port === '5173') return 'ws://127.0.0.1:8787/ws';
  return `${protocol === 'https:' ? 'wss:' : 'ws:'}//${host}/ws`;
}

export function classifyReachability(relayUrl: string): ReachabilityInfo {
  const trimmed = relayUrl.trim();
  if (trimmed === LOCAL_MESH_URL) {
    return {
      kind: 'same-device-demo',
      label: 'Same-device demo',
      inviteNotice:
        'Same-device demo mode: this link only connects tabs in this browser. To talk across devices, connect to a reachable relay under Advanced.',
    };
  }
  try {
    const parsed = new URL(trimmed);
    if (isLoopbackHost(parsed.hostname)) {
      return {
        kind: 'local-only',
        label: 'This computer only',
        inviteNotice:
          'Localhost link: works only on this computer. To invite someone on another device, start COCOON with --network or configure an accessible relay URL under Advanced.',
      };
    }
  } catch {
    // fall through to network
  }
  return {
    kind: 'network',
    label: 'Cross-device relay',
    inviteNotice:
      'The invite secret stays in the URL fragment (#room=…) and is never sent in HTTP requests.',
  };
}

function summarizeFrame(obj: Record<string, unknown>): string {
  switch (String(obj.t ?? 'frame')) {
    case 'challenge_ready':
      return 'Relay ready for client attestation challenge';
    case 'attest_challenge':
      return 'Fresh 128-bit client attestation challenge';
    case 'hello':
      return 'Client-bound ML-DSA-87 relay attestation quote';
    case 'create_room':
      return 'Register opaque 32B room routing token';
    case 'join_request':
      return 'Encrypted join request blob';
    case 'room_commit':
      return 'Encrypted SealedRoomCommit + anonymous hybrid KEM wraps';
    case 'room_epoch_confirm':
      return 'Fork-readable ML-DSA-87 EpochConfirmV41';
    case 'room_msg':
      return 'Sealed-sender ML-DSA-87 + XChaCha20-Poly1305 message';
    case 'room_chunk':
      return `Encrypted Drop chunk #${String(obj.chunk_index ?? 0)}`;
    case 'room_ready':
      return `Room active (${String(obj.online_slots ?? 1)} connected)`;
    case 'room_expired':
      return 'Room expired and purged';
    case 'err':
      return `Relay error [${String(obj.code)}]: ${String(obj.error)}`;
    default:
      return String(obj.t ?? 'frame');
  }
}

function compactJson(obj: unknown): string {
  try {
    return JSON.stringify(
      obj,
      (_k, v) => (typeof v === 'string' && v.length > 52 ? `${v.slice(0, 22)}…[${v.length}c]` : v),
      2,
    );
  } catch {
    return '{}';
  }
}

/**
 * Unified room delivery transport.
 *
 * Deterministic transport selection respecting `privacyMode`:
 * - `local://browser-mesh` -> BroadcastChannel (explicit same-device demo)
 * - `hide-ip` -> WebSocket relay ONLY (never instantiates WebRTC or exposes peer IP)
 * - `auto` -> WebSocket relay + opportunistic direct WebRTC DataChannel (zero third-party STUN)
 */
export class RoomTransport {
  private ws: WebSocket | null = null;
  private bc: BroadcastChannel | null = null;
  private peers = new Map<string, { pc: RTCPeerConnection; dc: RTCDataChannel | null }>();
  private connId = '';
  private routingToken: string | null = null;
  private reconnectToken: string | null = null;
  private activeKind: ActiveTransportKind = 'offline';
  private status: ConnectionStatus = 'idle';
  private callbacks: TransportCallbacks | null = null;
  private pendingOutbound: string[] = [];
  private generation = 0;
  private targetUrl = '';
  private reconnectTimer: number | null = null;
  private reconnectAttempt = 0;
  private pendingChallenge: ClientAttestChallenge | null = null;
  private pendingConnId = '';
  private pendingRelayInstanceId = '';

  public connect(url: string, callbacks: TransportCallbacks): void {
    this.disconnect();
    this.callbacks = callbacks;
    this.targetUrl = url.trim();
    this.reconnectAttempt = 0;
    const gen = ++this.generation;

    if (this.targetUrl === LOCAL_MESH_URL) {
      this.connectLocalMesh(gen);
    } else {
      this.connectWs(gen);
    }
  }

  private setStatus(status: ConnectionStatus, detail: string, kind = this.activeKind): void {
    this.status = status;
    this.activeKind = kind;
    this.callbacks?.onStatus(status, detail, kind);
  }

  private tap(dir: 'tx' | 'rx', kind: ActiveTransportKind, frame: Record<string, unknown>, bytes: number): void {
    this.callbacks?.onWireTap({
      id: `w-${Date.now()}-${++wireSeq}`,
      ts: Date.now(),
      direction: dir,
      transport: kind,
      frameType: String(frame.t ?? 'frame'),
      bytes,
      summary: summarizeFrame(frame),
      preview: compactJson(frame),
    });
  }

  private connectLocalMesh(gen: number): void {
    if (typeof BroadcastChannel === 'undefined') {
      this.setStatus('error', 'Same-device demo unavailable in this browser.', 'offline');
      return;
    }
    const rnd = new Uint8Array(8);
    crypto.getRandomValues(rnd);
    this.connId = `demo-${Array.from(rnd, (b) => b.toString(16).padStart(2, '0')).join('')}`;
    const bc = new BroadcastChannel(LOCAL_MESH_CHANNEL);
    this.bc = bc;

    bc.onmessage = (ev: MessageEvent<{ fromConnId: string; frame: Record<string, unknown> }>) => {
      if (this.generation !== gen || !ev.data || ev.data.fromConnId === this.connId) return;
      const frame = ev.data.frame;
      if (!frame) return;
      this.tap('rx', 'local-mesh', frame, JSON.stringify(frame).length);
      this.dispatchInbound(frame, ev.data.fromConnId);
    };

    this.setStatus('connected', 'Same-device demo', 'local-mesh');
    this.callbacks?.onReady(this.connId);
    this.flushOutbound();
  }

  private connectWs(gen: number): void {
    this.setStatus(
      this.reconnectAttempt > 0 ? 'reconnecting' : 'connecting',
      this.reconnectAttempt > 0 ? 'Reconnecting…' : 'Connecting…',
      'relay-ws',
    );

    let ws: WebSocket;
    try {
      ws = new WebSocket(this.targetUrl);
    } catch {
      this.setStatus('error', 'Invalid relay URL.', 'offline');
      return;
    }
    this.ws = ws;

    ws.addEventListener('message', (ev) => {
      if (this.generation !== gen || typeof ev.data !== 'string') return;
      let frame: ServerFrame;
      try {
        frame = JSON.parse(ev.data) as ServerFrame;
      } catch {
        return;
      }
      this.tap('rx', 'relay-ws', frame as unknown as Record<string, unknown>, ev.data.length);

      if (frame.t === 'challenge_ready') {
        if (frame.relay_protocol_version !== 41) {
          this.setStatus('error', 'Protocol upgrade required', 'offline');
          this.callbacks?.onError('UPGRADE_REQUIRED', 'Relay does not support COCOON v4.1 client-challenge attestation.');
          ws.close(4010, 'upgrade_required');
          return;
        }
        try {
          const ch = createClientAttestChallengeWasm(Date.now());
          this.pendingChallenge = ch;
          this.pendingConnId = frame.conn_id;
          this.pendingRelayInstanceId = frame.relay_instance_id;
          this.sendViaWsOnly({
            t: 'attest_challenge',
            version: ch.version,
            random_128_bit_nonce: ch.random_128_bit_nonce,
            issued_at_ms: ch.issued_at_ms,
          });
        } catch {
          this.setStatus('error', 'Relay identity could not be verified', 'offline');
          this.callbacks?.onError('ATTESTATION_FAILED', 'Could not generate client attestation challenge.');
          ws.close(4010, 'attestation_failed');
        }
        return;
      }

      if (frame.t === 'hello') {
        const ch = this.pendingChallenge;
        const expectedConnId = this.pendingConnId;
        const expectedInstanceId = this.pendingRelayInstanceId;
        this.pendingChallenge = null;
        this.pendingConnId = '';
        this.pendingRelayInstanceId = '';

        if (!ch || !expectedConnId) {
          // Never accept an unsolicited server-generated nonce as v4.1 freshness proof
          this.setStatus('error', 'Relay identity could not be verified', 'offline');
          this.callbacks?.onError('ATTESTATION_FAILED', 'Relay sent attestation without answering client challenge.');
          ws.close(4010, 'missing_client_challenge');
          return;
        }

        const ver = verifyRelayAttestationV41Wasm(
          frame.attestation,
          ch,
          expectedConnId,
          expectedInstanceId || null,
          this.callbacks?.pinnedRelay ?? null,
          Date.now(),
        );
        this.callbacks?.onAttestation(ver, frame.attestation);
        if (!ver.signature_valid) {
          this.setStatus('error', 'Relay identity could not be verified', 'offline');
          this.callbacks?.onError('ATTESTATION_FAILED', ver.reason);
          ws.close(4010, ver.pin_mismatch ? 'relay_pin_mismatch' : 'invalid_relay_quote');
          return;
        }
        this.connId = frame.conn_id;
        const isReconnect = this.reconnectAttempt > 0 && Boolean(this.routingToken && this.reconnectToken);
        this.reconnectAttempt = 0;
        this.setStatus('connected', 'Connected', 'relay-ws');
        if (isReconnect && this.routingToken && this.reconnectToken) {
          this.send({
            t: 'subscribe_room',
            routing_token: this.routingToken,
            reconnect_token: this.reconnectToken,
          });
        } else {
          this.callbacks?.onReady(frame.conn_id);
        }
        this.flushOutbound();
        return;
      }

      this.dispatchInbound(frame as unknown as Record<string, unknown>, '');
    });

    ws.addEventListener('error', () => {
      if (this.generation !== gen) return;
      this.setStatus('error', 'Unable to reach relay.', 'offline');
    });

    ws.addEventListener('close', (ev) => {
      if (this.generation !== gen) return;
      this.ws = null;
      this.closeAllWebRtc();
      if (ev.code === 4010) return; // Security abort: never auto-reconnect
      if (this.reconnectAttempt < 5) {
        const delayMs = Math.min(1000 * Math.pow(2, this.reconnectAttempt), 12_000);
        this.reconnectAttempt += 1;
        this.setStatus('reconnecting', `Reconnecting (${this.reconnectAttempt}/5)…`, 'relay-ws');
        this.reconnectTimer = window.setTimeout(() => {
          if (this.generation === gen) this.connectWs(gen);
        }, delayMs);
      } else {
        this.setStatus('error', 'Connection lost.', 'offline');
      }
    });
  }

  private dispatchInbound(frame: Record<string, unknown>, fallbackConnId: string): void {
    const t = String(frame.t ?? '');
    const rt = String(frame.routing_token ?? '');
    const fromId = String(frame.from_conn_id ?? fallbackConnId);

    switch (t) {
      case 'room_ready':
        this.routingToken = rt;
        if (typeof frame.reconnect_token === 'string' && frame.reconnect_token.length === 64) {
          this.reconnectToken = frame.reconnect_token;
        }
        this.callbacks?.onRoomReady(rt, Number(frame.online_slots ?? 1), Number(frame.expires_at_ms ?? 0));
        break;
      case 'slot_count':
        this.callbacks?.onSlotCount(rt, Number(frame.online_slots ?? 1));
        break;
      case 'join_request':
        this.callbacks?.onJoinRequest(rt, fromId, frame.sealed_join_blob as Record<string, unknown>);
        // In Automatic mode (NOT hide-ip), opportunistically dial direct P2P DataChannel with zero third-party STUN
        if (this.callbacks?.privacyMode === 'auto' && this.ws && fromId) {
          void this.maybeDialWebRtc(rt, fromId);
        }
        break;
      case 'room_commit': {
        const target = frame.target_conn_id as string | undefined;
        if (!target || target === this.connId) {
          this.callbacks?.onRoomCommit(rt, fromId, frame.commit as Record<string, unknown>);
        }
        break;
      }
      case 'room_epoch_confirm':
        this.callbacks?.onRoomEpochConfirm(rt, fromId, frame.confirm as Record<string, unknown>);
        break;
      case 'room_msg':
        this.callbacks?.onRoomMsg(rt, fromId, frame.envelope as Record<string, unknown>);
        break;
      case 'room_chunk':
        this.callbacks?.onRoomChunk(
          rt,
          fromId,
          String(frame.transfer_id ?? ''),
          Number(frame.chunk_index ?? 0),
          frame.chunk as Record<string, unknown>,
        );
        break;
      case 'room_signal':
        if (this.callbacks?.privacyMode === 'auto' && fromId) {
          void this.handleWebRtcSignal(rt, fromId, frame.signal as Record<string, unknown>);
        }
        break;
      case 'room_expired':
        this.routingToken = null;
        this.reconnectToken = null;
        this.closeAllWebRtc();
        this.callbacks?.onRoomExpired(rt);
        break;
      case 'err':
        this.callbacks?.onError(String(frame.code ?? 'error'), String(frame.error ?? 'Relay error'));
        break;
    }
  }

  // Opt-in direct WebRTC P2P upgrade (ONLY when privacyMode === 'auto'; zero third-party STUN)
  private async maybeDialWebRtc(routingToken: string, peerConnId: string): Promise<void> {
    if (this.callbacks?.privacyMode !== 'auto' || typeof RTCPeerConnection === 'undefined') return;
    if (this.peers.has(peerConnId)) return;
    const pc = new RTCPeerConnection({ iceServers: [] });
    const dc = pc.createDataChannel('cocoon-v4-e2ee', { ordered: true });
    this.registerPeer(routingToken, peerConnId, pc, dc);
    try {
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      if (pc.localDescription?.sdp) {
        this.sendViaWsOnly({
          t: 'room_signal',
          routing_token: routingToken,
          target_conn_id: peerConnId,
          signal: { kind: 'offer', sdp: pc.localDescription.sdp },
        });
      }
    } catch {
      this.closePeer(peerConnId);
    }
  }

  private async handleWebRtcSignal(
    routingToken: string,
    peerConnId: string,
    signal: Record<string, unknown>,
  ): Promise<void> {
    if (this.callbacks?.privacyMode !== 'auto' || typeof RTCPeerConnection === 'undefined') return;
    const kind = String(signal.kind ?? '');
    if (kind === 'offer' && typeof signal.sdp === 'string') {
      const pc = new RTCPeerConnection({ iceServers: [] });
      this.registerPeer(routingToken, peerConnId, pc, null);
      pc.ondatachannel = (ev) => {
        const entry = this.peers.get(peerConnId);
        if (entry) {
          entry.dc = ev.channel;
          this.wireDataChannel(peerConnId, ev.channel);
        }
      };
      try {
        await pc.setRemoteDescription({ type: 'offer', sdp: signal.sdp });
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        if (pc.localDescription?.sdp) {
          this.sendViaWsOnly({
            t: 'room_signal',
            routing_token: routingToken,
            target_conn_id: peerConnId,
            signal: { kind: 'answer', sdp: pc.localDescription.sdp },
          });
        }
      } catch {
        this.closePeer(peerConnId);
      }
      return;
    }
    const entry = this.peers.get(peerConnId);
    if (!entry) return;
    try {
      if (kind === 'answer' && typeof signal.sdp === 'string' && entry.pc.signalingState === 'have-local-offer') {
        await entry.pc.setRemoteDescription({ type: 'answer', sdp: signal.sdp });
      } else if (kind === 'ice' && signal.candidate) {
        await entry.pc.addIceCandidate(signal.candidate as RTCIceCandidateInit);
      }
    } catch {
      // Relay fallback remains active
    }
  }

  private registerPeer(
    routingToken: string,
    peerConnId: string,
    pc: RTCPeerConnection,
    dc: RTCDataChannel | null,
  ): void {
    this.peers.set(peerConnId, { pc, dc });
    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        this.sendViaWsOnly({
          t: 'room_signal',
          routing_token: routingToken,
          target_conn_id: peerConnId,
          signal: { kind: 'ice', candidate: ev.candidate.toJSON() },
        });
      }
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
        this.closePeer(peerConnId);
      }
    };
    if (dc) this.wireDataChannel(peerConnId, dc);
  }

  private wireDataChannel(peerConnId: string, dc: RTCDataChannel): void {
    dc.onopen = () => {
      if (this.status === 'connected') {
        this.setStatus('connected', 'Direct P2P active', 'webrtc-p2p');
      }
    };
    dc.onclose = () => {
      this.closePeer(peerConnId);
    };
    dc.onmessage = (ev) => {
      if (typeof ev.data !== 'string') return;
      try {
        const frame = JSON.parse(ev.data) as Record<string, unknown>;
        const t = String(frame.t ?? '');
        // Only allow end-to-end encrypted application & signed confirmation frames over P2P data channels;
        // never let a peer inject relay control frames (room_expired, room_ready, slot_count, err, room_commit).
        if (!isAllowedP2pFrameType(t)) return;
        this.tap('rx', 'webrtc-p2p', frame, ev.data.length);
        this.dispatchInbound(frame, peerConnId);
      } catch {
        // ignore malformed direct frame
      }
    };
  }

  private closePeer(peerConnId: string): void {
    const entry = this.peers.get(peerConnId);
    if (!entry) return;
    this.peers.delete(peerConnId);
    try {
      entry.dc?.close();
      entry.pc.close();
    } catch {
      // ignore
    }
    if (this.peers.size === 0 && this.ws?.readyState === WebSocket.OPEN) {
      this.setStatus('connected', 'Connected', 'relay-ws');
    }
  }

  private closeAllWebRtc(): void {
    for (const id of Array.from(this.peers.keys())) this.closePeer(id);
  }

  private sendViaWsOnly(frame: Record<string, unknown>): boolean {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return false;
    const raw = JSON.stringify(frame);
    this.ws.send(raw);
    this.tap('tx', 'relay-ws', frame, raw.length);
    return true;
  }

  private flushOutbound(): void {
    const queued = this.pendingOutbound.splice(0, 32);
    for (const raw of queued) {
      try {
        this.send(JSON.parse(raw) as Record<string, unknown>);
      } catch {
        // ignore
      }
    }
  }

  public getBufferedBytes(): number {
    let maxBuf = this.ws?.bufferedAmount ?? 0;
    for (const { dc } of this.peers.values()) {
      if (dc && dc.bufferedAmount > maxBuf) maxBuf = dc.bufferedAmount;
    }
    return maxBuf;
  }

  public send(frame: Record<string, unknown>): boolean {
    const raw = JSON.stringify(frame);

    // 1. Same-device demo BroadcastChannel
    if (this.bc && this.activeKind === 'local-mesh') {
      if (frame.t === 'create_room' || frame.t === 'subscribe_room') {
        const rt = String(frame.routing_token ?? '');
        this.routingToken = rt;
        this.callbacks?.onRoomReady(rt, 1, Number(frame.expires_at_ms ?? Date.now() + 3_600_000));
        return true;
      }
      if (frame.t === 'register_invite') return true;
      this.bc.postMessage({ fromConnId: this.connId, frame });
      if (frame.t !== 'room_chunk') this.tap('tx', 'local-mesh', frame, raw.length);
      return true;
    }

    // 2. Direct WebRTC DataChannel (ONLY when privacyMode === 'auto' and room_msg/room_chunk)
    if (
      this.callbacks?.privacyMode === 'auto' &&
      (frame.t === 'room_msg' || frame.t === 'room_chunk') &&
      this.peers.size > 0
    ) {
      let sentDirect = 0;
      for (const { dc } of this.peers.values()) {
        if (dc?.readyState === 'open') {
          try {
            dc.send(raw);
            sentDirect += 1;
          } catch {
            // fall through to relay
          }
        }
      }
      if (sentDirect > 0) {
        if (frame.t !== 'room_chunk') this.tap('tx', 'webrtc-p2p', frame, raw.length);
        // For live file chunks, avoid double-sending over relay when direct P2P channel is open
        if (frame.t === 'room_chunk') return true;
      }
    }

    // 3. Content-Blind WebSocket Relay (authoritative fanout & offline delivery)
    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.status === 'connected') {
      this.ws.send(raw);
      if (frame.t !== 'room_chunk') this.tap('tx', 'relay-ws', frame, raw.length);
      return true;
    }

    // Never queue bulk file chunks in memory when offline
    if (frame.t !== 'room_chunk' && this.pendingOutbound.length < 32) {
      this.pendingOutbound.push(raw);
    }
    return false;
  }

  public disconnect(): void {
    this.generation += 1;
    this.routingToken = null;
    this.reconnectToken = null;
    this.pendingChallenge = null;
    this.pendingConnId = '';
    this.pendingRelayInstanceId = '';
    this.pendingOutbound = [];
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.closeAllWebRtc();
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
        sock.close(1000, 'leave');
      } catch {
        // ignore
      }
    }
    this.activeKind = 'offline';
    this.status = 'idle';
  }
}
