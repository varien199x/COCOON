import type { WireEnvelope } from '../crypto/envelope';
import {
  signRelayAuth,
  type IdentityKeys,
  type SignedHandshake,
  type SignedIdentityBundle,
} from '../crypto/pqc';

export type RelayConnectionState =
  | 'disconnected'
  | 'connecting'
  | 'authenticating'
  | 'connected'
  | 'error';

export type ServerFrame =
  | { t: 'challenge'; nonce: string }
  | { t: 'ack'; userId: string; onlineCount: number }
  | { t: 'bundle'; userId: string; online: boolean; bundle: SignedIdentityBundle }
  | { t: 'peers'; peers: string[] }
  | { t: 'handshake'; from: string; handshake: SignedHandshake }
  | { t: 'msg'; from: string; envelope: WireEnvelope }
  | { t: 'err'; code: string; error: string };

export interface WireTapEvent {
  id: string;
  ts: number;
  direction: 'tx' | 'rx';
  type: string;
  bytes: number;
  summary: string;
  payload: unknown;
}

export interface RelayHandlers {
  onStateChange?: (state: RelayConnectionState, detail?: string) => void;
  onAuthenticated?: (userId: string, onlineCount: number) => void;
  onBundle?: (userId: string, online: boolean, bundle: SignedIdentityBundle) => void;
  onPeers?: (peers: string[]) => void;
  onHandshake?: (from: string, handshake: SignedHandshake) => void;
  onEnvelope?: (from: string, envelope: WireEnvelope) => void;
  onError?: (code: string, error: string) => void;
  onWireFrame?: (event: WireTapEvent) => void;
}

let frameCounter = 0;
function nextFrameId(): string {
  frameCounter += 1;
  return `wf-${Date.now()}-${frameCounter}`;
}

function summarizeFrame(frame: Record<string, unknown>): string {
  switch (frame.t) {
    case 'challenge':
      return `32B relay nonce challenge`;
    case 'auth':
      return `ML-DSA-87 signed auth + identity bundle (${String(frame.userId)})`;
    case 'ack':
      return `Authenticated as ${String(frame.userId)} (${String(frame.onlineCount)} online)`;
    case 'lookup':
      return `Lookup signed bundle for ${String(frame.userId)}`;
    case 'bundle':
      return `Signed bundle for ${String(frame.userId)} (${frame.online ? 'online' : 'offline'})`;
    case 'peers':
      return Array.isArray(frame.peers) ? `Online peers (${frame.peers.length})` : 'Request online peers';
    case 'handshake': {
      const hs = frame.handshake as Partial<SignedHandshake> | undefined;
      return `Hybrid X25519+ML-KEM-1024 handshake (epoch ${hs?.epoch ?? '?'})`;
    }
    case 'msg': {
      const env = frame.envelope as Partial<WireEnvelope> | undefined;
      return `XChaCha20-Poly1305 ciphertext (epoch ${env?.epoch ?? '?'}, seq ${env?.seq ?? '?'})`;
    }
    case 'err':
      return `Relay error [${String(frame.code)}]: ${String(frame.error)}`;
    default:
      return String(frame.t ?? 'frame');
  }
}

export class RelayClient {
  private ws: WebSocket | null = null;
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
      id: nextFrameId(),
      ts: Date.now(),
      direction,
      type: String(parsed.t ?? 'unknown'),
      bytes: new TextEncoder().encode(raw).byteLength,
      summary: summarizeFrame(parsed),
      payload: parsed,
    });
  }

  private sendRaw(frame: Record<string, unknown>): boolean {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return false;
    }
    const raw = JSON.stringify(frame);
    this.ws.send(raw);
    this.emitWire('tx', raw, frame);
    return true;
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
    this.setState('connecting', `Dialing ${url}`);

    const ws = new WebSocket(url);
    this.ws = ws;

    ws.addEventListener('open', () => {
      if (this.generation !== myGen) return;
      this.setState('authenticating', 'Awaiting ML-DSA-87 challenge');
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
          this.handlers.onAuthenticated?.(frame.userId, frame.onlineCount);
          this.listPeers();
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
          this.handlers.onHandshake?.(frame.from, frame.handshake);
          break;
        }
        case 'msg': {
          this.handlers.onEnvelope?.(frame.from, frame.envelope);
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
      const reason = ev.reason ? ` (${ev.reason})` : '';
      this.setState('disconnected', `Socket closed${reason}`);
    });
  }

  public disconnect(): void {
    this.generation += 1;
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
}

export const DEFAULT_WS_URL: string =
  (import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_WS_URL ??
  'ws://localhost:8787';
