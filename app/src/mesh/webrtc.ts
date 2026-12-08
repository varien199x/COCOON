export type WebRtcPeerState = 'idle' | 'connecting' | 'connected' | 'failed';

export type WebRtcSignalPayload =
  | { kind: 'offer'; sdp: string }
  | { kind: 'answer'; sdp: string }
  | { kind: 'ice'; candidate: RTCIceCandidateInit };

export interface WebRtcHandlers {
  onSignalOut: (peerId: string, signal: WebRtcSignalPayload) => void;
  onPeerStateChange: (peerId: string, state: WebRtcPeerState) => void;
  onDataMessage: (peerId: string, rawJson: string) => void;
}

const DEFAULT_ICE_SERVERS: RTCIceServer[] = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
];

interface PeerSlot {
  pc: RTCPeerConnection;
  dc: RTCDataChannel | null;
  state: WebRtcPeerState;
  makingOffer: boolean;
  polite: boolean;
  pendingIce: RTCIceCandidateInit[];
}

export function isWebRtcSupported(): boolean {
  return typeof globalThis.RTCPeerConnection !== 'undefined';
}

/**
 * Direct browser-to-browser P2P WebRTC DataChannel manager (zero VPN required).
 * Negotiates via authenticated relay signaling, then routes encrypted E2EE envelopes
 * and sealed-sender mesh packets directly peer-to-peer over SCTP/DTLS.
 */
export class WebRtcPeerManager {
  private localUserId: string;
  private readonly handlers: WebRtcHandlers;
  private readonly peers = new Map<string, PeerSlot>();

  constructor(localUserId: string, handlers: WebRtcHandlers) {
    this.localUserId = localUserId;
    this.handlers = handlers;
  }

  public setLocalUserId(userId: string): void {
    if (this.localUserId !== userId) {
      this.closeAll();
      this.localUserId = userId;
    }
  }

  public getState(peerId: string): WebRtcPeerState {
    return this.peers.get(peerId)?.state ?? 'idle';
  }

  public isPeerConnected(peerId: string): boolean {
    const slot = this.peers.get(peerId);
    return Boolean(slot && slot.state === 'connected' && slot.dc && slot.dc.readyState === 'open');
  }

  public connectedPeers(): string[] {
    const out: string[] = [];
    for (const [peerId, slot] of this.peers.entries()) {
      if (slot.state === 'connected' && slot.dc?.readyState === 'open') {
        out.push(peerId);
      }
    }
    return out;
  }

  private setSlotState(peerId: string, slot: PeerSlot, next: WebRtcPeerState): void {
    if (slot.state === next) return;
    slot.state = next;
    this.handlers.onPeerStateChange(peerId, next);
  }

  private attachChannel(peerId: string, slot: PeerSlot, dc: RTCDataChannel): void {
    slot.dc = dc;
    dc.onopen = () => {
      this.setSlotState(peerId, slot, 'connected');
    };
    dc.onclose = () => {
      if (slot.dc === dc) {
        slot.dc = null;
        this.setSlotState(peerId, slot, 'idle');
      }
    };
    dc.onerror = () => {
      this.setSlotState(peerId, slot, 'failed');
    };
    dc.onmessage = (ev) => {
      if (typeof ev.data === 'string') {
        this.handlers.onDataMessage(peerId, ev.data);
      }
    };
  }

  private ensurePeer(peerId: string, createChannel: boolean): PeerSlot {
    const existing = this.peers.get(peerId);
    if (existing && existing.pc.connectionState !== 'closed' && existing.pc.connectionState !== 'failed') {
      return existing;
    }
    if (existing) {
      try {
        existing.pc.close();
      } catch {
        // ignore
      }
    }

    const pc = new RTCPeerConnection({ iceServers: DEFAULT_ICE_SERVERS });
    const polite = this.localUserId < peerId;
    const slot: PeerSlot = {
      pc,
      dc: null,
      state: 'connecting',
      makingOffer: false,
      polite,
      pendingIce: [],
    };
    this.peers.set(peerId, slot);
    this.handlers.onPeerStateChange(peerId, 'connecting');

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        this.handlers.onSignalOut(peerId, {
          kind: 'ice',
          candidate: ev.candidate.toJSON(),
        });
      }
    };

    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'connected' && slot.dc?.readyState === 'open') {
        this.setSlotState(peerId, slot, 'connected');
      } else if (pc.connectionState === 'failed') {
        this.setSlotState(peerId, slot, 'failed');
      } else if (pc.connectionState === 'disconnected' || pc.connectionState === 'closed') {
        this.setSlotState(peerId, slot, 'idle');
      }
    };

    pc.ondatachannel = (ev) => {
      this.attachChannel(peerId, slot, ev.channel);
    };

    if (createChannel) {
      const dc = pc.createDataChannel('cocoon-mesh-v3', { ordered: true });
      this.attachChannel(peerId, slot, dc);
    }

    return slot;
  }

  public async connectPeer(peerId: string): Promise<boolean> {
    if (!isWebRtcSupported()) return false;
    if (this.isPeerConnected(peerId)) return true;

    const slot = this.ensurePeer(peerId, true);
    try {
      slot.makingOffer = true;
      const offer = await slot.pc.createOffer();
      await slot.pc.setLocalDescription(offer);
      if (slot.pc.localDescription?.sdp) {
        this.handlers.onSignalOut(peerId, {
          kind: 'offer',
          sdp: slot.pc.localDescription.sdp,
        });
      }
      return true;
    } catch {
      this.setSlotState(peerId, slot, 'failed');
      return false;
    } finally {
      slot.makingOffer = false;
    }
  }

  public async handleSignal(peerId: string, signal: WebRtcSignalPayload): Promise<void> {
    if (!isWebRtcSupported()) return;

    if (signal.kind === 'offer') {
      const slot = this.ensurePeer(peerId, false);
      const offerCollision = slot.makingOffer || slot.pc.signalingState !== 'stable';
      if (offerCollision && !slot.polite) {
        // Impolite peer ignores colliding offer so polite peer accepts ours
        return;
      }
      try {
        await slot.pc.setRemoteDescription({ type: 'offer', sdp: signal.sdp });
        for (const cand of slot.pendingIce.splice(0)) {
          await slot.pc.addIceCandidate(cand).catch(() => undefined);
        }
        const answer = await slot.pc.createAnswer();
        await slot.pc.setLocalDescription(answer);
        if (slot.pc.localDescription?.sdp) {
          this.handlers.onSignalOut(peerId, {
            kind: 'answer',
            sdp: slot.pc.localDescription.sdp,
          });
        }
      } catch {
        this.setSlotState(peerId, slot, 'failed');
      }
      return;
    }

    const slot = this.peers.get(peerId);
    if (!slot) return;

    if (signal.kind === 'answer') {
      try {
        if (slot.pc.signalingState === 'have-local-offer') {
          await slot.pc.setRemoteDescription({ type: 'answer', sdp: signal.sdp });
          for (const cand of slot.pendingIce.splice(0)) {
            await slot.pc.addIceCandidate(cand).catch(() => undefined);
          }
        }
      } catch {
        this.setSlotState(peerId, slot, 'failed');
      }
      return;
    }

    if (signal.kind === 'ice') {
      if (slot.pc.remoteDescription) {
        await slot.pc.addIceCandidate(signal.candidate).catch(() => undefined);
      } else {
        slot.pendingIce.push(signal.candidate);
      }
    }
  }

  public send(peerId: string, payload: unknown): boolean {
    const slot = this.peers.get(peerId);
    if (!slot || !slot.dc || slot.dc.readyState !== 'open') {
      return false;
    }
    try {
      slot.dc.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }

  public closePeer(peerId: string): void {
    const slot = this.peers.get(peerId);
    if (!slot) return;
    this.peers.delete(peerId);
    try {
      slot.dc?.close();
      slot.pc.close();
    } catch {
      // ignore
    }
    this.handlers.onPeerStateChange(peerId, 'idle');
  }

  public closeAll(): void {
    for (const peerId of Array.from(this.peers.keys())) {
      this.closePeer(peerId);
    }
  }
}
