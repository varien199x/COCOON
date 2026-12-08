import { sha384 } from '@noble/hashes/sha2';
import { fromBase64, randomBytes, toBase64, toHex, utf8Encode } from '../crypto/pqc';

export const DEFAULT_MESH_TTL = 4;
export const DEFAULT_MAX_HOPS = 4;
export const DEFAULT_SEEN_CACHE_SIZE = 512;

export type TransportKind = 'webrtc-p2p' | 'mesh-gossip' | 'relay-tee' | 'lora-230b' | 'sneakernet';

export interface MeshPacket {
  v: 3;
  packetId: string;
  destHint: string; // 8-byte (16 hex chars) truncated SHA-384 hash of recipient userId
  kind: 'envelope' | 'handshake' | 'beacon';
  ttl: number;
  hopCount: number;
  maxHops: number;
  routeTrace?: string[];
  payloadB64: string; // Opaque XChaCha20-Poly1305 ciphertext or signed handshake JSON
  createdAt: number;
}

export interface MeshIngestResult {
  delivered: boolean;
  forwarded: MeshPacket | null;
  forwardedLinks: string[];
  droppedReason?: 'duplicate_or_loop' | 'ttl_exhausted' | 'max_hops_exceeded' | 'malformed';
  payloadBytes?: Uint8Array;
}

export interface MeshRouterStats {
  seenPackets: number;
  deliveredLocal: number;
  forwardedCount: number;
  droppedLoops: number;
  droppedTtl: number;
}

export type MeshLinkSender = (packet: MeshPacket) => void;

export function computeDestHint(userId: string): string {
  const digest = sha384(utf8Encode(`cocoon/v3/dest-hint|${userId}`));
  return toHex(digest.subarray(0, 8)); // 8-byte = 16 hex chars
}

/**
 * Meshtastic-inspired epidemic sealed-sender gossip router.
 * Intermediate peers forward opaque ciphertexts by decrementing TTL & incrementing hopCount
 * without ever seeing plaintext or full sender/recipient metadata.
 */
export class MeshRouter {
  public readonly nodeId: string;
  public readonly localDestHint: string;
  public readonly nodeTag: string;
  private readonly maxSeen: number;
  private readonly seenOrder = new Map<string, number>(); // insertion-ordered LRU map
  private readonly links = new Map<string, MeshLinkSender>();
  private deliveredLocal = 0;
  private forwardedCount = 0;
  private droppedLoops = 0;
  private droppedTtl = 0;

  constructor(nodeId: string, maxSeen = DEFAULT_SEEN_CACHE_SIZE) {
    this.nodeId = nodeId;
    this.localDestHint = computeDestHint(nodeId);
    this.nodeTag = `node:${this.localDestHint.slice(0, 6)}`;
    this.maxSeen = maxSeen;
  }

  public registerLink(linkId: string, sender: MeshLinkSender): void {
    this.links.set(linkId, sender);
  }

  public unregisterLink(linkId: string): void {
    this.links.delete(linkId);
  }

  public listLinks(): string[] {
    return Array.from(this.links.keys());
  }

  public hasSeen(packetId: string): boolean {
    return this.seenOrder.has(packetId);
  }

  private remember(packetId: string): boolean {
    if (this.seenOrder.has(packetId)) {
      return false;
    }
    this.seenOrder.set(packetId, Date.now());
    while (this.seenOrder.size > this.maxSeen) {
      const oldestKey = this.seenOrder.keys().next().value;
      if (oldestKey === undefined) break;
      this.seenOrder.delete(oldestKey);
    }
    return true;
  }

  public createPacket(
    destUserId: string,
    kind: MeshPacket['kind'],
    opaquePayload: Uint8Array,
    options: { ttl?: number; maxHops?: number; includeRouteTrace?: boolean } = {},
  ): MeshPacket {
    const ttl = options.ttl ?? DEFAULT_MESH_TTL;
    const maxHops = options.maxHops ?? DEFAULT_MAX_HOPS;
    const packetId = toHex(randomBytes(16));
    this.remember(packetId); // Prevent echoing our own originated packet back to ourselves

    return {
      v: 3,
      packetId,
      destHint: computeDestHint(destUserId),
      kind,
      ttl,
      hopCount: 0,
      maxHops,
      routeTrace: options.includeRouteTrace ? [this.nodeTag] : undefined,
      payloadB64: toBase64(opaquePayload),
      createdAt: Date.now(),
    };
  }

  public broadcast(packet: MeshPacket, excludeLinkId?: string): string[] {
    const sentTo: string[] = [];
    for (const [linkId, send] of this.links.entries()) {
      if (linkId === excludeLinkId) continue;
      try {
        send(packet);
        sentTo.push(linkId);
      } catch {
        // Resilient gossip: ignore single-link send error
      }
    }
    return sentTo;
  }

  public ingestPacket(packet: MeshPacket, fromLinkId?: string): MeshIngestResult {
    if (
      !packet ||
      packet.v !== 3 ||
      typeof packet.packetId !== 'string' ||
      typeof packet.destHint !== 'string' ||
      typeof packet.payloadB64 !== 'string'
    ) {
      return { delivered: false, forwarded: null, forwardedLinks: [], droppedReason: 'malformed' };
    }

    if (!this.remember(packet.packetId)) {
      this.droppedLoops += 1;
      return {
        delivered: false,
        forwarded: null,
        forwardedLinks: [],
        droppedReason: 'duplicate_or_loop',
      };
    }

    // Check if packet is addressed to this node (destHint match)
    if (packet.destHint === this.localDestHint) {
      this.deliveredLocal += 1;
      let payloadBytes: Uint8Array;
      try {
        payloadBytes = fromBase64(packet.payloadB64);
      } catch {
        return { delivered: false, forwarded: null, forwardedLinks: [], droppedReason: 'malformed' };
      }
      return {
        delivered: true,
        forwarded: null,
        forwardedLinks: [],
        payloadBytes,
      };
    }

    // Otherwise, act as a sealed-sender intermediate mesh relay peer
    if (packet.ttl <= 1) {
      this.droppedTtl += 1;
      return {
        delivered: false,
        forwarded: null,
        forwardedLinks: [],
        droppedReason: 'ttl_exhausted',
      };
    }

    if (packet.hopCount >= packet.maxHops) {
      this.droppedTtl += 1;
      return {
        delivered: false,
        forwarded: null,
        forwardedLinks: [],
        droppedReason: 'max_hops_exceeded',
      };
    }

    const nextPacket: MeshPacket = {
      ...packet,
      ttl: packet.ttl - 1,
      hopCount: packet.hopCount + 1,
      routeTrace: packet.routeTrace ? [...packet.routeTrace, this.nodeTag] : undefined,
    };

    const forwardedLinks = this.broadcast(nextPacket, fromLinkId);
    this.forwardedCount += 1;
    return {
      delivered: false,
      forwarded: nextPacket,
      forwardedLinks,
    };
  }

  public getStats(): MeshRouterStats {
    return {
      seenPackets: this.seenOrder.size,
      deliveredLocal: this.deliveredLocal,
      forwardedCount: this.forwardedCount,
      droppedLoops: this.droppedLoops,
      droppedTtl: this.droppedTtl,
    };
  }
}
