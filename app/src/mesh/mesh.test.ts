import { describe, expect, it } from 'vitest';
import { decryptRatchetedMessage, encryptRatchetedMessage, type WireEnvelope } from '../crypto/envelope';
import {
  acceptSignedHandshake,
  createSignedBundle,
  createSignedHandshake,
  destroyIdentity,
  generateIdentity,
  hashIdentityKey,
  utf8Decode,
  utf8Encode,
} from '../crypto/pqc';
import { RatchetSession } from '../crypto/ratchet';
import {
  chunkForLora,
  decodeLoraFrame,
  LORA_MAX_MTU,
  LoraReassembler,
  simulateLoraHop,
  SlipDecoder,
  slipEncode,
} from './lora';
import { computeDestHint, MeshRouter, type MeshPacket } from './router';

describe('COCOON v3 Multi-Hop Sealed-Sender Mesh & LoRa 230B MTU', () => {
  it('routes an opaque encrypted message across a 3-node topology (Alice -> RelayNode -> Bob) with hopCount++, ttl--, loop drop, and zero intermediate plaintext exposure', () => {
    const alice = generateIdentity('alice');
    const bob = generateIdentity('bob');
    const bobBundle = createSignedBundle(bob);

    const { handshake, rootSecret: aRoot } = createSignedHandshake(alice, bobBundle, 1);
    const { rootSecret: bRoot } = acceptSignedHandshake(bob, handshake);
    const aliceSession = new RatchetSession(aRoot, 'alice', 'bob', 1);
    const bobSession = new RatchetSession(bRoot, 'bob', 'alice', 1);
    const aliceHash = hashIdentityKey(alice.dsa.publicKey);

    const secretText = 'MESH-3HOP-SEALED-SENDER-SECRET-2027';
    const envelope = encryptRatchetedMessage(aliceSession, utf8Encode(secretText), aliceHash);

    // 3-node mesh routers: Alice <-> RelayNode <-> Bob
    const aliceRouter = new MeshRouter('alice');
    const relayRouter = new MeshRouter('mesh-relay-node');
    const bobRouter = new MeshRouter('bob');

    const observedByRelayNode: MeshPacket[] = [];
    const deliveredToBob: { packet: MeshPacket; payload: Uint8Array }[] = [];

    relayRouter.registerLink('to-bob', (pkt) => {
      const res = bobRouter.ingestPacket(pkt, 'from-relay');
      if (res.delivered && res.payloadBytes) {
        deliveredToBob.push({ packet: pkt, payload: res.payloadBytes });
      }
    });

    aliceRouter.registerLink('to-relay', (pkt) => {
      observedByRelayNode.push(pkt);
      relayRouter.ingestPacket(pkt, 'from-alice');
    });

    // Alice wraps opaque XChaCha20-Poly1305 envelope into a sealed-sender MeshPacket (ttl=4, hopCount=0)
    const packet = aliceRouter.createPacket(
      'bob',
      'envelope',
      utf8Encode(JSON.stringify({ t: 'msg', from: 'alice', envelope })),
      { ttl: 4, includeRouteTrace: true },
    );
    expect(packet.destHint).toBe(computeDestHint('bob'));
    expect(packet.destHint).toHaveLength(16); // 8-byte truncated SHA-384
    expect(packet.ttl).toBe(4);
    expect(packet.hopCount).toBe(0);

    aliceRouter.broadcast(packet);

    // Intermediate node forwarded opaque packet without seeing plaintext
    expect(observedByRelayNode).toHaveLength(1);
    expect(JSON.stringify(observedByRelayNode[0])).not.toContain(secretText);
    expect(relayRouter.getStats().forwardedCount).toBe(1);
    expect(relayRouter.getStats().deliveredLocal).toBe(0);

    // Bob received with hopCount=1 and ttl=3, and decrypts the exact plaintext
    expect(deliveredToBob).toHaveLength(1);
    expect(deliveredToBob[0].packet.hopCount).toBe(1);
    expect(deliveredToBob[0].packet.ttl).toBe(3);
    expect(deliveredToBob[0].packet.routeTrace).toHaveLength(2);

    const parsed = JSON.parse(utf8Decode(deliveredToBob[0].payload)) as {
      t: 'msg';
      from: string;
      envelope: WireEnvelope;
    };
    const decrypted = utf8Decode(decryptRatchetedMessage(bobSession, parsed.envelope, aliceHash));
    expect(decrypted).toBe(secretText);

    // Loop / duplicate packet injection MUST be dropped by LRU cache
    const dupRelay = relayRouter.ingestPacket(packet, 'loop-link');
    expect(dupRelay.delivered).toBe(false);
    expect(dupRelay.forwarded).toBeNull();
    expect(dupRelay.droppedReason).toBe('duplicate_or_loop');
    expect(relayRouter.getStats().droppedLoops).toBe(1);

    // Packet with ttl=1 cannot be forwarded further
    const dyingPacket = aliceRouter.createPacket('charlie', 'envelope', utf8Encode('opaque'), { ttl: 1 });
    const ttlDrop = relayRouter.ingestPacket(dyingPacket, 'from-alice');
    expect(ttlDrop.forwarded).toBeNull();
    expect(ttlDrop.droppedReason).toBe('ttl_exhausted');

    aliceSession.destroy();
    bobSession.destroy();
    destroyIdentity(alice);
    destroyIdentity(bob);
  });

  it('splits a full ML-KEM-1024 signed handshake (>1600B) and encrypted message into <=230B CRC-16 LoRa frames, reassembles out-of-order, and rejects corrupted CRC chunks', () => {
    const alice = generateIdentity('alice');
    const bob = generateIdentity('bob');
    const bobBundle = createSignedBundle(bob);

    const { handshake } = createSignedHandshake(alice, bobBundle, 1);
    const handshakeBytes = utf8Encode(JSON.stringify(handshake));
    expect(handshakeBytes.length).toBeGreaterThan(1600);

    const chunks = chunkForLora(handshakeBytes);
    expect(chunks.length).toBeGreaterThan(8);
    for (const frame of chunks) {
      expect(frame.length).toBeLessThanOrEqual(LORA_MAX_MTU);
      expect(frame[0]).toBe(0x43); // 'C'
      expect(frame[1]).toBe(0x4e); // 'N'
      const decoded = decodeLoraFrame(frame);
      expect(decoded.totalChunks).toBe(chunks.length);
    }

    // Corrupted single bit in CRC-protected chunk MUST throw
    const badChunk = new Uint8Array(chunks[0]);
    badChunk[badChunk.length - 1] ^= 0x01;
    expect(() => decodeLoraFrame(badChunk)).toThrow(/CRC-16 mismatch/i);

    // Out-of-order reassembly (reverse order) recovers exact byte-for-byte handshake
    const reassembler = new LoraReassembler();
    let reassembled: Uint8Array | undefined;
    for (let i = chunks.length - 1; i >= 0; i--) {
      const res = reassembler.pushFrame(chunks[i]);
      if (res.complete) {
        reassembled = res.payload;
      }
    }
    expect(reassembled).toEqual(handshakeBytes);

    // Interactive browser simulator handles shuffle + corrupt frame drop cleanly
    const sim = simulateLoraHop(handshakeBytes, { shuffle: true, injectCorruptCopy: true });
    expect(sim.maxChunkBytes).toBeLessThanOrEqual(LORA_MAX_MTU);
    expect(sim.corruptedFramesDropped).toBe(1);
    expect(sim.crcChecksPassed).toBe(chunks.length);
    expect(sim.reassembled).toEqual(handshakeBytes);

    // SLIP serial encoder/decoder handles embedded 0xC0 / 0xDB bytes cleanly
    const slipDecoder = new SlipDecoder();
    const trickyFrame = new Uint8Array([0x01, 0xc0, 0x02, 0xdb, 0x03]);
    const encoded = slipEncode(trickyFrame);
    const decodedSlip = slipDecoder.push(encoded);
    expect(decodedSlip).toHaveLength(1);
    expect(decodedSlip[0]).toEqual(trickyFrame);

    destroyIdentity(alice);
    destroyIdentity(bob);
  });
});
