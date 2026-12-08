import { hkdf } from '@noble/hashes/hkdf';
import { sha384 } from '@noble/hashes/sha2';
import { utf8Encode, zeroize } from './pqc';

export const MAX_SKIP = 64;

const INFO_CHAIN_STEP = utf8Encode('cocoon/v2/ratchet/chain');
const INFO_MSG_KEY = utf8Encode('cocoon/v2/ratchet/msg');

export type RatchetErrorCode =
  | 'STALE_EPOCH'
  | 'EPOCH_MISMATCH'
  | 'INVALID_SEQ'
  | 'REPLAY_DETECTED'
  | 'OUT_OF_WINDOW'
  | 'SESSION_DESTROYED';

export class RatchetError extends Error {
  constructor(
    public readonly code: RatchetErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'RatchetError';
  }
}

export interface RatchetSnapshot {
  localId: string;
  peerId: string;
  epoch: number;
  sendSeq: number;
  recvNextSeq: number;
  receivedCount: number;
  skippedBuffered: number;
}

function deriveChainKeys(
  rootSecret: Uint8Array,
  localId: string,
  peerId: string,
  epoch: number,
): { sendChain: Uint8Array; recvChain: Uint8Array } {
  if (rootSecret.length !== 32) {
    throw new Error(`Expected 32-byte hybrid root secret, got ${rootSecret.length}`);
  }
  const [first, second] = localId <= peerId ? [localId, peerId] : [peerId, localId];
  const salt = sha384(utf8Encode(`cocoon/v2/epoch-salt|${epoch}`));

  const chainFirstToSecond = hkdf(
    sha384,
    rootSecret,
    salt,
    utf8Encode(`cocoon/v2/chain|${first}->${second}`),
    32,
  );
  const chainSecondToFirst = hkdf(
    sha384,
    rootSecret,
    salt,
    utf8Encode(`cocoon/v2/chain|${second}->${first}`),
    32,
  );

  if (localId === first) {
    return { sendChain: chainFirstToSecond, recvChain: chainSecondToFirst };
  }
  return { sendChain: chainSecondToFirst, recvChain: chainFirstToSecond };
}

function advanceChain(chainKey: Uint8Array): { nextChain: Uint8Array; messageKey: Uint8Array } {
  const messageKey = hkdf(sha384, chainKey, undefined, INFO_MSG_KEY, 32);
  const nextChain = hkdf(sha384, chainKey, undefined, INFO_CHAIN_STEP, 32);
  return { nextChain, messageKey };
}

export class RatchetSession {
  public readonly localId: string;
  public readonly peerId: string;
  private epoch: number;
  private sendChainKey: Uint8Array;
  private recvChainKey: Uint8Array;
  private sendSeq = 0;
  private recvNextSeq = 0;
  private seenSeqs = new Set<number>();
  private skippedKeys = new Map<number, Uint8Array>();
  private destroyed = false;

  constructor(rootSecret: Uint8Array, localId: string, peerId: string, epoch = 1) {
    if (!Number.isInteger(epoch) || epoch < 1) {
      throw new Error(`Invalid initial epoch: ${epoch}`);
    }
    this.localId = localId;
    this.peerId = peerId;
    this.epoch = epoch;
    const { sendChain, recvChain } = deriveChainKeys(rootSecret, localId, peerId, epoch);
    this.sendChainKey = sendChain;
    this.recvChainKey = recvChain;
  }

  private assertAlive(): void {
    if (this.destroyed) {
      throw new RatchetError('SESSION_DESTROYED', 'Ratchet session has been destroyed');
    }
  }

  public getEpoch(): number {
    return this.epoch;
  }

  public getSnapshot(): RatchetSnapshot {
    return {
      localId: this.localId,
      peerId: this.peerId,
      epoch: this.epoch,
      sendSeq: this.sendSeq,
      recvNextSeq: this.recvNextSeq,
      receivedCount: this.seenSeqs.size,
      skippedBuffered: this.skippedKeys.size,
    };
  }

  /**
   * Derives a one-time message key and advances the send chain, zeroizing the spent chain key.
   * Caller MUST zeroize the returned messageKey once encryption finishes.
   */
  public nextSendKey(): { epoch: number; seq: number; messageKey: Uint8Array } {
    this.assertAlive();
    const seq = this.sendSeq;
    const { nextChain, messageKey } = advanceChain(this.sendChainKey);
    zeroize(this.sendChainKey);
    this.sendChainKey = nextChain;
    this.sendSeq += 1;
    return { epoch: this.epoch, seq, messageKey };
  }

  /**
   * Atomically validates epoch/replay/window bounds and runs `decrypt` with the derived message key.
   * Only commits ratchet advancement and marks `seq` as seen if `decrypt` succeeds (prevents DoS
   * from spoofed/tampered frames), and always zeroizes transient key material.
   */
  public decryptWith<T>(epoch: number, seq: number, decrypt: (messageKey: Uint8Array) => T): T {
    this.assertAlive();

    if (!Number.isInteger(epoch) || epoch < this.epoch) {
      throw new RatchetError('STALE_EPOCH', `Rejected stale epoch ${epoch} (current ${this.epoch})`);
    }
    if (epoch > this.epoch) {
      throw new RatchetError('EPOCH_MISMATCH', `Received future epoch ${epoch} before rekey handshake`);
    }
    if (!Number.isInteger(seq) || seq < 0) {
      throw new RatchetError('INVALID_SEQ', `Invalid sequence number: ${seq}`);
    }
    if (this.seenSeqs.has(seq)) {
      throw new RatchetError('REPLAY_DETECTED', `Replay detected for epoch ${epoch} seq ${seq}`);
    }

    // Out-of-order frame already buffered in skippedKeys
    if (seq < this.recvNextSeq) {
      const skipped = this.skippedKeys.get(seq);
      if (!skipped) {
        throw new RatchetError(
          'REPLAY_DETECTED',
          `Expired or already-consumed sequence number ${seq} (window floor ${Math.max(0, this.recvNextSeq - MAX_SKIP)})`,
        );
      }
      const keyCopy = new Uint8Array(skipped);
      try {
        const result = decrypt(keyCopy);
        zeroize(skipped);
        this.skippedKeys.delete(seq);
        this.seenSeqs.add(seq);
        return result;
      } finally {
        zeroize(keyCopy);
      }
    }

    // Forward frame within bounded skip window
    const skipCount = seq - this.recvNextSeq;
    if (skipCount > MAX_SKIP) {
      throw new RatchetError(
        'OUT_OF_WINDOW',
        `Sequence ${seq} exceeds max skip window (${MAX_SKIP}) from recvNextSeq ${this.recvNextSeq}`,
      );
    }

    // Speculatively step a copy of recvChainKey so failed AEAD authentication never mutates state
    let cursorChain: Uint8Array = new Uint8Array(this.recvChainKey);
    const pendingSkipped = new Map<number, Uint8Array>();
    let targetMsgKey: Uint8Array | null = null;
    let committed = false;

    try {
      for (let s = this.recvNextSeq; s <= seq; s++) {
        const { nextChain, messageKey } = advanceChain(cursorChain);
        zeroize(cursorChain);
        cursorChain = nextChain;
        if (s === seq) {
          targetMsgKey = messageKey;
        } else {
          pendingSkipped.set(s, messageKey);
        }
      }

      if (!targetMsgKey) {
        throw new RatchetError('INVALID_SEQ', 'Failed to derive receive message key');
      }

      const result = decrypt(targetMsgKey);

      // AEAD verified -> commit state transition
      zeroize(this.recvChainKey);
      this.recvChainKey = cursorChain;
      for (const [skippedSeq, skippedKey] of pendingSkipped.entries()) {
        this.skippedKeys.set(skippedSeq, skippedKey);
      }
      this.recvNextSeq = seq + 1;
      this.seenSeqs.add(seq);
      this.pruneSkippedWindow();
      committed = true;
      return result;
    } finally {
      zeroize(targetMsgKey);
      if (!committed) {
        zeroize(cursorChain);
        for (const k of pendingSkipped.values()) zeroize(k);
      }
    }
  }

  private pruneSkippedWindow(): void {
    const floor = this.recvNextSeq - MAX_SKIP;
    for (const [seq, key] of this.skippedKeys.entries()) {
      if (seq < floor) {
        zeroize(key);
        this.skippedKeys.delete(seq);
      }
    }
  }

  /**
   * Post-compromise ephemeral rekeying: advances epoch with a freshly encapsulated hybrid secret,
   * zeroizing all prior chain and skipped keys.
   */
  public rekey(newRootSecret: Uint8Array, newEpoch: number): void {
    this.assertAlive();
    if (!Number.isInteger(newEpoch) || newEpoch <= this.epoch) {
      throw new RatchetError(
        'STALE_EPOCH',
        `Rekey epoch ${newEpoch} must be strictly greater than current epoch ${this.epoch}`,
      );
    }
    const { sendChain, recvChain } = deriveChainKeys(newRootSecret, this.localId, this.peerId, newEpoch);
    zeroize(this.sendChainKey);
    zeroize(this.recvChainKey);
    for (const key of this.skippedKeys.values()) zeroize(key);
    this.skippedKeys.clear();
    this.seenSeqs.clear();

    this.epoch = newEpoch;
    this.sendChainKey = sendChain;
    this.recvChainKey = recvChain;
    this.sendSeq = 0;
    this.recvNextSeq = 0;
  }

  public destroy(): void {
    if (this.destroyed) return;
    this.destroyed = true;
    zeroize(this.sendChainKey);
    zeroize(this.recvChainKey);
    for (const key of this.skippedKeys.values()) zeroize(key);
    this.skippedKeys.clear();
    this.seenSeqs.clear();
  }
}
