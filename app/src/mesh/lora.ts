import { randomBytes } from '../crypto/pqc';

/**
 * Meshtastic / LoRa Sub-GHz Physical MTU framing.
 * Frame layout (strictly <= 230 bytes total):
 *   [0..1]   magic       = 0x43 0x4E ('CN')
 *   [2..5]   msgId       = uint32 big-endian
 *   [6..7]   chunkIdx    = uint16 big-endian (0-based)
 *   [8..9]   totalChunks = uint16 big-endian (>= 1)
 *   [10..11] crc16       = CRC-16/CCITT-FALSE over [0..9] || body
 *   [12..]   body        = up to 218 bytes of opaque ciphertext/handshake payload
 */
export const LORA_MAX_MTU = 230;
export const LORA_HEADER_BYTES = 12;
export const LORA_MAX_BODY_BYTES = LORA_MAX_MTU - LORA_HEADER_BYTES; // 218 bytes
const MAGIC_0 = 0x43; // 'C'
const MAGIC_1 = 0x4e; // 'N'

// SLIP framing bytes for USB Serial LoRa / Meshtastic TNC bridge
const SLIP_END = 0xc0;
const SLIP_ESC = 0xdb;
const SLIP_ESC_END = 0xdc;
const SLIP_ESC_ESC = 0xdd;

export interface LoraFrame {
  msgId: number;
  chunkIdx: number;
  totalChunks: number;
  crc16: number;
  body: Uint8Array;
  rawLength: number;
}

export interface LoraReassemblyProgress {
  msgId: number;
  receivedChunks: number;
  totalChunks: number;
  complete: boolean;
  payload?: Uint8Array;
}

export interface LoraSimulationResult {
  totalBytes: number;
  chunkCount: number;
  maxChunkBytes: number;
  crcChecksPassed: number;
  corruptedFramesDropped: number;
  reassembled: Uint8Array;
  airtimeEstimateMs: number;
}

export function crc16Ccitt(data: Uint8Array): number {
  let crc = 0xffff;
  for (let i = 0; i < data.length; i++) {
    crc ^= data[i] << 8;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

function computeFrameCrc(headerWithoutCrc: Uint8Array, body: Uint8Array): number {
  const combined = new Uint8Array(headerWithoutCrc.length + body.length);
  combined.set(headerWithoutCrc, 0);
  combined.set(body, headerWithoutCrc.length);
  return crc16Ccitt(combined);
}

export function randomLoraMsgId(): number {
  const b = randomBytes(4);
  return new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(0, false);
}

export function chunkForLora(payload: Uint8Array, msgId = randomLoraMsgId()): Uint8Array[] {
  if (payload.length === 0) {
    throw new Error('Cannot chunk empty payload for LoRa MTU');
  }
  const totalChunks = Math.ceil(payload.length / LORA_MAX_BODY_BYTES);
  if (totalChunks > 0xffff) {
    throw new Error(`Payload too large for LoRa framing (${totalChunks} chunks > 65535)`);
  }

  const frames: Uint8Array[] = [];
  for (let idx = 0; idx < totalChunks; idx++) {
    const start = idx * LORA_MAX_BODY_BYTES;
    const end = Math.min(start + LORA_MAX_BODY_BYTES, payload.length);
    const body = payload.subarray(start, end);

    const frame = new Uint8Array(LORA_HEADER_BYTES + body.length);
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    frame[0] = MAGIC_0;
    frame[1] = MAGIC_1;
    view.setUint32(2, msgId >>> 0, false);
    view.setUint16(6, idx, false);
    view.setUint16(8, totalChunks, false);

    const crc = computeFrameCrc(frame.subarray(0, 10), body);
    view.setUint16(10, crc, false);
    frame.set(body, LORA_HEADER_BYTES);
    frames.push(frame);
  }
  return frames;
}

export function decodeLoraFrame(frame: Uint8Array): LoraFrame {
  if (frame.length < LORA_HEADER_BYTES + 1) {
    throw new Error(`Truncated LoRa frame (${frame.length} bytes)`);
  }
  if (frame.length > LORA_MAX_MTU) {
    throw new Error(`LoRa frame exceeds ${LORA_MAX_MTU}-byte MTU (${frame.length} bytes)`);
  }
  if (frame[0] !== MAGIC_0 || frame[1] !== MAGIC_1) {
    throw new Error('Invalid LoRa frame magic (expected "CN")');
  }

  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const msgId = view.getUint32(2, false);
  const chunkIdx = view.getUint16(6, false);
  const totalChunks = view.getUint16(8, false);
  const crc16 = view.getUint16(10, false);
  const body = frame.subarray(LORA_HEADER_BYTES);

  if (totalChunks < 1 || chunkIdx >= totalChunks) {
    throw new Error(`Invalid LoRa chunk indices: ${chunkIdx}/${totalChunks}`);
  }

  const expectedCrc = computeFrameCrc(frame.subarray(0, 10), body);
  if (crc16 !== expectedCrc) {
    throw new Error(
      `LoRa CRC-16 mismatch on chunk ${chunkIdx}/${totalChunks} (got 0x${crc16.toString(16)}, expected 0x${expectedCrc.toString(16)})`,
    );
  }

  return {
    msgId,
    chunkIdx,
    totalChunks,
    crc16,
    body: new Uint8Array(body),
    rawLength: frame.length,
  };
}

interface PendingAssembly {
  totalChunks: number;
  chunks: Map<number, Uint8Array>;
  updatedAt: number;
}

export class LoraReassembler {
  private readonly pending = new Map<number, PendingAssembly>();
  private readonly maxPending: number;
  private readonly ttlMs: number;

  constructor(maxPending = 64, ttlMs = 120_000) {
    this.maxPending = maxPending;
    this.ttlMs = ttlMs;
  }

  public pushFrame(rawFrame: Uint8Array, nowMs = Date.now()): LoraReassemblyProgress {
    this.prune(nowMs);
    const decoded = decodeLoraFrame(rawFrame);

    let bucket = this.pending.get(decoded.msgId);
    if (!bucket) {
      if (this.pending.size >= this.maxPending) {
        const oldestKey = this.pending.keys().next().value;
        if (oldestKey !== undefined) this.pending.delete(oldestKey);
      }
      bucket = {
        totalChunks: decoded.totalChunks,
        chunks: new Map<number, Uint8Array>(),
        updatedAt: nowMs,
      };
      this.pending.set(decoded.msgId, bucket);
    } else if (bucket.totalChunks !== decoded.totalChunks) {
      throw new Error(
        `Conflicting totalChunks for LoRa msgId ${decoded.msgId} (${decoded.totalChunks} vs ${bucket.totalChunks})`,
      );
    }

    bucket.chunks.set(decoded.chunkIdx, decoded.body);
    bucket.updatedAt = nowMs;

    if (bucket.chunks.size === bucket.totalChunks) {
      let totalLength = 0;
      for (let i = 0; i < bucket.totalChunks; i++) {
        const part = bucket.chunks.get(i);
        if (!part) throw new Error(`Missing chunk ${i} during LoRa reassembly`);
        totalLength += part.length;
      }
      const assembled = new Uint8Array(totalLength);
      let offset = 0;
      for (let i = 0; i < bucket.totalChunks; i++) {
        const part = bucket.chunks.get(i)!;
        assembled.set(part, offset);
        offset += part.length;
      }
      this.pending.delete(decoded.msgId);
      return {
        msgId: decoded.msgId,
        receivedChunks: bucket.totalChunks,
        totalChunks: bucket.totalChunks,
        complete: true,
        payload: assembled,
      };
    }

    return {
      msgId: decoded.msgId,
      receivedChunks: bucket.chunks.size,
      totalChunks: bucket.totalChunks,
      complete: false,
    };
  }

  public pendingCount(): number {
    return this.pending.size;
  }

  public clear(): void {
    this.pending.clear();
  }

  private prune(nowMs: number): void {
    for (const [id, entry] of this.pending.entries()) {
      if (nowMs - entry.updatedAt > this.ttlMs) {
        this.pending.delete(id);
      }
    }
  }
}

export function slipEncode(frame: Uint8Array): Uint8Array {
  const out: number[] = [SLIP_END];
  for (let i = 0; i < frame.length; i++) {
    const b = frame[i];
    if (b === SLIP_END) {
      out.push(SLIP_ESC, SLIP_ESC_END);
    } else if (b === SLIP_ESC) {
      out.push(SLIP_ESC, SLIP_ESC_ESC);
    } else {
      out.push(b);
    }
  }
  out.push(SLIP_END);
  return new Uint8Array(out);
}

export class SlipDecoder {
  private buf: number[] = [];
  private escaping = false;

  public push(bytes: Uint8Array): Uint8Array[] {
    const completed: Uint8Array[] = [];
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (b === SLIP_END) {
        if (this.buf.length > 0) {
          completed.push(new Uint8Array(this.buf));
          this.buf = [];
        }
        this.escaping = false;
      } else if (this.escaping) {
        this.escaping = false;
        if (b === SLIP_ESC_END) this.buf.push(SLIP_END);
        else if (b === SLIP_ESC_ESC) this.buf.push(SLIP_ESC);
        else this.buf.push(b);
      } else if (b === SLIP_ESC) {
        this.escaping = true;
      } else {
        this.buf.push(b);
        if (this.buf.length > LORA_MAX_MTU + 16) {
          this.buf = [];
        }
      }
    }
    return completed;
  }
}

/**
 * Interactive LoRa 230-byte MTU hop simulator: chunks payload into <=230B frames,
 * optionally reorders chunks & tests CRC rejection, then reassembles cleanly.
 */
export function simulateLoraHop(
  payload: Uint8Array,
  options: { shuffle?: boolean; injectCorruptCopy?: boolean } = {},
): LoraSimulationResult {
  const chunks = chunkForLora(payload);
  const maxChunkBytes = chunks.reduce((max, c) => Math.max(max, c.length), 0);
  const deliveryQueue = [...chunks];

  if (options.shuffle && deliveryQueue.length > 1) {
    // Deterministic Fisher-Yates style reorder for out-of-order radio delivery
    for (let i = deliveryQueue.length - 1; i > 0; i--) {
      const j = (i * 7 + 3) % (i + 1);
      const tmp = deliveryQueue[i];
      deliveryQueue[i] = deliveryQueue[j];
      deliveryQueue[j] = tmp;
    }
  }

  const reassembler = new LoraReassembler();
  let corruptedFramesDropped = 0;
  let crcChecksPassed = 0;
  let finalPayload: Uint8Array | undefined;

  if (options.injectCorruptCopy && chunks.length > 0) {
    const corrupted = new Uint8Array(chunks[0]);
    corrupted[corrupted.length - 1] ^= 0x55;
    try {
      reassembler.pushFrame(corrupted);
    } catch {
      corruptedFramesDropped += 1;
    }
  }

  for (const frame of deliveryQueue) {
    const res = reassembler.pushFrame(frame);
    crcChecksPassed += 1;
    if (res.complete && res.payload) {
      finalPayload = res.payload;
    }
  }

  if (!finalPayload) {
    throw new Error('LoRa hop simulation failed to reassemble payload');
  }

  // Approximate LongFast LoRa airtime (~185 ms per 230B frame)
  const airtimeEstimateMs = Math.round(chunks.length * 185);
  return {
    totalBytes: payload.length,
    chunkCount: chunks.length,
    maxChunkBytes,
    crcChecksPassed,
    corruptedFramesDropped,
    reassembled: finalPayload,
    airtimeEstimateMs,
  };
}

// ============================================================================
// Web Serial API Bridge for USB Meshtastic / LoRa TNC Radio Modules
// ============================================================================

interface SerialPortLike {
  open(options: { baudRate: number }): Promise<void>;
  close(): Promise<void>;
  readable: ReadableStream<Uint8Array> | null;
  writable: WritableStream<Uint8Array> | null;
}

interface NavigatorWithSerial {
  serial?: {
    requestPort: () => Promise<SerialPortLike>;
  };
}

export function isWebSerialSupported(): boolean {
  return (
    typeof globalThis.navigator !== 'undefined' &&
    Boolean((globalThis.navigator as unknown as NavigatorWithSerial).serial?.requestPort)
  );
}

export class LoraSerialBridge {
  private port: SerialPortLike | null = null;
  private reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  private readonly slipDecoder = new SlipDecoder();
  private readonly reassembler = new LoraReassembler();
  private running = false;

  public isConnected(): boolean {
    return this.port !== null && this.running;
  }

  public async connect(
    onPayload: (payload: Uint8Array, chunks: number) => void,
    onError?: (err: string) => void,
    baudRate = 115200,
  ): Promise<void> {
    if (!isWebSerialSupported()) {
      throw new Error('Web Serial API is unavailable in this browser (requires Chromium HTTPS/localhost)');
    }
    const serial = (globalThis.navigator as unknown as NavigatorWithSerial).serial!;
    const port = await serial.requestPort();
    await port.open({ baudRate });
    this.port = port;
    this.running = true;

    if (port.readable) {
      this.reader = port.readable.getReader();
      void this.readLoop(onPayload, onError);
    }
  }

  private async readLoop(
    onPayload: (payload: Uint8Array, chunks: number) => void,
    onError?: (err: string) => void,
  ): Promise<void> {
    while (this.running && this.reader) {
      try {
        const { value, done } = await this.reader.read();
        if (done) break;
        if (!value) continue;
        const frames = this.slipDecoder.push(value);
        for (const frame of frames) {
          try {
            const res = this.reassembler.pushFrame(frame);
            if (res.complete && res.payload) {
              onPayload(res.payload, res.totalChunks);
            }
          } catch (err) {
            onError?.(err instanceof Error ? err.message : 'Corrupted LoRa serial frame dropped');
          }
        }
      } catch (err) {
        if (this.running) {
          onError?.(err instanceof Error ? err.message : 'LoRa serial read interrupted');
        }
        break;
      }
    }
  }

  public async sendPayload(payload: Uint8Array): Promise<number> {
    if (!this.port || !this.port.writable) {
      throw new Error('LoRa Web Serial radio bridge is not connected');
    }
    const frames = chunkForLora(payload);
    const writer = this.port.writable.getWriter();
    try {
      for (const frame of frames) {
        await writer.write(slipEncode(frame));
      }
    } finally {
      writer.releaseLock();
    }
    return frames.length;
  }

  public async disconnect(): Promise<void> {
    this.running = false;
    try {
      await this.reader?.cancel();
    } catch {
      // ignore
    }
    this.reader = null;
    try {
      await this.port?.close();
    } catch {
      // ignore
    }
    this.port = null;
    this.reassembler.clear();
  }
}
