import {
  normalizeRelayErrorCode,
  parseCocoonError,
  userFacingErrorMessage,
} from './errors';
import {
  classifyReachability,
  LOCAL_MESH_URL,
  resolveDefaultRelayUrl,
  RoomTransport,
  type ActiveTransportKind,
  type ConnectionStatus,
  type PrivacyMode,
  type ReachabilityInfo,
  type WireTapEntry,
} from './transport';
import {
  ensureWasmReady,
  getProtocolInfo,
  inspectInviteToken,
  WasmPendingJoin,
  WasmRoom,
  type ArchivePayload,
  type AttestationVerification,
  type CreatedRoomBundle,
  type FileCompleteBundle,
  type FileOfferBundle,
  type MintedInvite,
  type PendingJoinBundle,
  type PinnedRelay,
  type ProtocolInfo,
  type RelayAttestationQuote,
  type RoomAppPayload,
  type RoomAttachment,
  type RoomMemberPublic,
  type RoomSnapshot,
  type SafetyNumber,
  type VerifiedRoomMessage,
} from './wasm';

export const MAX_ATTACHMENT_BYTES = 256 * 1024;
export const DROP_CHUNK_BYTES = 64 * 1024;
export const MAX_FALLBACK_MEMORY_FILE_BYTES = 256 * 1024 * 1024; // 256 MiB when browser lacks streaming file save
const DROP_WINDOW_CHUNKS = 8;
const DEFAULT_ROOM_TTL_MS = 60 * 60 * 1000; // 1 hour sensible default

export type RoomPhase = 'idle' | 'joining' | 'active' | 'expired' | 'locked';

export type FileTransferStatus =
  | 'waiting'
  | 'offered'
  | 'transferring'
  | 'complete'
  | 'cancelled'
  | 'sender-disconnected'
  | 'error';

export interface FileTransferItem {
  transferId: string;
  direction: 'out' | 'in';
  peerMemberId: string;
  peerName: string;
  fileName: string;
  mime: string;
  totalBytes: number;
  chunkSize: number;
  totalChunks: number;
  transferredBytes: number;
  status: FileTransferStatus;
  statusText: string;
  streamedToDisk: boolean;
  downloadReady: boolean;
}

export interface ChatMessage {
  id: string;
  ts: number;
  kind: 'out' | 'in' | 'sys';
  level?: 'info' | 'warn' | 'err';
  senderId?: string;
  senderName?: string;
  text: string;
  attachment?: RoomAttachment;
  delivered?: boolean;
  localContextOnly?: boolean;
}

export interface PendingApproval {
  connId: string;
  memberId: string;
  displayName: string;
  inviteIdHex: string;
  keyPackageJson: string;
}

export interface SessionState {
  wasmReady: boolean;
  wasmError: string | null;
  protocolInfo: ProtocolInfo | null;
  phase: RoomPhase;
  relayUrl: string;
  privacyMode: PrivacyMode;
  reachability: ReachabilityInfo;
  connectionStatus: ConnectionStatus;
  connectionDetail: string;
  transportKind: ActiveTransportKind;
  initialInviteToken: string | null;
  initialInviteIsDemo: boolean;
  lastError: string | null;

  room: RoomSnapshot | null;
  roomSafetyFingerprint: string;
  localFingerprint: string;
  activeInviteToken: string;
  activeInviteSingleUse: boolean;
  activeInviteRemainingUses: number;
  onlineSlots: number;
  messages: ChatMessage[];
  transfers: FileTransferItem[];
  pendingApprovals: PendingApproval[];
  lockReason: string | null;
  epochSyncWarning: string | null;

  attestation: AttestationVerification | null;
  attestationQuote: RelayAttestationQuote | null;
  pinnedRelay: PinnedRelay | null;
  wireTap: WireTapEntry[];
  sneakernetExport: string;
  sneakernetNotice: { kind: 'ok' | 'err'; text: string } | null;
}

function randomId(): string {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

/**
 * Single authoritative session controller separating cryptographic & networking state
 * from React UI components. Holds all WASM secret handles privately and notifies
 * subscribers via immutable state snapshots (`useSyncExternalStore`).
 */
interface OutboundTransferRuntime {
  file: File;
  chunkSize: number;
  totalChunks: number;
  ackedUpTo: number;
  windowChunks: number;
  aborted: boolean;
  streaming: boolean;
}

interface InboundTransferRuntime {
  senderMemberId: string;
  fileName: string;
  mime: string;
  totalBytes: number;
  chunkSize: number;
  totalChunks: number;
  accepted: boolean;
  writable: {
    write: (data: Uint8Array) => Promise<void>;
    close: () => Promise<void>;
    abort?: () => Promise<void>;
  } | null;
  memoryChunks: Uint8Array[] | null;
  receivedChunks: number;
  pendingCompleteSha384: string | null;
  blobUrl: string | null;
}

export class RoomSessionController {
  private room: WasmRoom | null = null;
  private pendingJoin: WasmPendingJoin | null = null;
  private transport = new RoomTransport();
  private seenMsgIds = new Set<string>();
  private activeObjectUrls = new Set<string>();
  private outboundTransfers = new Map<string, OutboundTransferRuntime>();
  private inboundTransfers = new Map<string, InboundTransferRuntime>();
  private expiryTimer: number | null = null;
  private prekeyRotateTimer: number | null = null;
  private hostRekeyTimer: number | null = null;
  private memberConnIds = new Map<string, string>();
  private sessionGen = 0;
  private listeners = new Set<() => void>();
  private state: SessionState;

  constructor() {
    const defaultUrl = resolveDefaultRelayUrl();
    this.state = {
      wasmReady: false,
      wasmError: null,
      protocolInfo: null,
      phase: 'idle',
      relayUrl: defaultUrl,
      privacyMode: 'hide-ip',
      reachability: classifyReachability(defaultUrl),
      connectionStatus: 'idle',
      connectionDetail: '',
      transportKind: 'offline',
      initialInviteToken: null,
      initialInviteIsDemo: false,
      lastError: null,
      room: null,
      roomSafetyFingerprint: '',
      localFingerprint: '',
      activeInviteToken: '',
      activeInviteSingleUse: true,
      activeInviteRemainingUses: 1,
      onlineSlots: 1,
      messages: [],
      transfers: [],
      pendingApprovals: [],
      lockReason: null,
      epochSyncWarning: null,
      attestation: null,
      attestationQuote: null,
      pinnedRelay: null,
      wireTap: [],
      sneakernetExport: '',
      sneakernetNotice: null,
    };
  }

  public getState = (): SessionState => this.state;

  public subscribe = (fn: () => void): (() => void) => {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  };

  private patch(next: Partial<SessionState>): void {
    this.state = { ...this.state, ...next };
    for (const fn of this.listeners) fn();
  }

  private pushSystem(text: string, level: 'info' | 'warn' | 'err' = 'info'): void {
    this.patch({
      messages: [...this.state.messages, { id: randomId(), ts: Date.now(), kind: 'sys', level, text }],
    });
  }

  public init(): void {
    if (typeof window !== 'undefined' && window.location.hash.includes('room=')) {
      const hash = window.location.hash;
      const params = new URLSearchParams(hash.slice(1));
      const token = params.get('room');
      const isDemo = params.get('demo') === '1';
      if (token) {
        const nextUrl = isDemo ? LOCAL_MESH_URL : this.state.relayUrl;
        this.patch({
          initialInviteToken: token,
          initialInviteIsDemo: isDemo,
          relayUrl: nextUrl,
          reachability: classifyReachability(nextUrl),
        });
      }
      // Immediately scrub fragment secret from browser URL bar & history
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }

    ensureWasmReady()
      .then(() => {
        this.patch({ wasmReady: true, protocolInfo: getProtocolInfo() });
      })
      .catch((err: unknown) => {
        this.patch({
          wasmError: err instanceof Error ? err.message : 'Failed to initialize cryptographic engine.',
        });
      });
  }

  public setPrivacyMode(mode: PrivacyMode): void {
    this.patch({ privacyMode: mode });
  }

  public setRelayUrl(url: string): void {
    const clean = url.trim() || resolveDefaultRelayUrl();
    if (clean !== LOCAL_MESH_URL) {
      try {
        const parsed = new URL(clean);
        if (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
          this.patch({ lastError: 'Relay URL must start with ws:// or wss://.' });
          return;
        }
        const host = parsed.hostname.toLowerCase();
        const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
        if (parsed.protocol === 'ws:' && !isLoopback) {
          this.patch({
            lastError: 'Remote relays must use encrypted wss:// (plaintext ws:// is only allowed for loopback).',
          });
          return;
        }
      } catch {
        this.patch({ lastError: 'Invalid relay URL.' });
        return;
      }
    }
    this.patch({ relayUrl: clean, reachability: classifyReachability(clean), lastError: null });
  }

  public clearError(): void {
    this.patch({ lastError: null });
  }

  public getInviteUrl(): string {
    if (!this.state.activeInviteToken || typeof window === 'undefined') return '';
    const base = `${window.location.origin}${window.location.pathname}`;
    const demoSuffix = this.state.reachability.kind === 'same-device-demo' ? '&demo=1' : '';
    return `${base}#room=${this.state.activeInviteToken}${demoSuffix}`;
  }

  public createRoom(opts?: {
    roomName?: string;
    displayName?: string;
    ttlMs?: number;
    requireApproval?: boolean;
    demoSecondTab?: boolean;
  }): boolean {
    if (!this.state.wasmReady) return false;
    this.cleanupHandles();

    const targetUrl = opts?.demoSecondTab ? LOCAL_MESH_URL : this.state.relayUrl;
    try {
      const room = new WasmRoom(
        opts?.roomName?.trim() || 'Private Room',
        opts?.displayName?.trim() || undefined,
        opts?.ttlMs ?? DEFAULT_ROOM_TTL_MS,
        Boolean(opts?.requireApproval),
        Date.now(),
      );
      const created = JSON.parse(room.take_creation_bundle_json()) as CreatedRoomBundle;
      this.room = room;
      const reachability = classifyReachability(targetUrl);

      this.patch({
        phase: 'active',
        relayUrl: targetUrl,
        reachability,
        lastError: null,
        lockReason: null,
        epochSyncWarning: null,
        room: created.snapshot,
        roomSafetyFingerprint: created.room_safety_fingerprint,
        localFingerprint: room.local_fingerprint(),
        activeInviteToken: created.invite_fragment_token,
        activeInviteSingleUse: created.invite_single_use,
        activeInviteRemainingUses: created.invite_remaining_uses,
        onlineSlots: 1,
        transfers: [],
        pendingApprovals: [],
        messages: [
          {
            id: randomId(),
            ts: Date.now(),
            kind: 'sys',
            level: 'info',
            text:
              reachability.kind === 'same-device-demo'
                ? 'Same-device demo room ready (real end-to-end encryption). A paired second tab can join right away.'
                : 'Encrypted room ready. Share the invite link to start talking.',
          },
        ],
      });

      this.startExpiryWatcher();
      this.connectTransport(targetUrl, () => {
        this.transport.send({
          t: 'create_room',
          routing_token: created.snapshot.routing_token,
          expires_at_ms: created.snapshot.expires_at_ms,
          invite_auth_token: created.invite_auth_token,
          invite_single_use: created.invite_single_use,
          invite_max_uses: created.invite_remaining_uses,
          invite_expires_at_ms: created.invite_expires_at_ms,
        });
      });

      if (opts?.demoSecondTab && typeof window !== 'undefined') {
        const url = this.getInviteUrl();
        if (url) window.open(url, '_blank', 'noopener,noreferrer');
      }
      return true;
    } catch (err) {
      this.patch({ lastError: err instanceof Error ? err.message : 'Could not create room.' });
      return false;
    }
  }

  public joinRoom(rawInvite: string, displayName?: string, forceDemo?: boolean): boolean {
    if (!this.state.wasmReady) return false;
    const trimmed = rawInvite.trim();
    if (!trimmed) {
      this.patch({ lastError: 'Paste an invite link or code to join.' });
      return false;
    }
    this.cleanupHandles();

    const isDemo = Boolean(forceDemo) || trimmed.includes('demo=1') || this.state.initialInviteIsDemo;
    const targetUrl = isDemo ? LOCAL_MESH_URL : this.state.relayUrl;

    try {
      const preview = inspectInviteToken(trimmed);
      if (preview.expires_at_ms <= Date.now()) {
        throw new Error('This room invite has already expired.');
      }
      const pending = new WasmPendingJoin(trimmed, displayName?.trim() || undefined, Date.now());
      const bundle = JSON.parse(pending.join_bundle_json()) as PendingJoinBundle;
      this.pendingJoin = pending;

      this.patch({
        phase: 'joining',
        relayUrl: targetUrl,
        reachability: classifyReachability(targetUrl),
        lastError: null,
        lockReason: null,
        epochSyncWarning: null,
        room: null,
        transfers: [],
        messages: [
          {
            id: randomId(),
            ts: Date.now(),
            kind: 'sys',
            level: 'info',
            text: 'Connecting to encrypted room…',
          },
        ],
      });

      this.connectTransport(targetUrl, () => {
        this.transport.send({
          t: 'join_request',
          routing_token: bundle.routing_token,
          invite_auth_token: bundle.invite_auth_token,
          sealed_join_blob: bundle.sealed_join_blob,
        });
      });
      return true;
    } catch (err) {
      const parsed = parseCocoonError(err);
      this.patch({
        phase: 'idle',
        lastError: userFacingErrorMessage(parsed.code, parsed.message),
      });
      return false;
    }
  }

  public sendMessage(text: string, attachment?: RoomAttachment | null): boolean {
    if (!this.room || !this.state.room || this.state.phase !== 'active') return false;
    const cleanText = text.trim();
    if (!cleanText && !attachment) return false;

    const me = this.state.room.members.find((m) => m.member_id === this.state.room!.local_member_id);
    const msgId = randomId();
    const sentAt = Date.now();
    const payload: RoomAppPayload = {
      kind: 'text',
      msg_id: msgId,
      text: cleanText,
      display_name: me?.display_name ?? 'You',
      sent_at_ms: sentAt,
      ...(attachment ? { attachment } : {}),
    };

    try {
      const envJson = this.room.encrypt_payload_json(JSON.stringify(payload), sentAt);
      const envObj = JSON.parse(envJson) as Record<string, unknown>;
      this.seenMsgIds.add(msgId);
      this.transport.send({
        t: 'room_msg',
        routing_token: this.state.room.routing_token,
        envelope: envObj,
      });
      this.patch({
        sneakernetExport: JSON.stringify(
          { format: 'cocoon-v4-drop', kind: 'envelope', envelope: envObj },
          null,
          2,
        ),
        messages: [
          ...this.state.messages,
          {
            id: msgId,
            ts: sentAt,
            kind: 'out',
            senderId: this.state.room.local_member_id,
            senderName: me?.display_name ?? 'You',
            text: cleanText,
            attachment: attachment ?? undefined,
            delivered: false,
          },
        ],
      });
      return true;
    } catch (err) {
      this.pushSystem(err instanceof Error ? err.message : 'Could not encrypt message.', 'err');
      return false;
    }
  }

  public renameSelf(newName: string): void {
    if (!this.room || !this.state.room || !newName.trim() || this.state.phase !== 'active') return;
    try {
      const envJson = this.room.set_display_name_json(newName.trim(), Date.now());
      const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
      this.patch({ room: snap });
      this.transport.send({
        t: 'room_msg',
        routing_token: snap.routing_token,
        envelope: JSON.parse(envJson),
      });
    } catch (err) {
      this.pushSystem(err instanceof Error ? err.message : 'Could not update display name.', 'warn');
    }
  }

  public approvePending(item: PendingApproval): void {
    if (!this.room || this.state.phase !== 'active') return;
    try {
      const commitJson = this.room.admit_member_json(
        item.keyPackageJson,
        item.inviteIdHex || undefined,
        Date.now(),
      );
      if (item.connId) {
        this.memberConnIds.set(item.memberId, item.connId);
      }
      const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
      this.transport.send({
        t: 'room_commit',
        routing_token: snap.routing_token,
        commit: JSON.parse(commitJson),
        terminate: false,
      });
      this.patch({
        room: snap,
        epochSyncWarning: null,
        roomSafetyFingerprint: this.room.room_safety_fingerprint(),
        pendingApprovals: this.state.pendingApprovals.filter((p) => p.memberId !== item.memberId),
      });
      this.sendEpochConfirm();
      this.pushSystem(`Participant joined: ${item.displayName}`);
    } catch (err) {
      this.pushSystem(err instanceof Error ? err.message : 'Could not admit participant.', 'err');
    }
  }

  public denyPending(memberId: string): void {
    this.patch({
      pendingApprovals: this.state.pendingApprovals.filter((p) => p.memberId !== memberId),
    });
  }

  public removeMember(member: RoomMemberPublic): void {
    if (!this.room || this.state.phase !== 'active') return;
    try {
      // Abort & wipe all active file transfers immediately so removed participant cannot receive future chunks
      this.abortAllTransfersRuntime();
      const commitJson = this.room.remove_member_json(member.member_id, Date.now());
      const revokedConnId = this.memberConnIds.get(member.member_id);
      this.memberConnIds.delete(member.member_id);
      const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
      this.transport.send({
        t: 'room_commit',
        routing_token: snap.routing_token,
        commit: JSON.parse(commitJson),
        terminate: false,
        ...(revokedConnId ? { revoke_conn_id: revokedConnId } : {}),
      });
      this.patch({
        room: snap,
        epochSyncWarning: null,
        roomSafetyFingerprint: this.room.room_safety_fingerprint(),
        transfers: this.state.transfers.map((t) =>
          t.status === 'waiting' || t.status === 'offered' || t.status === 'transferring'
            ? { ...t, status: 'cancelled', statusText: 'Cancelled (member removed)', downloadReady: false }
            : t,
        ),
      });
      this.sendEpochConfirm();
      this.pushSystem(`${member.display_name} was removed. Room keys rotated.`, 'warn');
    } catch (err) {
      this.pushSystem(err instanceof Error ? err.message : 'Could not remove participant.', 'err');
    }
  }

  public rekeyRoom(): void {
    if (!this.room || !this.state.room || this.state.phase !== 'active') return;
    try {
      if (this.state.room.is_host) {
        const commitJson = this.room.rekey_room_json(Date.now());
        const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
        this.transport.send({
          t: 'room_commit',
          routing_token: snap.routing_token,
          commit: JSON.parse(commitJson),
          terminate: false,
        });
        this.patch({ room: snap, epochSyncWarning: null });
        this.sendEpochConfirm();
        this.pushSystem(`Room keys rotated (Epoch ${snap.epoch}).`);
      } else {
        const envJson = this.room.rotate_local_prekey_json(Date.now());
        this.transport.send({
          t: 'room_msg',
          routing_token: this.state.room.routing_token,
          envelope: JSON.parse(envJson),
        });
        this.pushSystem('Sent fresh encryption prekey to host for next epoch rotation.');
      }
    } catch (err) {
      this.pushSystem(err instanceof Error ? err.message : 'Key rotation failed.', 'err');
    }
  }

  public mintInvite(singleUse: boolean, maxUses = singleUse ? 1 : 8): void {
    if (!this.room || !this.state.room || this.state.phase !== 'active') return;
    try {
      const remaining = Math.max(60_000, this.state.room.expires_at_ms - Date.now());
      const minted = JSON.parse(
        this.room.mint_invite_with_uses_json(
          singleUse,
          singleUse ? 1 : Math.min(16, Math.max(2, maxUses)),
          Math.min(30 * 60_000, remaining),
          Date.now(),
        ),
      ) as MintedInvite;
      this.transport.send({
        t: 'register_invite',
        routing_token: this.state.room.routing_token,
        invite_auth_token: minted.invite_auth_token,
        single_use: minted.single_use,
        max_uses: minted.remaining_uses,
        expires_at_ms: minted.expires_at_ms,
      });
      this.patch({
        activeInviteToken: minted.invite_fragment_token,
        activeInviteSingleUse: minted.single_use,
        activeInviteRemainingUses: minted.remaining_uses,
        room: JSON.parse(this.room.snapshot_json()) as RoomSnapshot,
      });
    } catch (err) {
      const parsed = parseCocoonError(err);
      this.pushSystem(userFacingErrorMessage(parsed.code, parsed.message), 'err');
    }
  }

  public safetyNumberWith(memberId: string): SafetyNumber | null {
    if (!this.room) return null;
    try {
      return JSON.parse(this.room.safety_number_with_json(memberId)) as SafetyNumber;
    } catch {
      return null;
    }
  }

  public importSneakernet(raw: string): void {
    try {
      const parsed = JSON.parse(raw.trim()) as {
        format?: string;
        kind?: string;
        commit?: Record<string, unknown>;
        envelope?: Record<string, unknown>;
      };
      if (parsed.format !== 'cocoon-v4-drop' || !this.room) {
        throw new Error('Open a room first and paste a valid cocoon-v4-drop JSON packet.');
      }
      if (parsed.kind === 'commit' && parsed.commit) {
        const snap = JSON.parse(
          this.room.apply_commit_json(JSON.stringify(parsed.commit), Date.now()),
        ) as RoomSnapshot;
        this.patch({
          room: snap,
          roomSafetyFingerprint: this.room.room_safety_fingerprint(),
          sneakernetNotice: { kind: 'ok', text: 'Applied offline room update.' },
        });
      } else if (parsed.kind === 'envelope' && parsed.envelope) {
        const verified = JSON.parse(
          this.room.decrypt_envelope_verified_json(JSON.stringify(parsed.envelope), Date.now()),
        ) as VerifiedRoomMessage;
        const payload = verified.payload;
        if (payload.kind === 'text') {
          if (this.seenMsgIds.has(payload.msg_id)) {
            this.patch({ sneakernetNotice: { kind: 'ok', text: 'Duplicate offline message ignored.' } });
            return;
          }
          this.seenMsgIds.add(payload.msg_id);
          const verifiedMember = this.state.room?.members.find((m) => m.member_id === verified.sender_member_id);
          const displayName = verifiedMember?.display_name ?? verified.sender_member_id.slice(0, 8);
          this.patch({
            messages: [
              ...this.state.messages,
              {
                id: payload.msg_id,
                ts: payload.sent_at_ms || Date.now(),
                kind: 'in',
                senderId: verified.sender_member_id,
                senderName: `${displayName} (offline)`,
                text: payload.text,
                attachment: payload.attachment,
              },
            ],
            sneakernetNotice: { kind: 'ok', text: 'Decrypted offline message.' },
          });
        }
      } else {
        throw new Error('Unrecognized offline packet.');
      }
    } catch (err) {
      this.patch({
        sneakernetNotice: {
          kind: 'err',
          text: err instanceof Error ? err.message : 'Offline import failed.',
        },
      });
    }
  }

  public trackObjectUrl(url: string): string {
    this.activeObjectUrls.add(url);
    return url;
  }

  public revokeObjectUrl(url: string): void {
    if (this.activeObjectUrls.delete(url)) {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // ignore
      }
    }
  }

  private revokeAllObjectUrls(): void {
    for (const url of this.activeObjectUrls) {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // ignore
      }
    }
    this.activeObjectUrls.clear();
  }

  /**
   * Archive continuation: creates a brand-new authenticated cryptographic room with fresh
   * identity/prekey/epoch secrets, and loads selected archived messages STRICTLY as local
   * historical context (never transmitted automatically into the new room).
   */
  public startNewRoomFromArchive(archive: ArchivePayload, selectedIndices: number[]): boolean {
    const ok = this.createRoom({ roomName: archive.room_name || 'Continued Room' });
    if (!ok) return false;
    const chosen = selectedIndices
      .filter((i) => i >= 0 && i < archive.messages.length)
      .map((i) => archive.messages[i]);
    if (chosen.length === 0) return true;

    const contextMsgs: ChatMessage[] = [
      {
        id: randomId(),
        ts: Date.now(),
        kind: 'sys',
        level: 'info',
        text: `Loaded ${chosen.length} archived message(s) as local context only. Nothing from the archive is sent to the new room; invite participants to start talking.`,
      },
      ...chosen.map((m) => ({
        id: `ctx-${randomId()}`,
        ts: m.sent_at_ms || Date.now(),
        kind: 'in' as const,
        senderName: `${m.sender_name} (saved copy)`,
        text: m.text,
        attachment: m.attachment,
        localContextOnly: true,
      })),
    ];
    this.patch({ messages: [...contextMsgs, ...this.state.messages] });
    return true;
  }

  // ---- COCOON Drop: Bounded Streaming Encrypted File Exchange ----

  private updateTransfer(transferId: string, patch: Partial<FileTransferItem>): void {
    this.patch({
      transfers: this.state.transfers.map((t) =>
        t.transferId === transferId ? { ...t, ...patch } : t,
      ),
    });
  }

  public offerFile(file: File): boolean {
    if (!this.room || !this.state.room || this.state.phase !== 'active') return false;
    if (this.outboundTransfers.size + this.inboundTransfers.size >= 8) {
      this.pushSystem('Maximum concurrent file transfers reached (8).', 'warn');
      return false;
    }
    try {
      const offer = JSON.parse(
        this.room.start_file_offer_json(
          file.name,
          file.type || 'application/octet-stream',
          file.size,
          DROP_CHUNK_BYTES,
          Date.now(),
        ),
      ) as FileOfferBundle;

      this.outboundTransfers.set(offer.transfer_id, {
        file,
        chunkSize: offer.chunk_size,
        totalChunks: offer.total_chunks,
        ackedUpTo: 0,
        windowChunks: DROP_WINDOW_CHUNKS,
        aborted: false,
        streaming: false,
      });

      this.transport.send({
        t: 'room_msg',
        routing_token: this.state.room.routing_token,
        envelope: offer.envelope,
      });

      this.patch({
        transfers: [
          ...this.state.transfers,
          {
            transferId: offer.transfer_id,
            direction: 'out',
            peerMemberId: '',
            peerName: 'Recipient',
            fileName: offer.file_name,
            mime: offer.mime,
            totalBytes: offer.total_bytes,
            chunkSize: offer.chunk_size,
            totalChunks: offer.total_chunks,
            transferredBytes: 0,
            status: 'waiting',
            statusText: 'Waiting for recipient',
            streamedToDisk: false,
            downloadReady: false,
          },
        ],
      });
      return true;
    } catch (err) {
      this.pushSystem(err instanceof Error ? err.message : 'Could not offer file.', 'err');
      return false;
    }
  }

  public async acceptFileOffer(transferId: string): Promise<void> {
    if (!this.room || !this.state.room || this.state.phase !== 'active') return;
    const rt = this.inboundTransfers.get(transferId);
    if (!rt || rt.accepted) return;
    const gen = this.sessionGen;

    // Prefer File System Access API streaming save (bounded RAM for multi-GiB files) when available
    let writable: InboundTransferRuntime['writable'] = null;
    const win = typeof window !== 'undefined' ? (window as unknown as { showSaveFilePicker?: (opts: unknown) => Promise<{ createWritable: () => Promise<InboundTransferRuntime['writable']> }> }) : null;
    if (win?.showSaveFilePicker) {
      try {
        const handle = await win.showSaveFilePicker({ suggestedName: rt.fileName });
        writable = await handle.createWritable();
      } catch {
        // User cancelled save picker or browser declined — fall back if within safe RAM cap
      }
    }

    // Guard against race if user locked/left the room while the file picker was open
    if (this.sessionGen !== gen || !this.room || !this.state.room || this.state.phase !== 'active') {
      if (writable) {
        void (writable.abort ? writable.abort() : writable.close()).catch(() => undefined);
      }
      return;
    }

    if (!writable && rt.totalBytes > MAX_FALLBACK_MEMORY_FILE_BYTES) {
      this.pushSystem(
        `This browser cannot stream files over 256 MiB directly to disk. Use a Chromium-based browser for larger transfers.`,
        'warn',
      );
      return;
    }

    rt.accepted = true;
    rt.writable = writable;
    rt.memoryChunks = writable ? null : [];

    this.updateTransfer(transferId, {
      status: 'transferring',
      statusText: 'Transferring',
      streamedToDisk: Boolean(writable),
    });

    try {
      const envJson = this.room.encrypt_payload_json(
        JSON.stringify({ kind: 'file_accept', transfer_id: transferId }),
        Date.now(),
      );
      this.transport.send({
        t: 'room_msg',
        routing_token: this.state.room.routing_token,
        envelope: JSON.parse(envJson),
      });
    } catch (err) {
      this.cancelFileTransfer(transferId, err instanceof Error ? err.message : 'Accept failed');
    }
  }

  public declineFileOffer(transferId: string): void {
    const rt = this.inboundTransfers.get(transferId);
    if (rt) {
      this.inboundTransfers.delete(transferId);
    }
    this.updateTransfer(transferId, { status: 'cancelled', statusText: 'Declined' });
    if (this.room && this.state.room && this.state.phase === 'active') {
      try {
        const envJson = this.room.encrypt_payload_json(
          JSON.stringify({ kind: 'file_decline', transfer_id: transferId }),
          Date.now(),
        );
        this.transport.send({
          t: 'room_msg',
          routing_token: this.state.room.routing_token,
          envelope: JSON.parse(envJson),
        });
      } catch {
        // ignore
      }
    }
  }

  public cancelFileTransfer(transferId: string, reason = 'Cancelled'): void {
    const out = this.outboundTransfers.get(transferId);
    if (out) {
      out.aborted = true;
      this.outboundTransfers.delete(transferId);
    }
    const inc = this.inboundTransfers.get(transferId);
    if (inc) {
      if (inc.writable) {
        void (inc.writable.abort ? inc.writable.abort() : inc.writable.close()).catch(() => undefined);
      }
      if (inc.blobUrl) this.revokeObjectUrl(inc.blobUrl);
      inc.memoryChunks = null;
      this.inboundTransfers.delete(transferId);
    }
    if (this.room) {
      try {
        this.room.cancel_file_transfer(transferId);
      } catch {
        // ignore
      }
      if (this.state.room && this.state.phase === 'active') {
        try {
          const envJson = this.room.encrypt_payload_json(
            JSON.stringify({ kind: 'file_cancel', transfer_id: transferId, reason }),
            Date.now(),
          );
          this.transport.send({
            t: 'room_msg',
            routing_token: this.state.room.routing_token,
            envelope: JSON.parse(envJson),
          });
        } catch {
          // ignore
        }
      }
    }
    this.updateTransfer(transferId, { status: 'cancelled', statusText: reason, downloadReady: false });
  }

  public saveCompletedTransfer(transferId: string): void {
    const inc = this.inboundTransfers.get(transferId);
    if (!inc || !inc.blobUrl) return;
    const a = document.createElement('a');
    a.href = inc.blobUrl;
    a.download = inc.fileName;
    a.click();
  }

  private async streamOutboundFile(transferId: string): Promise<void> {
    const rt = this.outboundTransfers.get(transferId);
    if (!rt || rt.streaming || rt.aborted || !this.room || !this.state.room) return;
    const gen = this.sessionGen;
    rt.streaming = true;
    const routingToken = this.state.room.routing_token;

    try {
      let sentBytes = 0;
      for (let idx = 0; idx < rt.totalChunks; idx++) {
        if (this.sessionGen !== gen || rt.aborted || !this.room || this.state.phase !== 'active') return;

        // Backpressure: wait while socket buffer is high or receiver credit window is full
        let waitSteps = 0;
        while (
          this.sessionGen === gen &&
          !rt.aborted &&
          this.state.phase === 'active' &&
          (this.transport.getBufferedBytes() > 512 * 1024 ||
            idx >= rt.ackedUpTo + rt.windowChunks)
        ) {
          await new Promise((r) => window.setTimeout(r, 15));
          if (++waitSteps > 1200) {
            throw new Error('Transfer timed out waiting for recipient acknowledgment.');
          }
        }
        if (this.sessionGen !== gen || rt.aborted || !this.room || this.state.phase !== 'active') return;

        const start = idx * rt.chunkSize;
        const end = Math.min(rt.file.size, start + rt.chunkSize);
        const sliceBuf = await rt.file.slice(start, end).arrayBuffer();
        if (this.sessionGen !== gen || rt.aborted || !this.room || this.state.phase !== 'active') return;
        const bytes = new Uint8Array(sliceBuf);

        const chunkJson = this.room.encrypt_file_chunk_json(transferId, idx, bytes);
        const sent = this.transport.send({
          t: 'room_chunk',
          routing_token: routingToken,
          transfer_id: transferId,
          chunk_index: idx,
          chunk: JSON.parse(chunkJson),
        });
        if (!sent) {
          throw new Error('Connection interrupted during file transfer.');
        }

        sentBytes += bytes.length;
        this.updateTransfer(transferId, {
          transferredBytes: sentBytes,
          status: 'transferring',
          statusText: 'Transferring',
        });
      }

      if (rt.aborted || !this.room || this.state.phase !== 'active') return;
      const done = JSON.parse(this.room.finish_file_send_json(transferId, Date.now())) as FileCompleteBundle;
      this.transport.send({
        t: 'room_msg',
        routing_token: routingToken,
        envelope: done.envelope,
      });
      this.outboundTransfers.delete(transferId);
      this.updateTransfer(transferId, {
        transferredBytes: rt.file.size,
        status: 'complete',
        statusText: 'Transfer complete',
      });
    } catch (err) {
      if (!rt.aborted) {
        this.cancelFileTransfer(
          transferId,
          err instanceof Error ? err.message : 'Transfer interrupted',
        );
      }
    }
  }

  /**
   * Local Session Lock (Section 8):
   * Disconnects all transports, cancels active file transfers, stops reconnects, revokes
   * active object URLs, clears conversation state, releases/zeroizes WASM handles, and
   * requires a fresh authenticated session to resume.
   */
  public lockSession(reason = 'Session locked. Keys and messages cleared from memory.'): void {
    this.cleanupHandles();
    this.patch({
      phase: 'locked',
      lockReason: reason,
      room: null,
      roomSafetyFingerprint: '',
      localFingerprint: '',
      activeInviteToken: '',
      activeInviteSingleUse: true,
      activeInviteRemainingUses: 1,
      onlineSlots: 0,
      messages: [],
      transfers: [],
      pendingApprovals: [],
      wireTap: [],
      sneakernetExport: '',
      sneakernetNotice: null,
      initialInviteToken: null,
      initialInviteIsDemo: false,
      connectionStatus: 'idle',
      connectionDetail: 'Session locked',
      transportKind: 'offline',
    });
  }

  public resetRelayPin(): void {
    this.patch({ pinnedRelay: null });
  }

  public clearWireTap(): void {
    this.patch({ wireTap: [] });
  }

  public leaveRoom(terminateIfHost = false): void {
    if (this.room && this.state.room && terminateIfHost && this.state.room.is_host && this.state.phase === 'active') {
      try {
        const termJson = this.room.terminate_room_json(Date.now());
        this.transport.send({
          t: 'room_commit',
          routing_token: this.state.room.routing_token,
          commit: JSON.parse(termJson),
          terminate: true,
        });
      } catch {
        // ignore
      }
    } else if (this.state.room) {
      this.transport.send({
        t: 'leave_room',
        routing_token: this.state.room.routing_token,
      });
    }

    this.cleanupHandles();
    this.patch({
      phase: 'idle',
      lockReason: null,
      room: null,
      roomSafetyFingerprint: '',
      localFingerprint: '',
      activeInviteToken: '',
      activeInviteSingleUse: true,
      activeInviteRemainingUses: 1,
      onlineSlots: 1,
      messages: [],
      transfers: [],
      pendingApprovals: [],
      wireTap: [],
      sneakernetExport: '',
      sneakernetNotice: null,
      initialInviteToken: null,
      initialInviteIsDemo: false,
      connectionStatus: 'idle',
      connectionDetail: '',
      transportKind: 'offline',
    });
  }

  public destroy(): void {
    this.cleanupHandles();
  }

  private abortAllTransfersRuntime(): void {
    for (const out of this.outboundTransfers.values()) {
      out.aborted = true;
    }
    this.outboundTransfers.clear();
    for (const inc of this.inboundTransfers.values()) {
      if (inc.writable) {
        void (inc.writable.abort ? inc.writable.abort() : inc.writable.close()).catch(() => undefined);
      }
      inc.memoryChunks = null;
    }
    this.inboundTransfers.clear();
  }

  private cleanupHandles(): void {
    this.sessionGen += 1;
    if (this.expiryTimer !== null) {
      window.clearInterval(this.expiryTimer);
      this.expiryTimer = null;
    }
    if (this.prekeyRotateTimer !== null) {
      window.clearTimeout(this.prekeyRotateTimer);
      this.prekeyRotateTimer = null;
    }
    if (this.hostRekeyTimer !== null) {
      window.clearTimeout(this.hostRekeyTimer);
      this.hostRekeyTimer = null;
    }
    this.abortAllTransfersRuntime();
    this.revokeAllObjectUrls();
    this.transport.disconnect();
    if (this.room) {
      this.room.leave_and_wipe();
      this.room.free();
      this.room = null;
    }
    if (this.pendingJoin) {
      this.pendingJoin.free();
      this.pendingJoin = null;
    }
    this.seenMsgIds.clear();
    this.memberConnIds.clear();
  }

  private startExpiryWatcher(): void {
    if (this.expiryTimer !== null) window.clearInterval(this.expiryTimer);
    this.expiryTimer = window.setInterval(() => {
      if (!this.room || this.state.phase !== 'active') return;
      if (this.room.check_expiration(Date.now())) {
        this.abortAllTransfersRuntime();
        this.revokeAllObjectUrls();
        const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
        this.transport.disconnect();
        this.patch({
          phase: 'expired',
          room: snap,
          messages: [],
          activeInviteToken: '',
          wireTap: [],
        });
        this.pushSystem('Room expired. Keys wiped from memory.', 'warn');
      }
    }, 1000);
  }

  private connectTransport(targetUrl: string, onConnected: () => void): void {
    this.transport.connect(targetUrl, {
      pinnedRelay:
        this.state.pinnedRelay && this.state.pinnedRelay.relay_url === targetUrl
          ? this.state.pinnedRelay
          : null,
      privacyMode: this.state.privacyMode,
      onStatus: (status, detail, kind) => {
        this.patch({ connectionStatus: status, connectionDetail: detail, transportKind: kind });
      },
      onAttestation: (ver, quote) => {
        const nextPin =
          ver.signature_valid && !this.state.pinnedRelay
            ? {
                relay_url: targetUrl,
                relay_id: quote.relay_id,
                attestation_dsa_pub_b64: quote.attestation_dsa_pub_b64,
                code_measurement_sha384: quote.code_measurement_sha384,
                pinned_at_ms: Date.now(),
              }
            : this.state.pinnedRelay;
        this.patch({ attestation: ver, attestationQuote: quote, pinnedRelay: nextPin });
        if (ver.pin_mismatch) {
          // Fail-closed local session lock on verified relay key substitution
          this.lockSession(
            'Session locked: relay cryptographic identity changed unexpectedly.',
          );
        }
      },
      onReady: onConnected,
      onRoomReady: (_rt, slots) => this.patch({ onlineSlots: slots }),
      onSlotCount: (_rt, slots) => {
        const prev = this.state.onlineSlots;
        this.patch({ onlineSlots: slots });
        if (slots < prev && slots <= 1) {
          this.markActiveInboundDisconnected();
        }
      },
      onJoinRequest: (rt, fromConnId, sealedBlob) => this.handleJoinRequest(rt, fromConnId, sealedBlob),
      onRoomCommit: (_rt, _from, commitObj) => this.handleRoomCommit(commitObj),
      onRoomEpochConfirm: (_rt, _from, confirmObj) => this.handleRoomEpochConfirm(confirmObj),
      onRoomMsg: (_rt, fromConnId, envObj) => this.handleRoomMsg(envObj, fromConnId),
      onRoomChunk: (_rt, _from, transferId, _idx, chunkObj) => {
        void this.handleRoomChunk(transferId, chunkObj);
      },
      onRoomExpired: () => {
        this.abortAllTransfersRuntime();
        this.revokeAllObjectUrls();
        if (this.room) {
          this.room.leave_and_wipe();
          this.patch({
            phase: 'expired',
            room: JSON.parse(this.room.snapshot_json()) as RoomSnapshot,
            messages: [],
            transfers: [],
            activeInviteToken: '',
            wireTap: [],
            sneakernetExport: '',
          });
        } else {
          this.patch({
            phase: 'expired',
            messages: [],
            transfers: [],
            activeInviteToken: '',
            wireTap: [],
            sneakernetExport: '',
          });
        }
        this.pushSystem('Room expired. Keys wiped from memory.', 'warn');
      },
      onError: (code, error) => {
        const normCode = normalizeRelayErrorCode(code);
        if (normCode === 'ATTESTATION_FAILED' || normCode === 'UPGRADE_REQUIRED') {
          const msg = userFacingErrorMessage(normCode, error);
          if (this.state.phase === 'active') {
            this.lockSession(msg);
          } else {
            this.cleanupHandles();
            this.patch({ phase: 'idle', lastError: msg });
          }
          return;
        }
        if (this.state.phase === 'joining') {
          this.cleanupHandles();
          this.patch({
            phase: 'idle',
            lastError: userFacingErrorMessage(normCode, error),
          });
        } else if (code === 'room_egress_throttled') {
          this.pushSystem('Room bandwidth ceiling hit — retrying shortly.', 'warn');
        } else if (code !== 'rate_limited') {
          this.pushSystem(userFacingErrorMessage(normCode, error), 'warn');
        }
      },
      onWireTap: (entry) => {
        this.patch({ wireTap: [entry, ...this.state.wireTap].slice(0, 50) });
      },
    });
  }

  private handleJoinRequest(rt: string, fromConnId: string, sealedBlob: Record<string, unknown>): void {
    if (!this.room || !this.state.room || !this.state.room.is_host || this.state.room.routing_token !== rt) {
      return;
    }
    try {
      const pkgJson = this.room.unwrap_join_request_json(JSON.stringify(sealedBlob), Date.now());
      const pkg = JSON.parse(pkgJson) as { member_id: string; display_name: string };
      const inviteIdHex = String(sealedBlob.invite_id_hex ?? '');

      if (this.state.room.require_approval) {
        if (!this.state.pendingApprovals.some((p) => p.memberId === pkg.member_id)) {
          this.patch({
            pendingApprovals: [
              ...this.state.pendingApprovals,
              {
                connId: fromConnId,
                memberId: pkg.member_id,
                displayName: pkg.display_name,
                inviteIdHex,
                keyPackageJson: pkgJson,
              },
            ],
          });
        }
        return;
      }

      const commitJson = this.room.admit_member_json(pkgJson, inviteIdHex || undefined, Date.now());
      if (fromConnId) {
        this.memberConnIds.set(pkg.member_id, fromConnId);
      }
      const commitObj = JSON.parse(commitJson) as Record<string, unknown>;
      const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
      this.transport.send({
        t: 'room_commit',
        routing_token: snap.routing_token,
        commit: commitObj,
        terminate: false,
      });
      this.patch({
        room: snap,
        epochSyncWarning: null,
        roomSafetyFingerprint: this.room.room_safety_fingerprint(),
        sneakernetExport: JSON.stringify(
          { format: 'cocoon-v4-drop', kind: 'commit', commit: commitObj },
          null,
          2,
        ),
      });
      this.sendEpochConfirm();
      this.pushSystem(`Participant joined: ${pkg.display_name}`);
    } catch {
      this.pushSystem('Rejected an invalid join request.', 'warn');
    }
  }

  private handleRoomCommit(commitObj: Record<string, unknown>): void {
    const commitJson = JSON.stringify(commitObj);

    if (this.pendingJoin && !this.room) {
      try {
        const joined = this.pendingJoin.complete_join(commitJson, Date.now());
        this.pendingJoin.free();
        this.pendingJoin = null;
        this.room = joined;
        const snap = JSON.parse(joined.snapshot_json()) as RoomSnapshot;
        this.patch({
          phase: 'active',
          epochSyncWarning: null,
          room: snap,
          roomSafetyFingerprint: joined.room_safety_fingerprint(),
          localFingerprint: joined.local_fingerprint(),
        });
        this.startExpiryWatcher();
        this.sendEpochConfirm();
        this.pushSystem('Encrypted. Joined room — earlier messages are not shared.');
        if (snap.needs_prekey_rotation) {
          this.schedulePrekeyRotation(250);
        }
      } catch (err) {
        const parsed = parseCocoonError(err);
        if (parsed.code === 'INVALID_INVITE_HOST' || parsed.code === 'UPGRADE_REQUIRED') {
          this.cleanupHandles();
          this.patch({
            phase: 'idle',
            lastError: userFacingErrorMessage(parsed.code, parsed.message),
          });
        }
        // Otherwise commit may target another pending joiner (PendingRoomJoin stays intact!)
      }
      return;
    }

    if (!this.room || !this.state.room) return;
    try {
      const prevCount = this.state.room.members.length;
      const snap = JSON.parse(this.room.apply_commit_json(commitJson, Date.now())) as RoomSnapshot;
      if (snap.terminated) {
        this.abortAllTransfersRuntime();
        this.revokeAllObjectUrls();
        this.transport.disconnect();
        this.patch({
          phase: 'expired',
          room: snap,
          epochSyncWarning: null,
          messages: [],
          transfers: [],
          activeInviteToken: '',
          wireTap: [],
          sneakernetExport: '',
        });
        this.pushSystem('Room expired. Host ended the room and keys were wiped.', 'warn');
      } else {
        const memberDropped = snap.members.length < prevCount;
        if (memberDropped) {
          this.abortAllTransfersRuntime();
        }
        this.patch({
          room: snap,
          epochSyncWarning: null,
          roomSafetyFingerprint: this.room.room_safety_fingerprint(),
          ...(memberDropped
            ? {
                transfers: this.state.transfers.map((t) =>
                  t.status === 'waiting' || t.status === 'offered' || t.status === 'transferring'
                    ? {
                        ...t,
                        status: 'cancelled',
                        statusText: 'Cancelled (membership changed)',
                        downloadReady: false,
                      }
                    : t,
                ),
              }
            : {}),
        });
        this.sendEpochConfirm();
        if (snap.needs_prekey_rotation && !snap.is_host) {
          this.schedulePrekeyRotation(400);
        }
        if (snap.members.length > prevCount) {
          this.pushSystem('Participant joined.');
        } else if (memberDropped) {
          this.pushSystem('A participant left or was removed. Room keys rotated.', 'warn');
        }
      }
    } catch (err) {
      const parsed = parseCocoonError(err);
      if (parsed.code === 'MEMBER_REMOVED') {
        this.abortAllTransfersRuntime();
        this.revokeAllObjectUrls();
        const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
        this.transport.disconnect();
        this.patch({
          phase: 'expired',
          room: snap,
          messages: [],
          transfers: [],
          activeInviteToken: '',
          wireTap: [],
          sneakernetExport: '',
        });
        this.pushSystem(userFacingErrorMessage('MEMBER_REMOVED'), 'err');
      } else if (parsed.code === 'ROOM_FORK') {
        this.lockSession(userFacingErrorMessage('ROOM_FORK'));
      } else if (parsed.code === 'UPGRADE_REQUIRED') {
        this.lockSession(userFacingErrorMessage('UPGRADE_REQUIRED', parsed.message));
      } else if (parsed.code === 'STALE_EPOCH') {
        const got = Number(parsed.details?.got ?? 0);
        const current = Number(parsed.details?.current ?? 0);
        if (got > current) {
          const warn = userFacingErrorMessage('STALE_EPOCH');
          this.patch({ epochSyncWarning: warn });
          this.pushSystem(warn, 'warn');
        }
      }
    }
  }

  private handleRoomEpochConfirm(confirmObj: Record<string, unknown>): void {
    if (!this.room || !this.state.room || this.state.phase !== 'active') return;
    try {
      this.room.apply_epoch_confirm_v41_json(JSON.stringify(confirmObj), Date.now());
      const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
      this.patch({ room: snap });
    } catch (err) {
      const parsed = parseCocoonError(err);
      if (parsed.code === 'ROOM_FORK') {
        this.lockSession(userFacingErrorMessage('ROOM_FORK'));
      } else if (parsed.code === 'UPGRADE_REQUIRED') {
        this.lockSession(userFacingErrorMessage('UPGRADE_REQUIRED'));
      }
    }
  }

  private sendEpochConfirm(): void {
    if (!this.room || !this.state.room || this.state.phase !== 'active') return;
    if (this.state.room.members.length < 2) return;
    try {
      if (this.state.room.is_legacy_v40) {
        const envJson = this.room.create_epoch_confirm_json(Date.now());
        this.transport.send({
          t: 'room_msg',
          routing_token: this.state.room.routing_token,
          envelope: JSON.parse(envJson),
        });
      } else {
        const confirmJson = this.room.create_epoch_confirm_v41_json(Date.now());
        this.transport.send({
          t: 'room_epoch_confirm',
          routing_token: this.state.room.routing_token,
          confirm: JSON.parse(confirmJson),
        });
      }
    } catch {
      // ignore transient error
    }
  }

  private schedulePrekeyRotation(delayMs: number): void {
    if (this.prekeyRotateTimer !== null) {
      window.clearTimeout(this.prekeyRotateTimer);
    }
    const gen = this.sessionGen;
    this.prekeyRotateTimer = window.setTimeout(() => {
      this.prekeyRotateTimer = null;
      if (this.sessionGen !== gen || !this.room || !this.state.room || this.state.phase !== 'active') return;
      try {
        const updJson = this.room.rotate_local_prekey_json(Date.now());
        this.transport.send({
          t: 'room_msg',
          routing_token: this.state.room.routing_token,
          envelope: JSON.parse(updJson),
        });
      } catch {
        // ignore transient failure
      }
    }, delayMs);
  }

  private scheduleHostRekey(): void {
    if (this.hostRekeyTimer !== null) return; // Coalesce simultaneous PrekeyUpdates into one commit
    const gen = this.sessionGen;
    this.hostRekeyTimer = window.setTimeout(() => {
      this.hostRekeyTimer = null;
      if (
        this.sessionGen !== gen ||
        !this.room ||
        !this.state.room ||
        !this.state.room.is_host ||
        this.state.phase !== 'active'
      ) {
        return;
      }
      try {
        const commitJson = this.room.rekey_room_json(Date.now());
        const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
        this.transport.send({
          t: 'room_commit',
          routing_token: snap.routing_token,
          commit: JSON.parse(commitJson),
          terminate: false,
        });
        this.patch({ room: snap, epochSyncWarning: null });
        this.sendEpochConfirm();
      } catch {
        // ignore if room expired concurrently
      }
    }, 300);
  }

  private markActiveInboundDisconnected(): void {
    for (const [tid, rt] of this.inboundTransfers.entries()) {
      const item = this.state.transfers.find((t) => t.transferId === tid);
      if (item && (item.status === 'transferring' || item.status === 'offered')) {
        if (rt.writable) {
          void (rt.writable.abort ? rt.writable.abort() : rt.writable.close()).catch(() => undefined);
        }
        rt.memoryChunks = null;
        this.inboundTransfers.delete(tid);
        if (this.room) this.room.cancel_file_transfer(tid);
        this.updateTransfer(tid, {
          status: 'sender-disconnected',
          statusText: 'Sender disconnected',
          downloadReady: false,
        });
      }
    }
  }

  private async handleRoomChunk(transferId: string, chunkObj: Record<string, unknown>): Promise<void> {
    if (!this.room || !this.state.room || this.state.phase !== 'active') return;
    const rt = this.inboundTransfers.get(transferId);
    if (!rt || !rt.accepted) return;
    const gen = this.sessionGen;

    try {
      const plaintext = this.room.decrypt_file_chunk_bytes(JSON.stringify(chunkObj));
      if (rt.writable) {
        await rt.writable.write(plaintext);
      } else if (rt.memoryChunks) {
        rt.memoryChunks.push(plaintext);
      }
      if (this.sessionGen !== gen || !this.room || !this.state.room || this.state.phase !== 'active') {
        return;
      }
      rt.receivedChunks += 1;
      const receivedBytes = Math.min(rt.totalBytes, rt.receivedChunks * rt.chunkSize);
      this.updateTransfer(transferId, {
        transferredBytes: receivedBytes,
        status: 'transferring',
        statusText: 'Transferring',
      });

      // Send credit-based backpressure ACK every 4 chunks or on final chunk
      if (rt.receivedChunks % 4 === 0 || rt.receivedChunks === rt.totalChunks) {
        try {
          const ackJson = this.room.encrypt_payload_json(
            JSON.stringify({
              kind: 'file_ack',
              transfer_id: transferId,
              next_expected_chunk: rt.receivedChunks,
              window_chunks: DROP_WINDOW_CHUNKS,
            }),
            Date.now(),
          );
          this.transport.send({
            t: 'room_msg',
            routing_token: this.state.room.routing_token,
            envelope: JSON.parse(ackJson),
          });
        } catch {
          // ignore ack send failure
        }
      }

      if (rt.pendingCompleteSha384 && rt.receivedChunks === rt.totalChunks) {
        await this.finalizeInboundTransfer(transferId, rt.pendingCompleteSha384);
      }
    } catch (err) {
      this.cancelFileTransfer(
        transferId,
        err instanceof Error ? `Chunk verification failed: ${err.message}` : 'Chunk verification failed',
      );
    }
  }

  private async finalizeInboundTransfer(transferId: string, expectedSha384: string): Promise<void> {
    if (!this.room) return;
    const rt = this.inboundTransfers.get(transferId);
    if (!rt) return;
    const gen = this.sessionGen;
    try {
      this.room.verify_file_complete(transferId, expectedSha384);
      if (rt.writable) {
        await rt.writable.close();
        rt.writable = null;
        if (this.sessionGen !== gen) return;
        this.inboundTransfers.delete(transferId);
        this.updateTransfer(transferId, {
          transferredBytes: rt.totalBytes,
          status: 'complete',
          statusText: 'Transfer complete',
          downloadReady: false,
        });
      } else if (rt.memoryChunks) {
        const blob = new Blob(rt.memoryChunks, { type: 'application/octet-stream' });
        rt.memoryChunks = null;
        rt.blobUrl = this.trackObjectUrl(URL.createObjectURL(blob));
        this.updateTransfer(transferId, {
          transferredBytes: rt.totalBytes,
          status: 'complete',
          statusText: 'Transfer complete',
          downloadReady: true,
        });
      }
    } catch {
      this.cancelFileTransfer(transferId, 'Integrity verification failed');
    }
  }

  private handleRoomMsg(envObj: Record<string, unknown>, fromConnId = ''): void {
    if (!this.room || !this.state.room) return;
    try {
      // Cryptographically verifies individual ML-DSA-87 sender signature BEFORE decrypting
      const verified = JSON.parse(
        this.room.decrypt_envelope_verified_json(JSON.stringify(envObj), Date.now()),
      ) as VerifiedRoomMessage;
      const senderId = verified.sender_member_id;
      if (fromConnId && senderId !== this.state.room.local_member_id) {
        this.memberConnIds.set(senderId, fromConnId);
      }
      const payload = verified.payload;
      const verifiedMember = this.state.room.members.find((m) => m.member_id === senderId);
      const verifiedName = verifiedMember?.display_name ?? 'Participant';

      if (payload.kind === 'delivery_ack') {
        this.patch({
          messages: this.state.messages.map((m) =>
            m.id === payload.msg_id ? { ...m, delivered: true } : m,
          ),
        });
        return;
      }

      if (payload.kind === 'rename') {
        const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
        this.patch({ room: snap });
        this.pushSystem(`${verifiedName} is now named "${payload.display_name}".`);
        return;
      }

      if (payload.kind === 'prekey_update') {
        // Coalesce simultaneous PrekeyUpdates from multiple members into one clean Host PCS commit
        if (this.state.room.is_host && this.state.phase === 'active') {
          this.scheduleHostRekey();
        }
        return;
      }

      if (payload.kind === 'epoch_confirm') {
        const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
        this.patch({ room: snap });
        return;
      }

      if (payload.kind === 'file_offer') {
        if (this.inboundTransfers.has(payload.transfer_id)) return;
        this.inboundTransfers.set(payload.transfer_id, {
          senderMemberId: senderId,
          fileName: payload.file_name,
          mime: payload.mime,
          totalBytes: payload.total_bytes,
          chunkSize: payload.chunk_size,
          totalChunks: payload.total_chunks,
          accepted: false,
          writable: null,
          memoryChunks: null,
          receivedChunks: 0,
          pendingCompleteSha384: null,
          blobUrl: null,
        });
        this.patch({
          transfers: [
            ...this.state.transfers,
            {
              transferId: payload.transfer_id,
              direction: 'in',
              peerMemberId: senderId,
              peerName: verifiedName,
              fileName: payload.file_name,
              mime: payload.mime,
              totalBytes: payload.total_bytes,
              chunkSize: payload.chunk_size,
              totalChunks: payload.total_chunks,
              transferredBytes: 0,
              status: 'offered',
              statusText: 'Waiting for your approval',
              streamedToDisk: false,
              downloadReady: false,
            },
          ],
        });
        return;
      }

      if (payload.kind === 'file_accept') {
        const out = this.outboundTransfers.get(payload.transfer_id);
        if (!out || out.aborted) return;
        try {
          const grantEnvJson = this.room.grant_file_key_json(
            payload.transfer_id,
            senderId,
            Date.now(),
          );
          this.transport.send({
            t: 'room_msg',
            routing_token: this.state.room.routing_token,
            envelope: JSON.parse(grantEnvJson),
          });
          this.updateTransfer(payload.transfer_id, {
            peerMemberId: senderId,
            peerName: verifiedName,
            status: 'transferring',
            statusText: 'Transferring',
          });
          void this.streamOutboundFile(payload.transfer_id);
        } catch (err) {
          this.cancelFileTransfer(
            payload.transfer_id,
            err instanceof Error ? err.message : 'Key grant failed',
          );
        }
        return;
      }

      if (payload.kind === 'file_decline') {
        this.cancelFileTransfer(payload.transfer_id, 'Declined by recipient');
        return;
      }

      if (payload.kind === 'file_key_grant') {
        const inc = this.inboundTransfers.get(payload.transfer_id);
        if (!inc || !inc.accepted || inc.senderMemberId !== senderId) return;
        if (payload.recipient_member_id !== this.state.room.local_member_id) return;
        try {
          this.room.accept_file_key_grant(
            JSON.stringify(payload),
            senderId,
            inc.fileName,
            inc.totalBytes,
            inc.chunkSize,
            inc.totalChunks,
            Date.now(),
          );
        } catch {
          this.cancelFileTransfer(payload.transfer_id, 'Transfer key verification failed');
        }
        return;
      }

      if (payload.kind === 'file_ack') {
        const out = this.outboundTransfers.get(payload.transfer_id);
        if (out) {
          out.ackedUpTo = Math.max(out.ackedUpTo, payload.next_expected_chunk);
          out.windowChunks = Math.max(2, Math.min(32, payload.window_chunks));
        }
        return;
      }

      if (payload.kind === 'file_complete') {
        const inc = this.inboundTransfers.get(payload.transfer_id);
        if (!inc || inc.senderMemberId !== senderId) return;
        if (inc.receivedChunks === inc.totalChunks) {
          void this.finalizeInboundTransfer(payload.transfer_id, payload.sha384_hex);
        } else {
          inc.pendingCompleteSha384 = payload.sha384_hex;
        }
        return;
      }

      if (payload.kind === 'file_cancel') {
        const inc = this.inboundTransfers.get(payload.transfer_id);
        if (inc && inc.senderMemberId === senderId) {
          if (inc.writable) {
            void (inc.writable.abort ? inc.writable.abort() : inc.writable.close()).catch(() => undefined);
          }
          inc.memoryChunks = null;
          this.inboundTransfers.delete(payload.transfer_id);
          this.room.cancel_file_transfer(payload.transfer_id);
          this.updateTransfer(payload.transfer_id, {
            status: 'cancelled',
            statusText: payload.reason || 'Cancelled',
            downloadReady: false,
          });
        }
        const out = this.outboundTransfers.get(payload.transfer_id);
        if (out) {
          out.aborted = true;
          this.outboundTransfers.delete(payload.transfer_id);
          this.room.cancel_file_transfer(payload.transfer_id);
          this.updateTransfer(payload.transfer_id, {
            status: 'cancelled',
            statusText: payload.reason || 'Cancelled',
          });
        }
        return;
      }

      if (payload.kind === 'text') {
        if (this.seenMsgIds.has(payload.msg_id)) return;
        this.seenMsgIds.add(payload.msg_id);
        this.patch({
          messages: [
            ...this.state.messages,
            {
              id: payload.msg_id,
              ts: payload.sent_at_ms || Date.now(),
              kind: 'in',
              senderId,
              senderName: verifiedName,
              text: payload.text,
              attachment: payload.attachment,
            },
          ],
        });
        try {
          const ackJson = this.room.encrypt_payload_json(
            JSON.stringify({ kind: 'delivery_ack', msg_id: payload.msg_id }),
            Date.now(),
          );
          this.transport.send({
            t: 'room_msg',
            routing_token: this.state.room.routing_token,
            envelope: JSON.parse(ackJson),
          });
        } catch {
          // ignore ack send failure
        }
      }
    } catch (err) {
      const parsed = parseCocoonError(err);
      if (parsed.code === 'ROOM_FORK') {
        this.lockSession(userFacingErrorMessage('ROOM_FORK'));
        return;
      }
      if (parsed.code === 'UPGRADE_REQUIRED') {
        this.lockSession(userFacingErrorMessage('UPGRADE_REQUIRED'));
        return;
      }
      if (parsed.code === 'STALE_EPOCH') {
        const got = Number(parsed.details?.got ?? 0);
        const current = Number(parsed.details?.current ?? 0);
        if (got > current) {
          const warn = userFacingErrorMessage('STALE_EPOCH');
          this.patch({ epochSyncWarning: warn });
          this.pushSystem(warn, 'warn');
          return;
        }
      }
      this.pushSystem(userFacingErrorMessage('UNAUTHENTICATED'), 'warn');
    }
  }
}
