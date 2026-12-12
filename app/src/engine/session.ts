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
  runWasmSelfTest,
  simulateLoraHopWasm,
  WasmPendingJoin,
  WasmRoom,
  type AttestationVerification,
  type CreatedRoomBundle,
  type LoraSimulationSummary,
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
  type WasmSelfTestResult,
} from './wasm';

export const MAX_ATTACHMENT_BYTES = 256 * 1024;
const DEFAULT_ROOM_TTL_MS = 60 * 60 * 1000; // 1 hour sensible default

export type RoomPhase = 'idle' | 'joining' | 'active' | 'expired';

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
  onlineSlots: number;
  messages: ChatMessage[];
  pendingApprovals: PendingApproval[];

  attestation: AttestationVerification | null;
  attestationQuote: RelayAttestationQuote | null;
  pinnedRelay: PinnedRelay | null;
  wireTap: WireTapEntry[];
  lastLoraSim: LoraSimulationSummary | null;
  selfTest: WasmSelfTestResult | null;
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
export class RoomSessionController {
  private room: WasmRoom | null = null;
  private pendingJoin: WasmPendingJoin | null = null;
  private transport = new RoomTransport();
  private seenMsgIds = new Set<string>();
  private expiryTimer: number | null = null;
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
      activeInviteSingleUse: false,
      onlineSlots: 1,
      messages: [],
      pendingApprovals: [],
      attestation: null,
      attestationQuote: null,
      pinnedRelay: null,
      wireTap: [],
      lastLoraSim: null,
      selfTest: null,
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
        room: created.snapshot,
        roomSafetyFingerprint: created.room_safety_fingerprint,
        localFingerprint: room.local_fingerprint(),
        activeInviteToken: created.invite_fragment_token,
        activeInviteSingleUse: false,
        onlineSlots: 1,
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
        room: null,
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
      this.patch({
        phase: 'idle',
        lastError: err instanceof Error ? err.message : 'Invalid invite link.',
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
      const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
      this.transport.send({
        t: 'room_commit',
        routing_token: snap.routing_token,
        commit: JSON.parse(commitJson),
        terminate: false,
      });
      this.patch({
        room: snap,
        roomSafetyFingerprint: this.room.room_safety_fingerprint(),
        pendingApprovals: this.state.pendingApprovals.filter((p) => p.memberId !== item.memberId),
      });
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
      const commitJson = this.room.remove_member_json(member.member_id, Date.now());
      const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
      this.transport.send({
        t: 'room_commit',
        routing_token: snap.routing_token,
        commit: JSON.parse(commitJson),
        terminate: false,
      });
      this.patch({
        room: snap,
        roomSafetyFingerprint: this.room.room_safety_fingerprint(),
      });
      this.pushSystem(`${member.display_name} was removed. Room keys rotated.`, 'warn');
    } catch (err) {
      this.pushSystem(err instanceof Error ? err.message : 'Could not remove participant.', 'err');
    }
  }

  public rekeyRoom(): void {
    if (!this.room || this.state.phase !== 'active') return;
    try {
      const commitJson = this.room.rekey_room_json(Date.now());
      const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
      this.transport.send({
        t: 'room_commit',
        routing_token: snap.routing_token,
        commit: JSON.parse(commitJson),
        terminate: false,
      });
      this.patch({ room: snap });
      this.pushSystem(`Room keys rotated (Epoch ${snap.epoch}).`);
    } catch (err) {
      this.pushSystem(err instanceof Error ? err.message : 'Key rotation failed.', 'err');
    }
  }

  public mintInvite(singleUse: boolean): void {
    if (!this.room || !this.state.room || this.state.phase !== 'active') return;
    try {
      const remaining = Math.max(60_000, this.state.room.expires_at_ms - Date.now());
      const minted = JSON.parse(
        this.room.mint_invite_json(singleUse, Math.min(30 * 60_000, remaining), Date.now()),
      ) as MintedInvite;
      this.transport.send({
        t: 'register_invite',
        routing_token: this.state.room.routing_token,
        invite_auth_token: minted.invite_auth_token,
        single_use: minted.single_use,
        expires_at_ms: minted.expires_at_ms,
      });
      this.patch({
        activeInviteToken: minted.invite_fragment_token,
        activeInviteSingleUse: minted.single_use,
        room: JSON.parse(this.room.snapshot_json()) as RoomSnapshot,
      });
    } catch (err) {
      this.pushSystem(err instanceof Error ? err.message : 'Could not create invite.', 'err');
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

  public runSelfTest(): void {
    if (!this.state.wasmReady) return;
    this.patch({ selfTest: runWasmSelfTest() });
  }

  public simulateLora(): void {
    if (!this.state.wasmReady) return;
    const sample = new TextEncoder().encode(
      this.state.sneakernetExport ||
        JSON.stringify(this.state.room ?? { sample: 'cocoon-v4-lora' }).repeat(4),
    );
    this.patch({ lastLoraSim: simulateLoraHopWasm(sample) });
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
        const payload = JSON.parse(
          this.room.decrypt_envelope_json(JSON.stringify(parsed.envelope), Date.now()),
        ) as RoomAppPayload;
        if (payload.kind === 'text') {
          this.patch({
            messages: [
              ...this.state.messages,
              {
                id: payload.msg_id,
                ts: payload.sent_at_ms || Date.now(),
                kind: 'in',
                senderName: `${payload.display_name} (offline)`,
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
      room: null,
      roomSafetyFingerprint: '',
      localFingerprint: '',
      activeInviteToken: '',
      activeInviteSingleUse: false,
      onlineSlots: 1,
      messages: [],
      pendingApprovals: [],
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

  private cleanupHandles(): void {
    if (this.expiryTimer !== null) {
      window.clearInterval(this.expiryTimer);
      this.expiryTimer = null;
    }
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
  }

  private startExpiryWatcher(): void {
    if (this.expiryTimer !== null) window.clearInterval(this.expiryTimer);
    this.expiryTimer = window.setInterval(() => {
      if (!this.room || this.state.phase !== 'active') return;
      if (this.room.check_expiration(Date.now())) {
        const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
        this.transport.disconnect();
        this.patch({ phase: 'expired', room: snap });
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
          this.pushSystem(
            'Identity changed: the relay key changed unexpectedly. Connection stopped.',
            'err',
          );
        }
      },
      onReady: onConnected,
      onRoomReady: (_rt, slots) => this.patch({ onlineSlots: slots }),
      onSlotCount: (_rt, slots) => this.patch({ onlineSlots: slots }),
      onJoinRequest: (rt, fromConnId, sealedBlob) => this.handleJoinRequest(rt, fromConnId, sealedBlob),
      onRoomCommit: (_rt, _from, commitObj) => this.handleRoomCommit(commitObj),
      onRoomMsg: (_rt, _from, envObj) => this.handleRoomMsg(envObj),
      onRoomExpired: () => {
        if (this.room) {
          this.room.leave_and_wipe();
          this.patch({ phase: 'expired', room: JSON.parse(this.room.snapshot_json()) as RoomSnapshot });
        } else {
          this.patch({ phase: 'expired' });
        }
        this.pushSystem('Room expired. Keys wiped from memory.', 'warn');
      },
      onError: (code, error) => {
        if (this.state.phase === 'joining') {
          this.cleanupHandles();
          this.patch({ phase: 'idle', lastError: error });
        } else if (code !== 'rate_limited') {
          this.pushSystem(error, 'warn');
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
        roomSafetyFingerprint: this.room.room_safety_fingerprint(),
        sneakernetExport: JSON.stringify(
          { format: 'cocoon-v4-drop', kind: 'commit', commit: commitObj },
          null,
          2,
        ),
      });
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
          room: snap,
          roomSafetyFingerprint: joined.room_safety_fingerprint(),
          localFingerprint: joined.local_fingerprint(),
        });
        this.startExpiryWatcher();
        this.pushSystem('Encrypted. Joined room — earlier messages are not shared.');
      } catch {
        // Commit may target another pending joiner
      }
      return;
    }

    if (!this.room || !this.state.room) return;
    try {
      const prevCount = this.state.room.members.length;
      const snap = JSON.parse(this.room.apply_commit_json(commitJson, Date.now())) as RoomSnapshot;
      if (snap.terminated) {
        this.transport.disconnect();
        this.patch({ phase: 'expired', room: snap });
        this.pushSystem('Room expired. Host ended the room and keys were wiped.', 'warn');
      } else {
        this.patch({ room: snap, roomSafetyFingerprint: this.room.room_safety_fingerprint() });
        if (snap.members.length > prevCount) {
          this.pushSystem('Participant joined.');
        } else if (snap.members.length < prevCount) {
          this.pushSystem('A participant left or was removed. Room keys rotated.', 'warn');
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.toLowerCase().includes('removed')) {
        const snap = JSON.parse(this.room.snapshot_json()) as RoomSnapshot;
        this.transport.disconnect();
        this.patch({ phase: 'expired', room: snap });
        this.pushSystem('You were removed from this room. Local keys wiped.', 'err');
      } else if (msg.toLowerCase().includes('pinned') || msg.toLowerCase().includes('identity')) {
        this.pushSystem('Identity changed: rejected an unverified identity change.', 'err');
      }
    }
  }

  private handleRoomMsg(envObj: Record<string, unknown>): void {
    if (!this.room || !this.state.room) return;
    try {
      const payload = JSON.parse(
        this.room.decrypt_envelope_json(JSON.stringify(envObj), Date.now()),
      ) as RoomAppPayload;
      const senderId = String(envObj.sender_member_id ?? '');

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
        this.pushSystem(`A participant is now named "${payload.display_name}".`);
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
              senderName: payload.display_name,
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
    } catch {
      this.pushSystem('Rejected a tampered or expired message.', 'warn');
    }
  }
}
