import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import QRCode from 'qrcode';
import {
  AlertIcon,
  CheckIcon,
  CloseIcon,
  CocoonArchMark,
  CopyIcon,
  DownloadIcon,
  FileIcon,
  LockIcon,
  PaperclipIcon,
  PlusIcon,
  RadioIcon,
  SendIcon,
  ShareLinkIcon,
  ShieldCheckIcon,
  SlidersIcon,
} from './components/Icons';
import { SecurityDrawer } from './components/SecurityDrawer';
import {
  LOCAL_MESH_URL,
  resolveDefaultRelayUrl,
  RoomTransport,
  type ActiveTransportKind,
  type TransportConnectionState,
  type WireTapEntry,
} from './engine/transport';
import {
  chunkLoraSlipWasm,
  ensureWasmReady,
  getProtocolInfo,
  inspectInviteToken,
  runWasmSelfTest,
  simulateLoraHopWasm,
  WasmLoraBridgeCodec,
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
} from './engine/wasm';

const MAX_ATTACHMENT_BYTES = 256 * 1024;
const SAFE_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);

interface ChatEntry {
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

interface PendingApproval {
  connId: string;
  memberId: string;
  displayName: string;
  inviteIdHex: string;
  keyPackageJson: string;
}

function formatCountdown(expiresAtMs: number, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((expiresAtMs - nowMs) / 1000));
  if (diffSec === 0) return 'Expired';
  const hrs = Math.floor(diffSec / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  const secs = diffSec % 60;
  if (hrs > 0) return `${hrs}h ${String(mins).padStart(2, '0')}m`;
  return `${mins}m ${String(secs).padStart(2, '0')}s`;
}

function formatClock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  return `${(n / 1024).toFixed(1)} KiB`;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBlobUrl(b64: string, mime: string): string | null {
  try {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return URL.createObjectURL(new Blob([bytes], { type: mime }));
  } catch {
    return null;
  }
}

function randomMsgId(): string {
  const buf = new Uint8Array(8);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

interface SafeAttachmentCardProps {
  attachment: RoomAttachment;
}

function SafeAttachmentCard({ attachment }: SafeAttachmentCardProps) {
  const isSafeRaster = SAFE_IMAGE_MIMES.has(attachment.mime.toLowerCase());
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);

  useEffect(() => {
    if (!isSafeRaster) return;
    const url = base64ToBlobUrl(attachment.data_b64, attachment.mime);
    setPreviewUrl(url);
    return () => {
      if (url) URL.revokeObjectURL(url);
    };
  }, [attachment.data_b64, attachment.mime, isSafeRaster]);

  const handleDownload = () => {
    const url = base64ToBlobUrl(attachment.data_b64, 'application/octet-stream');
    if (!url) return;
    const a = document.createElement('a');
    a.href = url;
    a.download = attachment.name.replace(/[\\/:*?"<>|]/g, '_');
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="attachment-card">
      {previewUrl && <img className="attachment-img" src={previewUrl} alt={attachment.name} />}
      <div className="attachment-meta">
        <span className="attachment-name">
          <FileIcon size={13} /> {attachment.name} ({formatBytes(attachment.size)})
        </span>
        <button type="button" className="btn btn-sm" onClick={handleDownload}>
          <DownloadIcon size={12} /> Save
        </button>
      </div>
    </div>
  );
}

interface SerialPortLike {
  open(options: { baudRate: number }): Promise<void>;
  close(): Promise<void>;
  readable: ReadableStream<Uint8Array> | null;
  writable: WritableStream<Uint8Array> | null;
}

export default function App() {
  // Capture and immediately scrub URL-fragment invite capability so it never leaks in browser history
  const [initialFragmentInvite, setInitialFragmentInvite] = useState<string | null>(null);
  const [wasmReady, setWasmReady] = useState(false);
  const [wasmError, setWasmError] = useState<string | null>(null);
  const [protocolInfo, setProtocolInfo] = useState<ProtocolInfo | null>(null);

  // Landing state
  const [landingTab, setLandingTab] = useState<'create' | 'join'>('create');
  const [roomNameInput, setRoomNameInput] = useState('Private Room');
  const [displayNameInput, setDisplayNameInput] = useState('');
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [requireApproval, setRequireApproval] = useState(false);
  const [joinInput, setJoinInput] = useState('');
  const [relayUrl, setRelayUrl] = useState<string>(() => resolveDefaultRelayUrl());
  const [showConnectionConfig, setShowConnectionConfig] = useState(false);
  const [landingError, setLandingError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Active room & connection state
  const [roomSnapshot, setRoomSnapshot] = useState<RoomSnapshot | null>(null);
  const [waitingAdmission, setWaitingAdmission] = useState(false);
  const [roomSafetyFp, setRoomSafetyFp] = useState('');
  const [localFp, setLocalFp] = useState('');
  const [activeInviteToken, setActiveInviteToken] = useState('');
  const [activeInviteSingleUse, setActiveInviteSingleUse] = useState(false);
  const [messages, setMessages] = useState<ChatEntry[]>([]);
  const [draft, setDraft] = useState('');
  const [pendingAttachment, setPendingAttachment] = useState<RoomAttachment | null>(null);
  const [pendingApprovals, setPendingApprovals] = useState<PendingApproval[]>([]);
  const [onlineSlots, setOnlineSlots] = useState(1);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Connection & attestation telemetry
  const [connState, setConnState] = useState<TransportConnectionState>('disconnected');
  const [connDetail, setConnDetail] = useState('Idle');
  const [transportKind, setTransportKind] = useState<ActiveTransportKind>('offline');
  const [attestation, setAttestation] = useState<AttestationVerification | null>(null);
  const [attestationQuote, setAttestationQuote] = useState<RelayAttestationQuote | null>(null);
  const [pinnedRelay, setPinnedRelay] = useState<PinnedRelay | null>(null);
  const [wireTap, setWireTap] = useState<WireTapEntry[]>([]);

  // Modals, drawers & auxiliary state
  const [inviteModalOpen, setInviteModalOpen] = useState(false);
  const [membersOpen, setMembersOpen] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [copiedFlag, setCopiedFlag] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [selectedPeerSafety, setSelectedPeerSafety] = useState<{
    name: string;
    safety: SafetyNumber;
  } | null>(null);
  const [lastLoraSim, setLastLoraSim] = useState<LoraSimulationSummary | null>(null);
  const [loraSerialConnected, setLoraSerialConnected] = useState(false);
  const [selfTestResult, setSelfTestResult] = useState<WasmSelfTestResult | null>(null);
  const [sneakernetExport, setSneakernetExport] = useState('');
  const [sneakernetStatus, setSneakernetStatus] = useState<{ kind: 'ok' | 'err'; text: string } | null>(
    null,
  );

  // Refs for WASM handles (kept strictly in WASM linear memory, freed on exit)
  const roomRef = useRef<WasmRoom | null>(null);
  const pendingJoinRef = useRef<WasmPendingJoin | null>(null);
  const transportRef = useRef<RoomTransport>(new RoomTransport());
  const pinnedRelayRef = useRef<PinnedRelay | null>(null);
  const loraPortRef = useRef<SerialPortLike | null>(null);
  const loraCodecRef = useRef<WasmLoraBridgeCodec | null>(null);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const seenMsgIdsRef = useRef<Set<string>>(new Set());

  pinnedRelayRef.current = pinnedRelay;

  const loraSerialSupported = useMemo(
    () => typeof navigator !== 'undefined' && 'serial' in navigator,
    [],
  );

  // Initialize Rust/WASM cryptographic engine + capture & scrub `#room=...` URL fragment
  useEffect(() => {
    let active = true;
    if (typeof window !== 'undefined' && window.location.hash.includes('room=')) {
      const hash = window.location.hash;
      const frag = hash.slice(hash.indexOf('room=') + 'room='.length).split('&')[0];
      if (frag) {
        setInitialFragmentInvite(frag);
        setJoinInput(frag);
        setLandingTab('join');
      }
      // Scrub fragment secret from browser URL bar & history immediately
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }

    ensureWasmReady()
      .then(() => {
        if (!active) return;
        setProtocolInfo(getProtocolInfo());
        setWasmReady(true);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setWasmError(err instanceof Error ? err.message : 'Failed to initialize Rust/WASM engine');
      });

    return () => {
      active = false;
    };
  }, []);

  // Live countdown ticker & automatic protocol-level expiration check
  useEffect(() => {
    if (!roomSnapshot || roomSnapshot.terminated) return;
    const id = window.setInterval(() => {
      const t = Date.now();
      setNowMs(t);
      if (roomRef.current?.check_expiration(t)) {
        const snap = JSON.parse(roomRef.current.snapshot_json()) as RoomSnapshot;
        setRoomSnapshot(snap);
        setMessages((prev) => [
          ...prev,
          {
            id: randomMsgId(),
            ts: t,
            kind: 'sys',
            level: 'warn',
            text: 'Room expired. Encryption keys have been wiped from memory.',
          },
        ]);
        transportRef.current.disconnect();
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [roomSnapshot]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length]);

  // Wipe WASM memory and close transports on page unload
  useEffect(() => {
    const cleanup = () => {
      transportRef.current.disconnect();
      if (roomRef.current) {
        roomRef.current.leave_and_wipe();
        roomRef.current.free();
        roomRef.current = null;
      }
      if (pendingJoinRef.current) {
        pendingJoinRef.current.free();
        pendingJoinRef.current = null;
      }
    };
    window.addEventListener('beforeunload', cleanup);
    return () => {
      window.removeEventListener('beforeunload', cleanup);
      cleanup();
    };
  }, []);

  const inviteUrl = useMemo(() => {
    if (!activeInviteToken || typeof window === 'undefined') return '';
    const base = `${window.location.origin}${window.location.pathname}`;
    return `${base}#room=${activeInviteToken}`;
  }, [activeInviteToken]);

  // Render crisp QR code for compact ~88-char fragment invite URL
  useEffect(() => {
    let cancelled = false;
    if (!inviteModalOpen || !inviteUrl) {
      setQrDataUrl('');
      return;
    }
    QRCode.toDataURL(inviteUrl, {
      width: 220,
      margin: 2,
      color: { dark: '#080B10', light: '#FFFFFF' },
    })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl('');
      });
    return () => {
      cancelled = true;
    };
  }, [inviteModalOpen, inviteUrl]);

  const appendSystem = useCallback((text: string, level: 'info' | 'warn' | 'err' = 'info') => {
    setMessages((prev) => [...prev, { id: randomMsgId(), ts: Date.now(), kind: 'sys', level, text }]);
  }, []);

  const syncRoomSnapshot = useCallback((room: WasmRoom) => {
    const snap = JSON.parse(room.snapshot_json()) as RoomSnapshot;
    setRoomSnapshot(snap);
    setRoomSafetyFp(room.room_safety_fingerprint());
    setLocalFp(room.local_fingerprint());
    return snap;
  }, []);

  const pushWireTap = useCallback((entry: WireTapEntry) => {
    setWireTap((prev) => [entry, ...prev].slice(0, 60));
  }, []);

  const buildTransportHandlers = useCallback(
    (onConnectedSend: () => void, targetUrl: string) => ({
      pinnedRelay:
        pinnedRelayRef.current && pinnedRelayRef.current.relay_url === targetUrl
          ? pinnedRelayRef.current
          : null,
      onStateChange: (state: TransportConnectionState, detail: string) => {
        setConnState(state);
        setConnDetail(detail);
        setTransportKind(transportRef.current.getTransportKind());
      },
      onAttestation: (ver: AttestationVerification, quote: RelayAttestationQuote) => {
        setAttestation(ver);
        setAttestationQuote(quote);
        if (ver.signature_valid && !pinnedRelayRef.current) {
          const pin: PinnedRelay = {
            relay_url: targetUrl,
            relay_id: quote.relay_id,
            attestation_dsa_pub_b64: quote.attestation_dsa_pub_b64,
            code_measurement_sha384: quote.code_measurement_sha384,
            pinned_at_ms: Date.now(),
          };
          pinnedRelayRef.current = pin;
          setPinnedRelay(pin);
        }
        if (ver.pin_mismatch) {
          setInspectorOpen(true);
          appendSystem(
            'Security warning: relay identity key changed from pinned value. Connection halted.',
            'err',
          );
        }
      },
      onReady: () => {
        onConnectedSend();
      },
      onRoomReady: (_rt: string, slots: number) => {
        setOnlineSlots(slots);
      },
      onSlotCount: (_rt: string, slots: number) => {
        setOnlineSlots(slots);
      },
      onJoinRequest: (
        routingToken: string,
        fromConnId: string,
        sealedBlob: Record<string, unknown>,
      ) => {
        const room = roomRef.current;
        if (!room) return;
        const snap = JSON.parse(room.snapshot_json()) as RoomSnapshot;
        if (!snap.is_host || snap.routing_token !== routingToken) return;

        try {
          const pkgJson = room.unwrap_join_request_json(JSON.stringify(sealedBlob), Date.now());
          const pkg = JSON.parse(pkgJson) as { member_id: string; display_name: string };
          const inviteIdHex = String(sealedBlob.invite_id_hex ?? '');

          if (snap.require_approval) {
            setPendingApprovals((prev) => {
              if (prev.some((p) => p.memberId === pkg.member_id)) return prev;
              return [
                ...prev,
                {
                  connId: fromConnId,
                  memberId: pkg.member_id,
                  displayName: pkg.display_name,
                  inviteIdHex,
                  keyPackageJson: pkgJson,
                },
              ];
            });
            appendSystem(`${pkg.display_name} requested to join. Approve or deny above.`);
          } else {
            const commitJson = room.admit_member_json(pkgJson, inviteIdHex || undefined, Date.now());
            const commitObj = JSON.parse(commitJson) as Record<string, unknown>;
            const updated = syncRoomSnapshot(room);
            setSneakernetExport(JSON.stringify({ format: 'cocoon-v4-drop', kind: 'commit', commit: commitObj }, null, 2));
            transportRef.current.send({
              t: 'room_commit',
              routing_token: updated.routing_token,
              commit: commitObj,
              terminate: false,
            });
            appendSystem(`${pkg.display_name} joined the room (keys rotated to Epoch ${updated.epoch}).`);
          }
        } catch (err) {
          appendSystem(
            `Rejected invalid join request: ${err instanceof Error ? err.message : 'verification failed'}`,
            'warn',
          );
        }
      },
      onRoomCommit: (_rt: string, _fromConnId: string, commitObj: Record<string, unknown>) => {
        const commitJson = JSON.stringify(commitObj);

        // Case 1: Pending joiner receiving initial Welcome commit
        if (pendingJoinRef.current && !roomRef.current) {
          try {
            const joined = pendingJoinRef.current.complete_join(commitJson, Date.now());
            pendingJoinRef.current.free();
            pendingJoinRef.current = null;
            roomRef.current = joined;
            setWaitingAdmission(false);
            const snap = syncRoomSnapshot(joined);
            appendSystem(
              `Joined "${snap.room_name}" · End-to-end encrypted (Epoch ${snap.epoch}). Earlier messages are unreadable by design.`,
            );
            return;
          } catch {
            // Commit may be for a different joiner; keep waiting
            return;
          }
        }

        // Case 2: Active room member applying Epoch Commit (add / remove / rekey / terminate)
        const room = roomRef.current;
        if (!room) return;
        try {
          const prevSnap = JSON.parse(room.snapshot_json()) as RoomSnapshot;
          const nextSnapJson = room.apply_commit_json(commitJson, Date.now());
          const nextSnap = JSON.parse(nextSnapJson) as RoomSnapshot;
          setRoomSnapshot(nextSnap);
          setRoomSafetyFp(room.room_safety_fingerprint());

          if (nextSnap.terminated) {
            appendSystem('Room ended by host. All keys wiped from memory.', 'warn');
            transportRef.current.disconnect();
          } else if (nextSnap.members.length > prevSnap.members.length) {
            appendSystem(`A participant joined (keys rotated to Epoch ${nextSnap.epoch}).`);
          } else if (nextSnap.members.length < prevSnap.members.length) {
            appendSystem(`A participant was removed (keys rotated to Epoch ${nextSnap.epoch}).`);
          } else {
            appendSystem(`Room keys rotated for forward secrecy (Epoch ${nextSnap.epoch}).`);
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Commit rejected';
          if (msg.toLowerCase().includes('removed')) {
            const snap = JSON.parse(room.snapshot_json()) as RoomSnapshot;
            setRoomSnapshot(snap);
            appendSystem('You were removed from this room. Local encryption keys wiped.', 'err');
            transportRef.current.disconnect();
          } else {
            appendSystem(`Ignored invalid or stale room update: ${msg}`, 'warn');
          }
        }
      },
      onRoomMsg: (_rt: string, _fromConnId: string, envelopeObj: Record<string, unknown>) => {
        const room = roomRef.current;
        if (!room) return;
        try {
          const payloadJson = room.decrypt_envelope_json(JSON.stringify(envelopeObj), Date.now());
          const payload = JSON.parse(payloadJson) as RoomAppPayload;
          const senderId = String(envelopeObj.sender_member_id ?? '');

          if (payload.kind === 'delivery_ack') {
            setMessages((prev) =>
              prev.map((m) => (m.id === payload.msg_id ? { ...m, delivered: true } : m)),
            );
            return;
          }
          if (payload.kind === 'rename') {
            syncRoomSnapshot(room);
            appendSystem(`A participant changed their name to "${payload.display_name}".`);
            return;
          }
          if (payload.kind === 'text') {
            if (seenMsgIdsRef.current.has(payload.msg_id)) return;
            seenMsgIdsRef.current.add(payload.msg_id);
            setMessages((prev) => [
              ...prev,
              {
                id: payload.msg_id,
                ts: payload.sent_at_ms || Date.now(),
                kind: 'in',
                senderId,
                senderName: payload.display_name,
                text: payload.text,
                attachment: payload.attachment,
              },
            ]);
            // Send encrypted delivery ACK back through the room
            try {
              const ackEnvJson = room.encrypt_payload_json(
                JSON.stringify({ kind: 'delivery_ack', msg_id: payload.msg_id }),
                Date.now(),
              );
              transportRef.current.send({
                t: 'room_msg',
                routing_token: room.routing_token(),
                envelope: JSON.parse(ackEnvJson),
              });
            } catch {
              // ignore ack failure
            }
          }
        } catch (err) {
          appendSystem(
            `Rejected tampered or stale message: ${err instanceof Error ? err.message : 'decrypt error'}`,
            'warn',
          );
        }
      },
      onRoomExpired: () => {
        if (roomRef.current) {
          roomRef.current.leave_and_wipe();
          syncRoomSnapshot(roomRef.current);
        }
        setWaitingAdmission(false);
        appendSystem('Room expired and purged from relay. Local keys wiped.', 'warn');
      },
      onError: (code: string, error: string) => {
        if (code === 'not_found' || code === 'invalid_invite' || code === 'invite_used' || code === 'expired') {
          setWaitingAdmission(false);
          setLandingError(error);
        }
        appendSystem(`Connection notice: ${error}`, 'warn');
      },
      onWireTap: pushWireTap,
    }),
    [appendSystem, pushWireTap, syncRoomSnapshot],
  );

  // ============================================================================
  // Primary User Actions: Create Room, Join Room, Approve/Remove, Send, Leave
  // ============================================================================

  const handleCreateRoom = useCallback(
    (overrideRelayUrl?: string) => {
      if (!wasmReady) return;
      setLandingError(null);
      setBusy(true);
      const targetUrl = (overrideRelayUrl ?? relayUrl).trim();
      try {
        const room = new WasmRoom(
          roomNameInput.trim() || 'Private Room',
          displayNameInput.trim() || undefined,
          ttlMinutes * 60_000,
          requireApproval,
          Date.now(),
        );
        const created = JSON.parse(room.take_creation_bundle_json()) as CreatedRoomBundle;
        roomRef.current = room;
        setRoomSnapshot(created.snapshot);
        setRoomSafetyFp(created.room_safety_fingerprint);
        setLocalFp(room.local_fingerprint());
        setActiveInviteToken(created.invite_fragment_token);
        setActiveInviteSingleUse(false);
        setRelayUrl(targetUrl);
        setMessages([
          {
            id: randomMsgId(),
            ts: Date.now(),
            kind: 'sys',
            level: 'info',
            text: `Encrypted room "${created.snapshot.room_name}" ready. Share the invite link or QR code to add people.`,
          },
        ]);

        transportRef.current.connect(
          targetUrl,
          buildTransportHandlers(() => {
            transportRef.current.send({
              t: 'create_room',
              routing_token: created.snapshot.routing_token,
              expires_at_ms: created.snapshot.expires_at_ms,
              invite_auth_token: created.invite_auth_token,
              invite_single_use: created.invite_single_use,
              invite_expires_at_ms: created.invite_expires_at_ms,
            });
          }, targetUrl),
        );
      } catch (err) {
        setLandingError(err instanceof Error ? err.message : 'Failed to create room');
      } finally {
        setBusy(false);
      }
    },
    [
      wasmReady,
      relayUrl,
      roomNameInput,
      displayNameInput,
      ttlMinutes,
      requireApproval,
      buildTransportHandlers,
    ],
  );

  const handleJoinRoom = useCallback(
    (overrideRelayUrl?: string) => {
      if (!wasmReady) return;
      const raw = joinInput.trim();
      if (!raw) {
        setLandingError('Paste an invite link or room code to join.');
        return;
      }
      setLandingError(null);
      setBusy(true);
      const targetUrl = (overrideRelayUrl ?? relayUrl).trim();
      try {
        const preview = inspectInviteToken(raw);
        if (preview.expires_at_ms <= Date.now()) {
          throw new Error('This invitation link has already expired.');
        }
        const pending = new WasmPendingJoin(
          raw,
          displayNameInput.trim() || undefined,
          Date.now(),
        );
        const bundle = JSON.parse(pending.join_bundle_json()) as PendingJoinBundle;
        pendingJoinRef.current = pending;
        setWaitingAdmission(true);
        setRelayUrl(targetUrl);
        setMessages([
          {
            id: randomMsgId(),
            ts: Date.now(),
            kind: 'sys',
            level: 'info',
            text: 'Encrypted join request sent. Waiting for room host to establish session keys…',
          },
        ]);

        transportRef.current.connect(
          targetUrl,
          buildTransportHandlers(() => {
            transportRef.current.send({
              t: 'join_request',
              routing_token: bundle.routing_token,
              invite_auth_token: bundle.invite_auth_token,
              sealed_join_blob: bundle.sealed_join_blob,
            });
          }, targetUrl),
        );
      } catch (err) {
        setWaitingAdmission(false);
        setLandingError(err instanceof Error ? err.message : 'Invalid invite link');
      } finally {
        setBusy(false);
      }
    },
    [wasmReady, joinInput, relayUrl, displayNameInput, buildTransportHandlers],
  );

  const handleApprovePending = useCallback(
    (item: PendingApproval) => {
      const room = roomRef.current;
      if (!room) return;
      try {
        const commitJson = room.admit_member_json(
          item.keyPackageJson,
          item.inviteIdHex || undefined,
          Date.now(),
        );
        const commitObj = JSON.parse(commitJson) as Record<string, unknown>;
        const updated = syncRoomSnapshot(room);
        transportRef.current.send({
          t: 'room_commit',
          routing_token: updated.routing_token,
          commit: commitObj,
          terminate: false,
        });
        setPendingApprovals((prev) => prev.filter((p) => p.memberId !== item.memberId));
        appendSystem(`Admitted ${item.displayName} (Epoch ${updated.epoch}).`);
      } catch (err) {
        appendSystem(err instanceof Error ? err.message : 'Failed to admit participant', 'err');
      }
    },
    [appendSystem, syncRoomSnapshot],
  );

  const handleDenyPending = useCallback((memberId: string) => {
    setPendingApprovals((prev) => prev.filter((p) => p.memberId !== memberId));
  }, []);

  const handleRemoveMember = useCallback(
    (member: RoomMemberPublic) => {
      const room = roomRef.current;
      if (!room) return;
      try {
        const commitJson = room.remove_member_json(member.member_id, Date.now());
        const commitObj = JSON.parse(commitJson) as Record<string, unknown>;
        const updated = syncRoomSnapshot(room);
        transportRef.current.send({
          t: 'room_commit',
          routing_token: updated.routing_token,
          commit: commitObj,
          terminate: false,
        });
        appendSystem(
          `Removed ${member.display_name}. Room cryptographically rekeyed to Epoch ${updated.epoch}.`,
          'warn',
        );
      } catch (err) {
        appendSystem(err instanceof Error ? err.message : 'Could not remove participant', 'err');
      }
    },
    [appendSystem, syncRoomSnapshot],
  );

  const handleRekeyRoom = useCallback(() => {
    const room = roomRef.current;
    if (!room) return;
    try {
      const commitJson = room.rekey_room_json(Date.now());
      const commitObj = JSON.parse(commitJson) as Record<string, unknown>;
      const updated = syncRoomSnapshot(room);
      transportRef.current.send({
        t: 'room_commit',
        routing_token: updated.routing_token,
        commit: commitObj,
        terminate: false,
      });
      appendSystem(`Rotated room encryption keys (Epoch ${updated.epoch}).`);
    } catch (err) {
      appendSystem(err instanceof Error ? err.message : 'Rekey failed', 'err');
    }
  }, [appendSystem, syncRoomSnapshot]);

  const handleMintInvite = useCallback(
    (singleUse: boolean) => {
      const room = roomRef.current;
      if (!room || !roomSnapshot) return;
      try {
        const minted = JSON.parse(
          room.mint_invite_json(singleUse, Math.min(30 * 60_000, roomSnapshot.expires_at_ms - Date.now()), Date.now()),
        ) as MintedInvite;
        setActiveInviteToken(minted.invite_fragment_token);
        setActiveInviteSingleUse(minted.single_use);
        transportRef.current.send({
          t: 'register_invite',
          routing_token: roomSnapshot.routing_token,
          invite_auth_token: minted.invite_auth_token,
          single_use: minted.single_use,
          expires_at_ms: minted.expires_at_ms,
        });
        syncRoomSnapshot(room);
      } catch (err) {
        appendSystem(err instanceof Error ? err.message : 'Failed to create invite', 'err');
      }
    },
    [roomSnapshot, appendSystem, syncRoomSnapshot],
  );

  const handleSendMessage = useCallback(() => {
    const room = roomRef.current;
    if (!room || !roomSnapshot || roomSnapshot.terminated) return;
    const text = draft.trim();
    if (!text && !pendingAttachment) return;

    const me = roomSnapshot.members.find((m) => m.member_id === roomSnapshot.local_member_id);
    const msgId = randomMsgId();
    const sentAt = Date.now();
    const payload: RoomAppPayload = {
      kind: 'text',
      msg_id: msgId,
      text,
      display_name: me?.display_name ?? 'Me',
      sent_at_ms: sentAt,
      ...(pendingAttachment ? { attachment: pendingAttachment } : {}),
    };

    try {
      const envJson = room.encrypt_payload_json(JSON.stringify(payload), sentAt);
      const envObj = JSON.parse(envJson) as Record<string, unknown>;
      setSneakernetExport(
        JSON.stringify({ format: 'cocoon-v4-drop', kind: 'envelope', envelope: envObj }, null, 2),
      );
      transportRef.current.send({
        t: 'room_msg',
        routing_token: roomSnapshot.routing_token,
        envelope: envObj,
      });
      seenMsgIdsRef.current.add(msgId);
      setMessages((prev) => [
        ...prev,
        {
          id: msgId,
          ts: sentAt,
          kind: 'out',
          senderId: roomSnapshot.local_member_id,
          senderName: me?.display_name ?? 'You',
          text,
          attachment: pendingAttachment ?? undefined,
          delivered: false,
        },
      ]);
      setDraft('');
      setPendingAttachment(null);
    } catch (err) {
      appendSystem(err instanceof Error ? err.message : 'Encryption failed', 'err');
    }
  }, [draft, pendingAttachment, roomSnapshot, appendSystem]);

  const handleRenameSelf = useCallback(() => {
    const room = roomRef.current;
    if (!room || !roomSnapshot || !renameValue.trim()) return;
    try {
      const envJson = room.set_display_name_json(renameValue.trim(), Date.now());
      syncRoomSnapshot(room);
      transportRef.current.send({
        t: 'room_msg',
        routing_token: roomSnapshot.routing_token,
        envelope: JSON.parse(envJson),
      });
      setRenameValue('');
      appendSystem('Updated your display name without changing your cryptographic identity.');
    } catch (err) {
      appendSystem(err instanceof Error ? err.message : 'Rename failed', 'err');
    }
  }, [renameValue, roomSnapshot, syncRoomSnapshot, appendSystem]);

  const handleLeaveOrEndRoom = useCallback(
    (terminateForAll: boolean) => {
      const room = roomRef.current;
      if (room && roomSnapshot && terminateForAll && roomSnapshot.is_host && !roomSnapshot.terminated) {
        try {
          const termJson = room.terminate_room_json(Date.now());
          transportRef.current.send({
            t: 'room_commit',
            routing_token: roomSnapshot.routing_token,
            commit: JSON.parse(termJson),
            terminate: true,
          });
        } catch {
          // ignore
        }
      } else if (roomSnapshot) {
        transportRef.current.send({
          t: 'leave_room',
          routing_token: roomSnapshot.routing_token,
        });
      }
      transportRef.current.disconnect();
      if (roomRef.current) {
        roomRef.current.leave_and_wipe();
        roomRef.current.free();
        roomRef.current = null;
      }
      if (pendingJoinRef.current) {
        pendingJoinRef.current.free();
        pendingJoinRef.current = null;
      }
      seenMsgIdsRef.current.clear();
      setRoomSnapshot(null);
      setWaitingAdmission(false);
      setMessages([]);
      setPendingApprovals([]);
      setActiveInviteToken('');
      setInviteModalOpen(false);
      setMembersOpen(false);
      setSelectedPeerSafety(null);
    },
    [roomSnapshot],
  );

  const handleAttachFile = useCallback(
    (file: File | null | undefined) => {
      if (!file) return;
      if (file.size > MAX_ATTACHMENT_BYTES) {
        appendSystem(`Attachment exceeds ${formatBytes(MAX_ATTACHMENT_BYTES)} limit.`, 'warn');
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        if (reader.result instanceof ArrayBuffer) {
          setPendingAttachment({
            name: file.name,
            mime: file.type || 'application/octet-stream',
            size: file.size,
            data_b64: bytesToBase64(new Uint8Array(reader.result)),
          });
        }
      };
      reader.readAsArrayBuffer(file);
    },
    [appendSystem],
  );

  const handleCopy = useCallback(async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedFlag(label);
      window.setTimeout(() => setCopiedFlag((c) => (c === label ? null : c)), 1800);
    } catch {
      appendSystem('Clipboard access was blocked by the browser.', 'warn');
    }
  }, [appendSystem]);

  const handleOpenPairedTab = useCallback(() => {
    if (!inviteUrl) return;
    window.open(inviteUrl, '_blank', 'noopener,noreferrer');
  }, [inviteUrl]);

  const handleSimulateLora = useCallback(() => {
    const sample = new TextEncoder().encode(
      sneakernetExport || JSON.stringify(roomSnapshot ?? { demo: 'cocoon-v4-lora-payload' }).repeat(4),
    );
    try {
      setLastLoraSim(simulateLoraHopWasm(sample));
    } catch (err) {
      appendSystem(err instanceof Error ? err.message : 'LoRa simulation failed', 'err');
    }
  }, [sneakernetExport, roomSnapshot, appendSystem]);

  const handleToggleLoraSerial = useCallback(async () => {
    if (loraPortRef.current) {
      try {
        await loraPortRef.current.close();
      } catch {
        // ignore
      }
      loraPortRef.current = null;
      loraCodecRef.current?.free();
      loraCodecRef.current = null;
      setLoraSerialConnected(false);
      return;
    }
    try {
      const serial = (navigator as unknown as { serial?: { requestPort: () => Promise<SerialPortLike> } }).serial;
      if (!serial) return;
      const port = await serial.requestPort();
      await port.open({ baudRate: 115200 });
      loraPortRef.current = port;
      loraCodecRef.current = new WasmLoraBridgeCodec();
      setLoraSerialConnected(true);
      if (sneakernetExport && port.writable) {
        const frames = chunkLoraSlipWasm(new TextEncoder().encode(sneakernetExport));
        const writer = port.writable.getWriter();
        try {
          for (const f of frames) await writer.write(f);
        } finally {
          writer.releaseLock();
        }
      }
    } catch (err) {
      appendSystem(err instanceof Error ? err.message : 'USB LoRa Serial cancelled', 'warn');
    }
  }, [sneakernetExport, appendSystem]);

  const handleImportSneakernet = useCallback(
    (raw: string) => {
      setSneakernetStatus(null);
      try {
        const parsed = JSON.parse(raw.trim()) as {
          format?: string;
          kind?: string;
          commit?: Record<string, unknown>;
          envelope?: Record<string, unknown>;
        };
        if (parsed.format !== 'cocoon-v4-drop') {
          throw new Error('Expected cocoon-v4-drop JSON packet');
        }
        if (parsed.kind === 'commit' && parsed.commit && roomRef.current) {
          roomRef.current.apply_commit_json(JSON.stringify(parsed.commit), Date.now());
          syncRoomSnapshot(roomRef.current);
          setSneakernetStatus({ kind: 'ok', text: 'Applied offline signed room commit.' });
        } else if (parsed.kind === 'envelope' && parsed.envelope && roomRef.current) {
          const ptJson = roomRef.current.decrypt_envelope_json(JSON.stringify(parsed.envelope), Date.now());
          const payload = JSON.parse(ptJson) as RoomAppPayload;
          if (payload.kind === 'text') {
            setMessages((prev) => [
              ...prev,
              {
                id: payload.msg_id,
                ts: payload.sent_at_ms || Date.now(),
                kind: 'in',
                senderName: `${payload.display_name} (offline)`,
                text: payload.text,
                attachment: payload.attachment,
              },
            ]);
          }
          setSneakernetStatus({ kind: 'ok', text: 'Decrypted offline envelope.' });
        } else {
          throw new Error('Join or create a room before importing this offline packet.');
        }
      } catch (err) {
        setSneakernetStatus({
          kind: 'err',
          text: err instanceof Error ? err.message : 'Failed to import offline packet',
        });
      }
    },
    [syncRoomSnapshot],
  );

  // ============================================================================
  // Landing View: Create or Join an Encrypted Disposable Room in 1–2 Clicks
  // ============================================================================
  if (!roomSnapshot && !waitingAdmission) {
    return (
      <main className="landing-shell">
        <div className="landing-card">
          <header className="brand-header">
            <span className="brand-icon" aria-hidden="true">
              <CocoonArchMark size={24} />
            </span>
            <div>
              <h1 className="brand-name">COCOON</h1>
              <p className="brand-tagline">Disposable encrypted rooms. No accounts. Leaves no trace.</p>
            </div>
          </header>

          {wasmError && (
            <div className="callout err" role="alert">
              <AlertIcon size={15} />
              <span>{wasmError}</span>
            </div>
          )}

          {initialFragmentInvite && (
            <div className="callout ok">
              <ShieldCheckIcon size={15} />
              <span>
                Encrypted room invitation loaded from link and scrubbed from browser history.
              </span>
            </div>
          )}

          <div className="segmented" role="tablist" aria-label="Room action">
            <button
              type="button"
              role="tab"
              aria-selected={landingTab === 'create'}
              className={`seg-btn ${landingTab === 'create' ? 'active' : ''}`}
              onClick={() => {
                setLandingTab('create');
                setLandingError(null);
              }}
            >
              <PlusIcon size={14} /> Create Room
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={landingTab === 'join'}
              className={`seg-btn ${landingTab === 'join' ? 'active' : ''}`}
              onClick={() => {
                setLandingTab('join');
                setLandingError(null);
              }}
            >
              <ShareLinkIcon size={14} /> Join Room
            </button>
          </div>

          {landingTab === 'create' ? (
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                handleCreateRoom();
              }}
            >
              <div className="field">
                <label htmlFor="room-name">Room name</label>
                <input
                  id="room-name"
                  type="text"
                  maxLength={48}
                  value={roomNameInput}
                  onChange={(e) => setRoomNameInput(e.target.value)}
                  placeholder="Private Room"
                />
              </div>

              <div className="field-row">
                <div className="field">
                  <label htmlFor="creator-name">Your name (optional)</label>
                  <input
                    id="creator-name"
                    type="text"
                    maxLength={48}
                    value={displayNameInput}
                    onChange={(e) => setDisplayNameInput(e.target.value)}
                    placeholder="Auto-generated anonymous name"
                  />
                </div>
                <div className="field">
                  <label htmlFor="room-ttl">Room expires after</label>
                  <select
                    id="room-ttl"
                    value={ttlMinutes}
                    onChange={(e) => setTtlMinutes(Number(e.target.value))}
                  >
                    <option value={15}>15 minutes</option>
                    <option value={60}>1 hour</option>
                    <option value={360}>6 hours</option>
                    <option value={1440}>24 hours</option>
                  </select>
                </div>
              </div>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={requireApproval}
                  onChange={(e) => setRequireApproval(e.target.checked)}
                />
                <span>Require my approval before invited participants enter</span>
              </label>

              <button
                type="submit"
                className="btn btn-primary btn-lg"
                disabled={!wasmReady || busy}
              >
                <LockIcon size={15} />
                {!wasmReady ? 'Loading Rust/WASM Engine…' : 'Create Encrypted Room'}
              </button>

              {relayUrl !== LOCAL_MESH_URL && (
                <button
                  type="button"
                  className="btn"
                  disabled={!wasmReady || busy}
                  onClick={() => handleCreateRoom(LOCAL_MESH_URL)}
                >
                  <RadioIcon size={14} /> Try Offline Multi-Tab Demo (Zero Server)
                </button>
              )}
            </form>
          ) : (
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                handleJoinRoom();
              }}
            >
              <div className="field">
                <label htmlFor="invite-input">Invite link or room code</label>
                <textarea
                  id="invite-input"
                  rows={3}
                  className="mono-input"
                  value={joinInput}
                  onChange={(e) => setJoinInput(e.target.value)}
                  placeholder="Paste https://…/#room=… or compact room code"
                  autoFocus
                />
              </div>

              <div className="field">
                <label htmlFor="joiner-name">Your name (optional)</label>
                <input
                  id="joiner-name"
                  type="text"
                  maxLength={48}
                  value={displayNameInput}
                  onChange={(e) => setDisplayNameInput(e.target.value)}
                  placeholder="Auto-generated anonymous name"
                />
              </div>

              <button
                type="submit"
                className="btn btn-primary btn-lg"
                disabled={!wasmReady || busy || !joinInput.trim()}
              >
                <LockIcon size={15} />
                {!wasmReady ? 'Loading Rust/WASM Engine…' : 'Join Encrypted Room'}
              </button>
            </form>
          )}

          {landingError && (
            <div className="callout err" role="alert">
              <AlertIcon size={14} />
              <span>{landingError}</span>
            </div>
          )}

          <div className="conn-footer">
            <span className="muted-text">
              Relay: <code>{relayUrl === LOCAL_MESH_URL ? 'Local Browser Mesh' : relayUrl}</code>
            </span>
            <button
              type="button"
              className="link-btn"
              onClick={() => setShowConnectionConfig((v) => !v)}
            >
              {showConnectionConfig ? 'Hide settings' : 'Connection'}
            </button>
          </div>

          {showConnectionConfig && (
            <div className="field">
              <label htmlFor="relay-url">Relay WebSocket URL (or local://browser-mesh)</label>
              <input
                id="relay-url"
                type="text"
                className="mono-input"
                value={relayUrl}
                onChange={(e) => setRelayUrl(e.target.value)}
              />
            </div>
          )}

          <footer className="trust-strip">
            <span>End-to-End Post-Quantum</span>
            <span>Rust + WebAssembly</span>
            <span>IP Hidden (Relay-Only)</span>
            <span>RAM-Only Keys</span>
          </footer>
        </div>
      </main>
    );
  }

  // ============================================================================
  // Active Disposable Encrypted Room View
  // ============================================================================
  const countdown = roomSnapshot ? formatCountdown(roomSnapshot.expires_at_ms, nowMs) : '…';
  const expiredOrEnded = Boolean(roomSnapshot?.terminated);
  const localMember = roomSnapshot?.members.find((m) => m.member_id === roomSnapshot.local_member_id);

  return (
    <div className="room-shell">
      <header className="topbar">
        <div className="topbar-left">
          <span className="brand-icon-sm" aria-hidden="true">
            <CocoonArchMark size={18} />
          </span>
          <div className="room-heading">
            <strong>{roomSnapshot ? roomSnapshot.room_name : 'Joining Encrypted Room…'}</strong>
            <div className="status-row">
              <span className={`status-pill ${expiredOrEnded ? 'err' : 'ok'}`}>
                <LockIcon size={11} />
                {expiredOrEnded ? 'Room Ended' : 'Encrypted'}
              </span>
              {roomSnapshot && (
                <span className="status-pill muted" title="Room auto-expiration countdown">
                  Expires in {countdown}
                </span>
              )}
              <span className="status-pill muted" title={connDetail}>
                {connState === 'connected'
                  ? transportKind === 'local-mesh'
                    ? 'Local Mesh'
                    : 'Connected'
                  : connDetail}
              </span>
            </div>
          </div>
        </div>

        <div className="topbar-actions">
          {roomSnapshot && (
            <button
              type="button"
              className="btn"
              onClick={() => setMembersOpen((v) => !v)}
              aria-expanded={membersOpen}
            >
              People ({roomSnapshot.members.length} · {onlineSlots} live)
            </button>
          )}
          {roomSnapshot?.is_host && !expiredOrEnded && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setInviteModalOpen(true)}
            >
              <ShareLinkIcon size={14} /> Invite
            </button>
          )}
          <button
            type="button"
            className={`btn ${inspectorOpen ? 'active' : ''}`}
            onClick={() => setInspectorOpen((v) => !v)}
            aria-expanded={inspectorOpen}
            title="Inspect encryption, relay attestation, LoRa 230B, and wire frames"
          >
            <SlidersIcon size={14} /> Inspector
          </button>
          <button
            type="button"
            className="btn btn-danger"
            onClick={() => handleLeaveOrEndRoom(Boolean(roomSnapshot?.is_host))}
          >
            {roomSnapshot?.is_host && !expiredOrEnded ? 'End Room' : 'Leave'}
          </button>
        </div>
      </header>

      <div className="workspace-body">
        <section className="chat-column" aria-label="Encrypted room conversation">
          {pendingApprovals.length > 0 && (
            <div className="approval-banner" role="region" aria-label="Pending participant approvals">
              {pendingApprovals.map((p) => (
                <div key={p.memberId} className="approval-item">
                  <span>
                    <strong>{p.displayName}</strong> wants to join this room
                  </span>
                  <div className="btn-group">
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => handleApprovePending(p)}
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      onClick={() => handleDenyPending(p.memberId)}
                    >
                      Deny
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {membersOpen && roomSnapshot && (
            <div className="members-panel" role="region" aria-label="Room participants">
              <div className="panel-row">
                <span className="eyebrow">Participants ({roomSnapshot.members.length})</span>
                <button type="button" className="icon-btn" onClick={() => setMembersOpen(false)}>
                  <CloseIcon size={14} />
                </button>
              </div>
              <div className="member-list">
                {roomSnapshot.members.map((m) => {
                  const isMe = m.member_id === roomSnapshot.local_member_id;
                  return (
                    <div key={m.member_id} className="member-row">
                      <div>
                        <strong>
                          {m.display_name} {isMe ? '(You)' : ''}
                        </strong>
                        <span className="member-meta">
                          {m.is_host ? 'Host · ' : ''}
                          ID {m.member_id.slice(0, 10)}…
                        </span>
                      </div>
                      <div className="btn-group">
                        {!isMe && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => {
                              if (!roomRef.current) return;
                              const safety = JSON.parse(
                                roomRef.current.safety_number_with_json(m.member_id),
                              ) as SafetyNumber;
                              setSelectedPeerSafety({ name: m.display_name, safety });
                              setInspectorOpen(true);
                            }}
                          >
                            Verify
                          </button>
                        )}
                        {roomSnapshot.is_host && !isMe && !expiredOrEnded && (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            onClick={() => handleRemoveMember(m)}
                          >
                            Remove
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
              {!expiredOrEnded && (
                <form
                  className="rename-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    handleRenameSelf();
                  }}
                >
                  <input
                    type="text"
                    maxLength={48}
                    value={renameValue}
                    onChange={(e) => setRenameValue(e.target.value)}
                    placeholder={`Change your name (${localMember?.display_name ?? 'anonymous'})`}
                  />
                  <button type="submit" className="btn btn-sm" disabled={!renameValue.trim()}>
                    Update Name
                  </button>
                </form>
              )}
            </div>
          )}

          <div className="message-stream" role="log" aria-live="polite">
            {waitingAdmission && (
              <div className="sys-msg info">
                Waiting for the host to admit you and deliver fresh post-quantum room keys…
              </div>
            )}
            {messages.map((m) =>
              m.kind === 'sys' ? (
                <div key={m.id} className={`sys-msg ${m.level ?? 'info'}`}>
                  {m.text}
                </div>
              ) : (
                <article key={m.id} className={`msg-bubble ${m.kind}`}>
                  <div className="msg-head">
                    <span className="msg-author">{m.senderName ?? 'Participant'}</span>
                    <span className="msg-time">
                      {formatClock(m.ts)}
                      {m.kind === 'out' && m.delivered ? ' · Delivered' : ''}
                    </span>
                  </div>
                  {m.text && <p className="msg-text">{m.text}</p>}
                  {m.attachment && <SafeAttachmentCard attachment={m.attachment} />}
                </article>
              ),
            )}
            <div ref={messagesEndRef} />
          </div>

          <footer className="composer-bar">
            {pendingAttachment && (
              <div className="pending-file">
                <span>
                  <FileIcon size={13} /> {pendingAttachment.name} ({formatBytes(pendingAttachment.size)})
                </span>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setPendingAttachment(null)}
                  aria-label="Remove attachment"
                >
                  <CloseIcon size={13} />
                </button>
              </div>
            )}
            <form
              className="composer-form"
              onSubmit={(e) => {
                e.preventDefault();
                handleSendMessage();
              }}
            >
              <input
                ref={fileInputRef}
                type="file"
                className="sr-only"
                onChange={(e) => {
                  handleAttachFile(e.target.files?.[0]);
                  e.target.value = '';
                }}
              />
              <button
                type="button"
                className="icon-btn"
                disabled={expiredOrEnded || waitingAdmission}
                onClick={() => fileInputRef.current?.click()}
                title="Attach encrypted file (max 256 KiB)"
                aria-label="Attach encrypted file"
              >
                <PaperclipIcon size={16} />
              </button>
              <input
                type="text"
                className="composer-input"
                disabled={expiredOrEnded || waitingAdmission}
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                placeholder={
                  expiredOrEnded
                    ? 'Room has ended — keys wiped'
                    : waitingAdmission
                      ? 'Waiting for room admission…'
                      : 'Write an encrypted message…'
                }
              />
              <button
                type="submit"
                className="btn btn-primary"
                disabled={expiredOrEnded || waitingAdmission || (!draft.trim() && !pendingAttachment)}
              >
                <SendIcon size={14} /> Send
              </button>
            </form>
          </footer>
        </section>

        {inspectorOpen && (
          <SecurityDrawer
            protocolInfo={protocolInfo}
            room={roomSnapshot}
            roomSafetyFingerprint={roomSafetyFp}
            localFingerprint={localFp}
            transportKind={transportKind}
            relayUrl={relayUrl}
            attestation={attestation}
            attestationQuote={attestationQuote}
            pinnedRelay={pinnedRelay}
            wireTap={wireTap}
            lastLoraSim={lastLoraSim}
            loraSerialSupported={loraSerialSupported}
            loraSerialConnected={loraSerialConnected}
            selfTestResult={selfTestResult}
            selectedPeerSafety={selectedPeerSafety}
            sneakernetExport={sneakernetExport}
            sneakernetStatus={sneakernetStatus}
            onClose={() => setInspectorOpen(false)}
            onRekeyRoom={handleRekeyRoom}
            onRunSelfTest={() => setSelfTestResult(runWasmSelfTest())}
            onResetRelayPin={() => {
              pinnedRelayRef.current = null;
              setPinnedRelay(null);
            }}
            onSimulateLora={handleSimulateLora}
            onToggleLoraSerial={() => void handleToggleLoraSerial()}
            onDownloadSneakernet={() => {
              if (!sneakernetExport) return;
              const blob = new Blob([sneakernetExport], { type: 'application/json' });
              const url = URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.href = url;
              a.download = `cocoon-v4-${Date.now()}.cocoon`;
              a.click();
              window.setTimeout(() => URL.revokeObjectURL(url), 1000);
            }}
            onImportSneakernet={handleImportSneakernet}
            onClearWireTap={() => setWireTap([])}
          />
        )}
      </div>

      {inviteModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Share room invitation"
          onClick={() => setInviteModalOpen(false)}
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="panel-row">
              <h3>Invite to {roomSnapshot?.room_name}</h3>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setInviteModalOpen(false)}
                aria-label="Close invite dialog"
              >
                <CloseIcon size={15} />
              </button>
            </div>

            <p className="caption">
              The invite secret stays strictly in the URL fragment (<code>#room=…</code>) and is
              never sent to HTTP servers. New participants cannot read earlier messages.
            </p>

            <div className="qr-box">
              {qrDataUrl ? (
                <img src={qrDataUrl} alt="Scannable encrypted room invite QR code" />
              ) : (
                <span className="muted-text">Generating QR…</span>
              )}
              <span className="badge info">
                {activeInviteSingleUse ? 'SINGLE-USE INVITE' : 'ROOM INVITE'} · EXPIRES {countdown}
              </span>
            </div>

            <div className="btn-group">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void handleCopy('url', inviteUrl)}
              >
                {copiedFlag === 'url' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
                {copiedFlag === 'url' ? 'Copied Invite Link' : 'Copy Invite Link'}
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => void handleCopy('code', activeInviteToken)}
              >
                {copiedFlag === 'code' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
                Copy Short Code
              </button>
            </div>

            <div className="btn-group">
              <button
                type="button"
                className="btn"
                onClick={() => handleMintInvite(true)}
              >
                Generate Single-Use Link
              </button>
              <button type="button" className="btn" onClick={handleOpenPairedTab}>
                <ShareLinkIcon size={14} /> Open Paired 2nd Tab
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
