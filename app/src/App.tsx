import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import QRCode from 'qrcode';
import {
  AlertIcon,
  CheckIcon,
  CloseIcon,
  CocoonArchMark,
  CpuIcon,
  DownloadIcon,
  FileIcon,
  HashIcon,
  KeyIcon,
  LockIcon,
  PackageIcon,
  PaperclipIcon,
  PlusIcon,
  RadioIcon,
  Reticle,
  SearchIcon,
  SendIcon,
  ShareLinkIcon,
  ShieldCheckIcon,
  SlidersIcon,
} from './components/Icons';
import { InspectorDrawer } from './components/InspectorDrawer';
import { Modals, type ActiveModal } from './components/Modals';
import {
  createSignedBeacon,
  PUBLIC_MESH_CHANNEL,
  verifySignedBeacon,
  type SignedMeshBeacon,
} from './crypto/beacon';
import {
  decryptRatchetedMessage,
  encryptRatchetedMessage,
  type WireEnvelope,
} from './crypto/envelope';
import {
  createInviteDeepUri,
  createInviteUrl,
  decodeMessagePayload,
  encodeMessagePayload,
  exportSneakernetDrop,
  MAX_ATTACHMENT_BYTES,
  parseInviteInput,
  parseSneakernetDrop,
  type EncryptedAttachment,
  type ParsedInvite,
} from './crypto/invite';
import {
  acceptSignedHandshake,
  computeSafetyNumber,
  createSignedBundle,
  createSignedHandshake,
  destroyIdentity,
  formatIdentityFingerprint,
  fromBase64,
  generateIdentity,
  hashIdentityKey,
  isValidUserId,
  randomBytes,
  toBase64,
  toHex,
  utf8Decode,
  utf8Encode,
  verifySignedBundle,
  zeroize,
  type IdentityKeys,
  type SafetyNumber,
  type SignedHandshake,
  type SignedIdentityBundle,
} from './crypto/pqc';
import { RatchetSession, type RatchetSnapshot } from './crypto/ratchet';
import {
  createPinnedRelayRecord,
  type AttestationVerificationResult,
  type PinnedRelayRecord,
} from './crypto/tee';
import {
  clearVaultFromIndexedDb,
  createWebAuthnPrfVault,
  exportEncryptedVault,
  importEncryptedVault,
  isWebAuthnSupported,
  loadVaultFromIndexedDb,
  saveVaultToIndexedDb,
  unlockWebAuthnPrfVault,
  type CustodyMode,
  type EncryptedVault,
  type StoredLocalVault,
} from './crypto/vault';
import {
  isWebSerialSupported,
  LoraSerialBridge,
  simulateLoraHop,
  type LoraSimulationResult,
} from './mesh/lora';
import { MeshRouter, type MeshPacket, type TransportKind } from './mesh/router';
import { WebRtcPeerManager, type WebRtcPeerState } from './mesh/webrtc';
import {
  DEFAULT_WS_URL,
  LOCAL_MESH_URL,
  nextWireFrameId,
  RelayClient,
  type RelayConnectionState,
  type WireTapEvent,
} from './transport/ws';

type DeliveryState = 'QUEUED' | 'RELAYED' | 'P2P DIRECT' | 'MESH HOP' | 'LORA 230B' | 'RATCHETED';

interface ChatMessage {
  id: string;
  ts: number;
  kind: 'out' | 'in' | 'sys';
  level?: 'info' | 'error';
  from?: string;
  text: string;
  attachment?: EncryptedAttachment;
  epoch?: number;
  seq?: number;
  delivery?: DeliveryState;
}

interface ContactEntry {
  userId: string;
  bundle: SignedIdentityBundle;
  online: boolean;
  unread: number;
  transport: TransportKind;
  hopCount: number;
  lastPreview: string;
  lastTs: number;
  messages: ChatMessage[];
}

function randomHandle(): string {
  const adjectives = ['cobalt', 'chiral', 'kestrel', 'vector', 'solstice', 'prism', 'atlas'];
  const adj = adjectives[randomBytes(1)[0] % adjectives.length];
  return `${adj}-${toHex(randomBytes(2))}`;
}

function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

function isSafeImageMime(mime: string): boolean {
  return ['image/png', 'image/jpeg', 'image/webp', 'image/gif'].includes(mime.toLowerCase());
}

function transportBadgeText(t: TransportKind, hops: number): string {
  switch (t) {
    case 'webrtc-p2p':
      return 'P2P WEBRTC';
    case 'mesh-gossip':
      return `MESH ${Math.max(2, hops)}-HOP`;
    case 'lora-230b':
      return 'LORA 230B';
    case 'sneakernet':
      return 'SNEAKERNET';
    default:
      return 'RELAY TEE';
  }
}

export default function App() {
  // Check URL hash for a 1-click #invite=... link on initial load
  const initialInvite = useMemo<ParsedInvite | null>(() => {
    if (typeof window === 'undefined') return null;
    if (!window.location.hash.includes('invite=')) return null;
    try {
      return parseInviteInput(window.location.hash);
    } catch {
      return null;
    }
  }, []);

  // Onboarding vs Active Messenger
  const [onboarded, setOnboarded] = useState<boolean>(false);
  const [handleInput, setHandleInput] = useState<string>(() => randomHandle());
  const [wsUrl, setWsUrl] = useState<string>(() => initialInvite?.relayUrl ?? DEFAULT_WS_URL);
  const [showRelayConfig, setShowRelayConfig] = useState<boolean>(false);
  const [onboardingError, setOnboardingError] = useState<string | null>(null);
  const [storedLocalVault, setStoredLocalVault] = useState<StoredLocalVault | null>(null);
  const [unlockPassphrase, setUnlockPassphrase] = useState<string>('');
  const [unlockBusy, setUnlockBusy] = useState<boolean>(false);
  const [custodyMode, setCustodyMode] = useState<CustodyMode>('ram-only');

  // RAM-only cryptographic identity (ZERO raw secret keys in localStorage)
  const [identity, setIdentity] = useState<IdentityKeys>(() => generateIdentity(randomHandle()));

  // Connection & TEE Attestation state
  const [connState, setConnState] = useState<RelayConnectionState>('disconnected');
  const [connDetail, setConnDetail] = useState<string>('Disconnected');
  const [attestation, setAttestation] = useState<AttestationVerificationResult | null>(null);
  const [pinnedRelay, setPinnedRelay] = useState<PinnedRelayRecord | null>(null);
  const [onlinePeers, setOnlinePeers] = useState<string[]>([]);

  // Contacts, Active Chat & #public-mesh Broadcast Channel
  const [contacts, setContacts] = useState<Record<string, ContactEntry>>({});
  const [activeThread, setActiveThread] = useState<string>(PUBLIC_MESH_CHANNEL);
  const [contactSearch, setContactSearch] = useState<string>('');
  const [publicBeacons, setPublicBeacons] = useState<SignedMeshBeacon[]>([]);
  const [publicUnread, setPublicUnread] = useState<number>(0);

  // Per-contact PQC telemetry & WebRTC state
  const [ratchetSnapshots, setRatchetSnapshots] = useState<Record<string, RatchetSnapshot>>({});
  const [webrtcStates, setWebrtcStates] = useState<Record<string, WebRtcPeerState>>({});
  const [verifiedPeers, setVerifiedPeers] = useState<Record<string, string>>({});

  // Composer, Drag-and-Drop Attachments & Inspector Drawer (collapsed by default!)
  const [draftMessage, setDraftMessage] = useState<string>('');
  const [pendingAttachment, setPendingAttachment] = useState<EncryptedAttachment | null>(null);
  const [dragActive, setDragActive] = useState<boolean>(false);
  const [inspectorOpen, setInspectorOpen] = useState<boolean>(false);
  const [wireEvents, setWireEvents] = useState<WireTapEvent[]>([]);
  const [lastLoraSim, setLastLoraSim] = useState<LoraSimulationResult | null>(null);
  const [loraSerialConnected, setLoraSerialConnected] = useState<boolean>(false);
  const [meshStatsTick, setMeshStatsTick] = useState<number>(0);

  // Modals & transient UI state
  const [modal, setModal] = useState<ActiveModal>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [copiedFlag, setCopiedFlag] = useState<string | null>(null);
  const [addPeerIdInput, setAddPeerIdInput] = useState<string>('');
  const [addInviteText, setAddInviteText] = useState<string>('');
  const [addError, setAddError] = useState<string | null>(null);
  const [vaultPassphrase, setVaultPassphrase] = useState<string>('');
  const [vaultImportText, setVaultImportText] = useState<string>('');
  const [vaultStatus, setVaultStatus] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(null);
  const [vaultBusy, setVaultBusy] = useState<boolean>(false);
  const [sneakernetExportText, setSneakernetExportText] = useState<string>('');
  const [sneakernetImportText, setSneakernetImportText] = useState<string>('');
  const [sneakernetStatus, setSneakernetStatus] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(null);

  // Refs for fresh closures in async callbacks
  const relayRef = useRef<RelayClient>(new RelayClient());
  const sessionsRef = useRef<Map<string, RatchetSession>>(new Map());
  const identityRef = useRef<IdentityKeys>(identity);
  const contactsRef = useRef<Record<string, ContactEntry>>(contacts);
  const activeThreadRef = useRef<string>(activeThread);
  const pinnedRelayRef = useRef<PinnedRelayRecord | null>(pinnedRelay);
  const pendingAutoInviteRef = useRef<ParsedInvite | null>(initialInvite);
  const webrtcRef = useRef<WebRtcPeerManager | null>(null);
  const meshRouterRef = useRef<MeshRouter>(new MeshRouter(identity.userId));
  const loraBridgeRef = useRef<LoraSerialBridge>(new LoraSerialBridge());
  const streamEndRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  identityRef.current = identity;
  contactsRef.current = contacts;
  activeThreadRef.current = activeThread;
  pinnedRelayRef.current = pinnedRelay;

  const myBundle = useMemo(() => createSignedBundle(identity), [identity]);
  const myIdHash = useMemo(() => hashIdentityKey(identity.dsa.publicKey), [identity]);
  const myFingerprint = useMemo(
    () => formatIdentityFingerprint(identity.dsa.publicKey),
    [identity],
  );

  const inviteUrl = useMemo(() => {
    const base =
      typeof window !== 'undefined'
        ? `${window.location.origin}${window.location.pathname}`
        : 'http://localhost:5173/';
    return createInviteUrl(myBundle, base, wsUrl.trim());
  }, [myBundle, wsUrl]);

  const inviteDeepUri = useMemo(
    () => createInviteDeepUri(myBundle, wsUrl.trim()),
    [myBundle, wsUrl],
  );

  const activeContact =
    activeThread !== PUBLIC_MESH_CHANNEL ? contacts[activeThread] ?? null : null;

  const activeSafetyNumber: SafetyNumber | null = useMemo(() => {
    if (!activeContact) return null;
    try {
      return computeSafetyNumber(
        identity.dsa.publicKey,
        fromBase64(activeContact.bundle.dsaPubB64),
      );
    } catch {
      return null;
    }
  }, [identity, activeContact]);

  const isActiveSafetyVerified = Boolean(
    activeContact &&
      activeSafetyNumber &&
      verifiedPeers[activeContact.userId] === activeSafetyNumber.digestHex,
  );

  // Load any previously saved IndexedDB encrypted vault metadata (never auto-unlocks)
  useEffect(() => {
    void loadVaultFromIndexedDb()
      .then((rec) => {
        if (rec) setStoredLocalVault(rec);
      })
      .catch(() => undefined);
  }, []);

  // Auto-scroll active message thread
  useEffect(() => {
    streamEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [activeThread, activeContact?.messages.length, publicBeacons.length]);

  // Cleanup on unmount
  useEffect(() => {
    const relay = relayRef.current;
    const lora = loraBridgeRef.current;
    return () => {
      relay.disconnect();
      webrtcRef.current?.closeAll();
      void lora.disconnect();
      for (const s of sessionsRef.current.values()) s.destroy();
      sessionsRef.current.clear();
      destroyIdentity(identityRef.current);
    };
  }, []);

  // Generate QR data URL for Share Invite or Safety Number modal
  useEffect(() => {
    let cancelled = false;
    async function renderQr() {
      let payload = '';
      if (modal === 'share-invite') {
        // Compact URI fits cleanly in high-density QR code
        payload = `cocoon-v3://id/${identity.userId}/${myIdHash.slice(0, 48)}`;
      } else if (modal === 'safety-qr' && activeSafetyNumber) {
        payload = activeSafetyNumber.qrPayload;
      } else {
        setQrDataUrl('');
        return;
      }
      try {
        const url = await QRCode.toDataURL(payload, {
          width: 220,
          margin: 1,
          color: { dark: '#080B10', light: '#FFFFFF' },
        });
        if (!cancelled) setQrDataUrl(url);
      } catch {
        if (!cancelled) setQrDataUrl('');
      }
    }
    void renderQr();
    return () => {
      cancelled = true;
    };
  }, [modal, identity.userId, myIdHash, activeSafetyNumber]);

  const pushWireEvent = useCallback((ev: WireTapEvent) => {
    setWireEvents((prev) => [ev, ...prev].slice(0, 80));
  }, []);

  const appendContactMessage = useCallback(
    (peerId: string, msg: ChatMessage, opts?: { transport?: TransportKind; hopCount?: number }) => {
      setContacts((prev) => {
        const existing = prev[peerId];
        if (!existing) return prev;
        const isUnread = msg.kind === 'in' && activeThreadRef.current !== peerId;
        const preview =
          msg.kind === 'sys'
            ? existing.lastPreview
            : msg.attachment
              ? `[File] ${msg.attachment.name}`
              : msg.text.slice(0, 48);
        return {
          ...prev,
          [peerId]: {
            ...existing,
            unread: isUnread ? existing.unread + 1 : existing.unread,
            transport: opts?.transport ?? existing.transport,
            hopCount: opts?.hopCount ?? existing.hopCount,
            lastPreview: preview || existing.lastPreview,
            lastTs: msg.kind === 'sys' ? existing.lastTs : msg.ts,
            messages: [...existing.messages, msg],
          },
        };
      });
    },
    [],
  );

  const upsertContact = useCallback(
    (bundle: SignedIdentityBundle, online = false, initialTransport: TransportKind = 'relay-tee') => {
      setContacts((prev) => {
        const existing = prev[bundle.userId];
        if (existing) {
          return {
            ...prev,
            [bundle.userId]: {
              ...existing,
              bundle,
              online: online || existing.online,
            },
          };
        }
        return {
          ...prev,
          [bundle.userId]: {
            userId: bundle.userId,
            bundle,
            online,
            unread: 0,
            transport: initialTransport,
            hopCount: initialTransport === 'webrtc-p2p' ? 0 : 1,
            lastPreview: 'ML-DSA-87 verified contact',
            lastTs: Date.now(),
            messages: [],
          },
        };
      });
    },
    [],
  );

  const handleIncomingHandshake = useCallback(
    (
      from: string,
      handshake: SignedHandshake,
      source: 'relay' | 'p2p' | 'mesh' | 'sneakernet',
      queued = false,
      hopCount = 1,
    ) => {
      const currentIdentity = identityRef.current;
      const existingContact = contactsRef.current[from];
      const pinnedKey = existingContact?.bundle.dsaPubB64;

      try {
        const { rootSecret, peerBundle } = acceptSignedHandshake(
          currentIdentity,
          handshake,
          pinnedKey,
        );
        try {
          upsertContact(
            peerBundle,
            source === 'relay' || source === 'p2p',
            source === 'p2p'
              ? 'webrtc-p2p'
              : source === 'mesh'
                ? 'mesh-gossip'
                : source === 'sneakernet'
                  ? 'sneakernet'
                  : 'relay-tee',
          );

          const existingSession = sessionsRef.current.get(from);
          if (existingSession) {
            if (handshake.epoch <= existingSession.getEpoch()) {
              appendContactMessage(from, {
                id: `sys-${Date.now()}-${Math.random()}`,
                ts: Date.now(),
                kind: 'sys',
                level: 'error',
                text: `Rejected stale handshake epoch ${handshake.epoch} (current E${existingSession.getEpoch()})`,
              });
              return;
            }
            existingSession.rekey(rootSecret, handshake.epoch);
            setRatchetSnapshots((prev) => ({
              ...prev,
              [from]: existingSession.getSnapshot(),
            }));
            appendContactMessage(from, {
              id: `sys-${Date.now()}-${Math.random()}`,
              ts: Date.now(),
              kind: 'sys',
              text: `Rekeyed session to Epoch ${handshake.epoch} (X25519 + ML-KEM-1024, ML-DSA-87 verified)`,
            });
          } else {
            const nextSession = new RatchetSession(
              rootSecret,
              currentIdentity.userId,
              from,
              handshake.epoch,
            );
            sessionsRef.current.set(from, nextSession);
            setRatchetSnapshots((prev) => ({
              ...prev,
              [from]: nextSession.getSnapshot(),
            }));
            appendContactMessage(
              from,
              {
                id: `sys-${Date.now()}-${Math.random()}`,
                ts: Date.now(),
                kind: 'sys',
                text: `Encrypted session ready (Epoch ${handshake.epoch} · X25519+ML-KEM-1024 · ${
                  queued ? 'Offline Mailbox' : source.toUpperCase()
                })`,
              },
              {
                transport:
                  source === 'p2p'
                    ? 'webrtc-p2p'
                    : source === 'mesh'
                      ? 'mesh-gossip'
                      : source === 'sneakernet'
                        ? 'sneakernet'
                        : 'relay-tee',
                hopCount,
              },
            );
          }

          // Opportunistically negotiate direct P2P WebRTC DataChannel after handshake
          if (source === 'relay' && relayRef.current.getState() === 'connected') {
            void webrtcRef.current?.connectPeer(from);
          }
        } finally {
          zeroize(rootSecret);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Handshake verification failed';
        appendContactMessage(from, {
          id: `sys-${Date.now()}-${Math.random()}`,
          ts: Date.now(),
          kind: 'sys',
          level: 'error',
          text: `Security alert: ${msg}`,
        });
      }
    },
    [upsertContact, appendContactMessage],
  );

  const handleIncomingEnvelope = useCallback(
    (
      from: string,
      envelope: WireEnvelope,
      source: 'relay' | 'p2p' | 'mesh' | 'lora' | 'sneakernet',
      queued = false,
      hopCount = 1,
    ) => {
      const session = sessionsRef.current.get(from);
      const contact = contactsRef.current[from];
      if (!session || !contact) {
        return;
      }
      try {
        const expectedHash = hashIdentityKey(fromBase64(contact.bundle.dsaPubB64));
        const plaintextBytes = decryptRatchetedMessage(session, envelope, expectedHash);
        const decoded = decodeMessagePayload(plaintextBytes);
        setRatchetSnapshots((prev) => ({ ...prev, [from]: session.getSnapshot() }));

        const delivery: DeliveryState =
          source === 'p2p'
            ? 'P2P DIRECT'
            : source === 'lora'
              ? 'LORA 230B'
              : source === 'mesh'
                ? 'MESH HOP'
                : queued
                  ? 'RATCHETED'
                  : 'RELAYED';

        const transport: TransportKind =
          source === 'p2p'
            ? 'webrtc-p2p'
            : source === 'lora'
              ? 'lora-230b'
              : source === 'mesh'
                ? 'mesh-gossip'
                : source === 'sneakernet'
                  ? 'sneakernet'
                  : 'relay-tee';

        appendContactMessage(
          from,
          {
            id: `in-${Date.now()}-${envelope.epoch}-${envelope.seq}`,
            ts: Date.now(),
            kind: 'in',
            from,
            text: decoded.text,
            attachment: decoded.attachment,
            epoch: envelope.epoch,
            seq: envelope.seq,
            delivery,
          },
          { transport, hopCount },
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Decryption failed';
        appendContactMessage(from, {
          id: `sys-${Date.now()}-${Math.random()}`,
          ts: Date.now(),
          kind: 'sys',
          level: 'error',
          text: `Rejected tampered/replay frame: ${msg}`,
        });
      }
    },
    [appendContactMessage],
  );

  const handleIncomingMeshPacket = useCallback(
    (packet: MeshPacket, fromLinkId: string) => {
      const result = meshRouterRef.current.ingestPacket(packet, fromLinkId);
      setMeshStatsTick((t) => t + 1);

      if (result.delivered && result.payloadBytes) {
        try {
          const parsed = JSON.parse(utf8Decode(result.payloadBytes)) as
            | { t: 'handshake'; from: string; handshake: SignedHandshake }
            | { t: 'msg'; from: string; envelope: WireEnvelope };
          if (parsed.t === 'handshake') {
            handleIncomingHandshake(parsed.from, parsed.handshake, 'mesh', false, packet.hopCount);
          } else if (parsed.t === 'msg') {
            handleIncomingEnvelope(parsed.from, parsed.envelope, 'mesh', false, packet.hopCount);
          }
        } catch {
          // Opaque payload could not be parsed by recipient
        }
      } else if (result.forwarded) {
        pushWireEvent({
          id: nextWireFrameId(),
          ts: Date.now(),
          direction: 'tx',
          transport: 'mesh',
          type: 'mesh-fwd',
          bytes: packet.payloadB64.length,
          summary: `Forwarded sealed mesh packet ${packet.packetId.slice(0, 8)} (hop ${result.forwarded.hopCount}, ttl ${result.forwarded.ttl})`,
          payload: result.forwarded,
        });
      }
    },
    [handleIncomingHandshake, handleIncomingEnvelope, pushWireEvent],
  );

  const initiateHandshakeWithContact = useCallback(
    (bundle: SignedIdentityBundle, forceRekey = false) => {
      const currentIdentity = identityRef.current;
      const existingSession = sessionsRef.current.get(bundle.userId);
      if (existingSession && !forceRekey) {
        return;
      }
      const nextEpoch = existingSession ? existingSession.getEpoch() + 1 : 1;
      const { handshake, rootSecret } = createSignedHandshake(currentIdentity, bundle, nextEpoch);

      try {
        if (existingSession) {
          existingSession.rekey(rootSecret, nextEpoch);
          setRatchetSnapshots((prev) => ({
            ...prev,
            [bundle.userId]: existingSession.getSnapshot(),
          }));
        } else {
          const session = new RatchetSession(
            rootSecret,
            currentIdentity.userId,
            bundle.userId,
            nextEpoch,
          );
          sessionsRef.current.set(bundle.userId, session);
          setRatchetSnapshots((prev) => ({
            ...prev,
            [bundle.userId]: session.getSnapshot(),
          }));
        }

        // Save sneakernet drop snapshot in case user wants offline export
        setSneakernetExportText(
          exportSneakernetDrop({ format: 'cocoon-drop-v3', kind: 'handshake', handshake }),
        );

        // Prefer direct P2P WebRTC DataChannel, else Relay TEE (which also queues in offline mailbox!)
        const sentP2p = webrtcRef.current?.send(bundle.userId, {
          t: 'handshake',
          from: currentIdentity.userId,
          handshake,
        });
        if (sentP2p) {
          pushWireEvent({
            id: nextWireFrameId(),
            ts: Date.now(),
            direction: 'tx',
            transport: 'p2p',
            type: 'handshake',
            bytes: JSON.stringify(handshake).length,
            summary: `Direct P2P hybrid X25519+ML-KEM-1024 handshake (Epoch ${nextEpoch})`,
            payload: handshake,
          });
          appendContactMessage(
            bundle.userId,
            {
              id: `sys-${Date.now()}-${Math.random()}`,
              ts: Date.now(),
              kind: 'sys',
              text: `${existingSession ? 'Rekeyed' : 'Started'} Epoch ${nextEpoch} over Direct P2P WebRTC`,
            },
            { transport: 'webrtc-p2p', hopCount: 0 },
          );
        } else if (relayRef.current.sendHandshake(bundle.userId, handshake)) {
          appendContactMessage(bundle.userId, {
            id: `sys-${Date.now()}-${Math.random()}`,
            ts: Date.now(),
            kind: 'sys',
            text: `${existingSession ? 'Rekeyed' : 'Started'} Epoch ${nextEpoch} (X25519 + ML-KEM-1024, ML-DSA-87 signed)`,
          });
          void webrtcRef.current?.connectPeer(bundle.userId);
        } else {
          appendContactMessage(bundle.userId, {
            id: `sys-${Date.now()}-${Math.random()}`,
            ts: Date.now(),
            kind: 'sys',
            text: `Prepared offline Epoch ${nextEpoch} handshake — open Sneakernet Drop to export .cocoon`,
          });
        }
      } finally {
        zeroize(rootSecret);
      }
    },
    [appendContactMessage, pushWireEvent],
  );

  // Initialize WebRTC P2P Manager & Mesh Router whenever identity changes
  useEffect(() => {
    const router = new MeshRouter(identity.userId);
    router.registerLink('relay-tee', (pkt) => {
      relayRef.current.sendMeshPacket(pkt);
    });
    meshRouterRef.current = router;

    const rtc = new WebRtcPeerManager(identity.userId, {
      onSignalOut: (peerId, signal) => {
        relayRef.current.sendSignal(peerId, signal);
      },
      onPeerStateChange: (peerId, state) => {
        setWebrtcStates((prev) => ({ ...prev, [peerId]: state }));
        if (state === 'connected') {
          router.registerLink(`p2p:${peerId}`, (pkt) => {
            rtc.send(peerId, { t: 'mesh', packet: pkt });
          });
          setContacts((prev) => {
            const c = prev[peerId];
            if (!c) return prev;
            return {
              ...prev,
              [peerId]: { ...c, transport: 'webrtc-p2p', hopCount: 0, online: true },
            };
          });
        } else {
          router.unregisterLink(`p2p:${peerId}`);
          setContacts((prev) => {
            const c = prev[peerId];
            if (!c || c.transport !== 'webrtc-p2p') return prev;
            return {
              ...prev,
              [peerId]: { ...c, transport: 'relay-tee', hopCount: 1 },
            };
          });
        }
      },
      onDataMessage: (peerId, rawJson) => {
        try {
          const frame = JSON.parse(rawJson) as Record<string, unknown>;
          pushWireEvent({
            id: nextWireFrameId(),
            ts: Date.now(),
            direction: 'rx',
            transport: 'p2p',
            type: String(frame.t ?? 'p2p'),
            bytes: rawJson.length,
            summary: `Direct P2P WebRTC ${String(frame.t ?? 'frame')} from ${peerId}`,
            payload: frame,
          });
          if (frame.t === 'handshake' && frame.handshake) {
            handleIncomingHandshake(peerId, frame.handshake as SignedHandshake, 'p2p', false, 0);
          } else if (frame.t === 'msg' && frame.envelope) {
            handleIncomingEnvelope(peerId, frame.envelope as WireEnvelope, 'p2p', false, 0);
          } else if (frame.t === 'mesh' && frame.packet) {
            handleIncomingMeshPacket(frame.packet as MeshPacket, `p2p:${peerId}`);
          }
        } catch {
          // ignore malformed peer frame
        }
      },
    });
    webrtcRef.current = rtc;
    return () => {
      rtc.closeAll();
    };
  }, [identity.userId, handleIncomingHandshake, handleIncomingEnvelope, handleIncomingMeshPacket, pushWireEvent]);

  const connectToRelay = useCallback(
    (activeId: IdentityKeys, targetUrl: string, overridePin?: PinnedRelayRecord | null) => {
      const bundle = createSignedBundle(activeId);
      const pinToUse =
        overridePin !== undefined
          ? overridePin
          : pinnedRelayRef.current && pinnedRelayRef.current.relayUrl === targetUrl
            ? pinnedRelayRef.current
            : null;

      relayRef.current.connect(targetUrl, activeId, bundle, {
        pinnedRelay: pinToUse,
        onStateChange: (state, detail) => {
          setConnState(state);
          if (detail) setConnDetail(detail);
        },
        onAttestation: (result) => {
          setAttestation(result);
          if (result.valid && result.quote && !pinToUse) {
            const newPin = createPinnedRelayRecord(targetUrl, result.quote);
            pinnedRelayRef.current = newPin;
            setPinnedRelay(newPin);
          }
          if (result.pinMismatch) {
            setModal('tee-inspector');
          }
        },
        onAuthenticated: (_uid, _onlineCount, queuedDelivered) => {
          // If user arrived via a 1-click #invite=... link, add contact & initiate hybrid handshake automatically!
          const pending = pendingAutoInviteRef.current;
          if (pending && pending.bundle.userId !== activeId.userId) {
            pendingAutoInviteRef.current = null;
            upsertContact(pending.bundle, false, 'relay-tee');
            setActiveThread(pending.bundle.userId);
            initiateHandshakeWithContact(pending.bundle, false);
            // Clear URL hash cleanly so reload doesn't re-trigger
            if (typeof window !== 'undefined' && window.location.hash.includes('invite=')) {
              window.history.replaceState(null, '', window.location.pathname + window.location.search);
            }
          }
          if (queuedDelivered > 0) {
            setConnDetail(`Connected · Flushed ${queuedDelivered} offline mailbox frame(s)`);
          }
        },
        onPeers: (peers) => {
          setOnlinePeers(peers);
          setContacts((prev) => {
            const next = { ...prev };
            let changed = false;
            for (const uid of Object.keys(next)) {
              const isOnline = peers.includes(uid);
              if (next[uid].online !== isOnline) {
                next[uid] = { ...next[uid], online: isOnline };
                changed = true;
              }
            }
            return changed ? next : prev;
          });
        },
        onBundle: (uid, online, bundleData) => {
          if (!verifySignedBundle(bundleData, uid)) {
            setAddError(`SECURITY ALERT: Relay returned forged ML-DSA-87 bundle for "${uid}"`);
            return;
          }
          upsertContact(bundleData, online, 'relay-tee');
          setActiveThread(uid);
          setAddError(null);
          setAddPeerIdInput('');
          setModal(null);
          initiateHandshakeWithContact(bundleData, false);
        },
        onHandshake: (from, hs, queued) => handleIncomingHandshake(from, hs, 'relay', queued, 1),
        onEnvelope: (from, env, queued) => handleIncomingEnvelope(from, env, 'relay', queued, 1),
        onQueued: (to, frameType, queuedCount) => {
          if (frameType === 'msg') {
            setContacts((prev) => {
              const c = prev[to];
              if (!c || c.messages.length === 0) return prev;
              const msgs = [...c.messages];
              for (let i = msgs.length - 1; i >= 0; i--) {
                if (msgs[i].kind === 'out') {
                  msgs[i] = { ...msgs[i], delivery: 'QUEUED' };
                  break;
                }
              }
              return { ...prev, [to]: { ...c, messages: msgs } };
            });
          } else {
            appendContactMessage(to, {
              id: `sys-${Date.now()}-${Math.random()}`,
              ts: Date.now(),
              kind: 'sys',
              text: `Recipient offline — handshake queued in zero-knowledge mailbox (${queuedCount} waiting)`,
            });
          }
        },
        onSignal: (from, sig) => {
          void webrtcRef.current?.handleSignal(from, sig);
        },
        onMeshPacket: (pkt) => handleIncomingMeshPacket(pkt, 'relay-tee'),
        onBeacon: (beacon) => {
          if (!verifySignedBeacon(beacon)) return;
          setPublicBeacons((prev) => {
            if (prev.some((b) => b.id === beacon.id)) return prev;
            return [...prev, beacon].slice(-80);
          });
          if (activeThreadRef.current !== PUBLIC_MESH_CHANNEL && beacon.from !== activeId.userId) {
            setPublicUnread((n) => n + 1);
          }
        },
        onBeacons: (beacons) => {
          const verified = beacons.filter((b) => verifySignedBeacon(b));
          setPublicBeacons(verified);
        },
        onError: (code, error) => {
          if (code === 'not_found') {
            setAddError(error);
          } else {
            setConnDetail(`Relay [${code}]: ${error}`);
          }
        },
        onWireFrame: pushWireEvent,
      });
    },
    [
      upsertContact,
      initiateHandshakeWithContact,
      handleIncomingHandshake,
      handleIncomingEnvelope,
      handleIncomingMeshPacket,
      appendContactMessage,
      pushWireEvent,
    ],
  );

  // Gentle peer presence polling while connected (every 12s)
  useEffect(() => {
    if (connState !== 'connected') return;
    const timer = setInterval(() => {
      relayRef.current.listPeers();
    }, 12_000);
    return () => clearInterval(timer);
  }, [connState]);

  // 1-Click Onboarding: Create Identity & Enter Messenger
  const enterWithUrl = useCallback(
    (targetUrl: string) => {
      const clean = handleInput.trim();
      if (!isValidUserId(clean)) {
        setOnboardingError('Handle must be 1-48 chars using letters, numbers, ".", "_", or "-"');
        return;
      }
      setOnboardingError(null);
      const old = identityRef.current;
      const fresh = generateIdentity(clean);
      destroyIdentity(old);
      identityRef.current = fresh;
      setIdentity(fresh);
      setWsUrl(targetUrl);
      setCustodyMode('ram-only');
      setOnboarded(true);
      connectToRelay(fresh, targetUrl);
    },
    [handleInput, connectToRelay],
  );

  const handleEnterMessenger = useCallback(() => {
    enterWithUrl(wsUrl.trim());
  }, [enterWithUrl, wsUrl]);

  const handleEnterLocalMeshDemo = useCallback(() => {
    enterWithUrl(LOCAL_MESH_URL);
  }, [enterWithUrl]);

  const handleSwitchToLocalMesh = useCallback(() => {
    setWsUrl(LOCAL_MESH_URL);
    connectToRelay(identityRef.current, LOCAL_MESH_URL);
  }, [connectToRelay]);

  const handleOpenPairedTab = useCallback(() => {
    const base = typeof window !== 'undefined' ? window.location.href : 'http://localhost:8787';
    const url = createInviteUrl(createSignedBundle(identityRef.current), base, wsUrl.trim());
    window.open(url, '_blank', 'noopener');
  }, [wsUrl]);

  const handleUnlockLocalVaultOnStart = useCallback(async () => {
    if (!storedLocalVault) return;
    setUnlockBusy(true);
    setOnboardingError(null);
    try {
      let restored: IdentityKeys;
      if (storedLocalVault.kind === 'passkey-prf') {
        restored = await unlockWebAuthnPrfVault(storedLocalVault.vault);
        setCustodyMode('idb-passkey-prf');
      } else {
        restored = await importEncryptedVault(storedLocalVault.vault, unlockPassphrase);
        setCustodyMode('idb-passphrase');
      }
      const old = identityRef.current;
      destroyIdentity(old);
      identityRef.current = restored;
      setIdentity(restored);
      setHandleInput(restored.userId);
      setUnlockPassphrase('');
      setOnboarded(true);
      connectToRelay(restored, wsUrl.trim());
    } catch (err) {
      setOnboardingError(err instanceof Error ? err.message : 'Failed to unlock local vault');
    } finally {
      setUnlockBusy(false);
    }
  }, [storedLocalVault, unlockPassphrase, wsUrl, connectToRelay]);

  const handleSelectThread = useCallback((threadId: string) => {
    setActiveThread(threadId);
    if (threadId === PUBLIC_MESH_CHANNEL) {
      setPublicUnread(0);
    } else {
      setContacts((prev) => {
        const c = prev[threadId];
        if (!c || c.unread === 0) return prev;
        return { ...prev, [threadId]: { ...c, unread: 0 } };
      });
    }
  }, []);

  const handleImportInviteModal = useCallback(() => {
    try {
      const parsed = parseInviteInput(addInviteText);
      if (parsed.bundle.userId === identityRef.current.userId) {
        setAddError('That invite belongs to your own identity');
        return;
      }
      upsertContact(parsed.bundle, onlinePeers.includes(parsed.bundle.userId), 'relay-tee');
      setActiveThread(parsed.bundle.userId);
      setAddInviteText('');
      setAddError(null);
      setModal(null);
      initiateHandshakeWithContact(parsed.bundle, false);
    } catch (err) {
      setAddError(err instanceof Error ? err.message : 'Invalid invite link');
    }
  }, [addInviteText, onlinePeers, upsertContact, initiateHandshakeWithContact]);

  const handleLookupRelayPeerModal = useCallback(() => {
    const uid = addPeerIdInput.trim();
    if (!isValidUserId(uid)) {
      setAddError('Invalid peer handle');
      return;
    }
    if (uid === identityRef.current.userId) {
      setAddError('Cannot add yourself as a contact');
      return;
    }
    setAddError(null);
    if (!relayRef.current.lookupPeer(uid)) {
      setAddError('Connect to relay first, or paste an invite link');
    }
  }, [addPeerIdInput]);

  const handleAttachFile = useCallback((file: File | null | undefined) => {
    if (!file) return;
    if (file.size > MAX_ATTACHMENT_BYTES) {
      setConnDetail(`Attachment exceeds ${formatBytes(MAX_ATTACHMENT_BYTES)} limit`);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        setPendingAttachment({
          name: file.name,
          mime: file.type || 'application/octet-stream',
          size: file.size,
          dataB64: toBase64(new Uint8Array(reader.result)),
        });
      }
    };
    reader.readAsArrayBuffer(file);
  }, []);

  const handleSendMessage = useCallback(() => {
    const text = draftMessage.trim();
    if (!text && !pendingAttachment) return;

    // Case 1: #public-mesh ML-DSA-87 signed broadcast channel
    if (activeThread === PUBLIC_MESH_CHANNEL) {
      if (!text) return;
      try {
        const beacon = createSignedBeacon(identityRef.current, text);
        const sent = relayRef.current.sendBeacon(beacon);
        if (!sent) {
          // Local echo even if relay offline
          setPublicBeacons((prev) => [...prev, beacon].slice(-80));
        }
        setDraftMessage('');
      } catch (err) {
        setConnDetail(err instanceof Error ? err.message : 'Beacon signing failed');
      }
      return;
    }

    // Case 2: Direct E2EE Ratcheted Chat
    const contact = contactsRef.current[activeThread];
    if (!contact) return;

    let session = sessionsRef.current.get(activeThread);
    if (!session) {
      initiateHandshakeWithContact(contact.bundle, false);
      session = sessionsRef.current.get(activeThread);
    }
    if (!session) return;

    try {
      const payloadBytes = encodeMessagePayload(text, pendingAttachment ?? undefined);
      const envelope = encryptRatchetedMessage(session, payloadBytes, myIdHash);
      setRatchetSnapshots((prev) => ({ ...prev, [activeThread]: session!.getSnapshot() }));

      // Save latest outbound encrypted packet for Sneakernet .cocoon export
      setSneakernetExportText(
        exportSneakernetDrop({ format: 'cocoon-drop-v3', kind: 'envelope', envelope }),
      );

      let delivery: DeliveryState = 'QUEUED';
      let transport: TransportKind = contact.transport;

      // 1. Try direct P2P WebRTC DataChannel first (zero relay hop, no VPN!)
      const sentP2p = webrtcRef.current?.send(activeThread, {
        t: 'msg',
        from: identityRef.current.userId,
        envelope,
      });

      if (sentP2p) {
        delivery = 'P2P DIRECT';
        transport = 'webrtc-p2p';
        pushWireEvent({
          id: nextWireFrameId(),
          ts: Date.now(),
          direction: 'tx',
          transport: 'p2p',
          type: 'msg',
          bytes: JSON.stringify(envelope).length,
          summary: `Direct P2P XChaCha20-Poly1305 (E${envelope.epoch} #${envelope.seq})`,
          payload: envelope,
        });
      } else if (loraBridgeRef.current.isConnected()) {
        // 2. Or connected USB LoRa TNC radio bridge
        const packet = meshRouterRef.current.createPacket(
          activeThread,
          'envelope',
          utf8Encode(JSON.stringify({ t: 'msg', from: identityRef.current.userId, envelope })),
        );
        void loraBridgeRef.current.sendPayload(utf8Encode(JSON.stringify(packet)));
        delivery = 'LORA 230B';
        transport = 'lora-230b';
      } else if (relayRef.current.sendEnvelope(activeThread, envelope)) {
        // 3. Fallback seamlessly to Zero-Knowledge Relay (auto-queues if offline)
        delivery = contact.online ? 'RELAYED' : 'QUEUED';
        transport = 'relay-tee';
      } else {
        delivery = 'QUEUED';
        transport = 'sneakernet';
      }

      appendContactMessage(
        activeThread,
        {
          id: `out-${Date.now()}-${envelope.epoch}-${envelope.seq}`,
          ts: Date.now(),
          kind: 'out',
          from: identityRef.current.userId,
          text,
          attachment: pendingAttachment ?? undefined,
          epoch: envelope.epoch,
          seq: envelope.seq,
          delivery,
        },
        { transport },
      );
      setDraftMessage('');
      setPendingAttachment(null);
    } catch (err) {
      appendContactMessage(activeThread, {
        id: `sys-${Date.now()}-${Math.random()}`,
        ts: Date.now(),
        kind: 'sys',
        level: 'error',
        text: `Encryption error: ${err instanceof Error ? err.message : 'failed'}`,
      });
    }
  }, [
    draftMessage,
    pendingAttachment,
    activeThread,
    myIdHash,
    initiateHandshakeWithContact,
    appendContactMessage,
    pushWireEvent,
  ]);

  const handleSimulateLoraHop = useCallback(() => {
    const samplePayload = activeContact
      ? utf8Encode(
          JSON.stringify(
            meshRouterRef.current.createPacket(
              activeContact.userId,
              'handshake',
              utf8Encode(JSON.stringify(myBundle)),
              { includeRouteTrace: true },
            ),
          ),
        )
      : utf8Encode(JSON.stringify(myBundle));

    const sim = simulateLoraHop(samplePayload, { shuffle: true, injectCorruptCopy: true });
    setLastLoraSim(sim);
    setMeshStatsTick((t) => t + 1);
    pushWireEvent({
      id: nextWireFrameId(),
      ts: Date.now(),
      direction: 'tx',
      transport: 'lora',
      type: 'lora-230b',
      bytes: sim.totalBytes,
      summary: `LoRa 230B MTU sim: ${sim.chunkCount} chunks (max ${sim.maxChunkBytes}B, ${sim.corruptedFramesDropped} bad CRC dropped)`,
      payload: {
        totalBytes: sim.totalBytes,
        chunkCount: sim.chunkCount,
        maxChunkBytes: sim.maxChunkBytes,
        crcChecksPassed: sim.crcChecksPassed,
        corruptedFramesDropped: sim.corruptedFramesDropped,
        airtimeEstimateMs: sim.airtimeEstimateMs,
      },
    });
    if (activeContact) {
      setContacts((prev) => {
        const c = prev[activeContact.userId];
        if (!c) return prev;
        return {
          ...prev,
          [activeContact.userId]: { ...c, transport: 'lora-230b', hopCount: 1 },
        };
      });
    }
  }, [activeContact, myBundle, pushWireEvent]);

  const handleToggleLoraSerial = useCallback(async () => {
    if (loraBridgeRef.current.isConnected()) {
      await loraBridgeRef.current.disconnect();
      setLoraSerialConnected(false);
      return;
    }
    try {
      await loraBridgeRef.current.connect(
        (payload, chunks) => {
          pushWireEvent({
            id: nextWireFrameId(),
            ts: Date.now(),
            direction: 'rx',
            transport: 'lora',
            type: 'lora-rx',
            bytes: payload.length,
            summary: `Reassembled ${payload.length}B from ${chunks} LoRa 230B serial chunks`,
            payload: { bytes: payload.length, chunks },
          });
          try {
            const packet = JSON.parse(utf8Decode(payload)) as MeshPacket;
            handleIncomingMeshPacket(packet, 'lora-serial');
          } catch {
            // ignore non-mesh serial payload
          }
        },
        (err) => setConnDetail(`LoRa serial: ${err}`),
      );
      setLoraSerialConnected(true);
    } catch (err) {
      setConnDetail(err instanceof Error ? err.message : 'USB LoRa Serial connection cancelled');
    }
  }, [handleIncomingMeshPacket, pushWireEvent]);

  const handleCopy = useCallback(async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedFlag(label);
      setTimeout(() => setCopiedFlag((curr) => (curr === label ? null : curr)), 1800);
    } catch {
      setConnDetail('Clipboard write blocked by browser');
    }
  }, []);

  const handleResetRelayPin = useCallback(() => {
    pinnedRelayRef.current = null;
    setPinnedRelay(null);
    setModal(null);
    connectToRelay(identityRef.current, wsUrl.trim(), null);
  }, [wsUrl, connectToRelay]);

  // Vault / Custody handlers
  const handleSaveLocalPassphraseVault = useCallback(async () => {
    setVaultBusy(true);
    setVaultStatus(null);
    try {
      const vault = await exportEncryptedVault(identityRef.current, vaultPassphrase);
      const record: StoredLocalVault = {
        kind: 'passphrase',
        savedAt: Date.now(),
        userIdHint: identityRef.current.userId,
        vault,
      };
      await saveVaultToIndexedDb(record);
      setStoredLocalVault(record);
      setCustodyMode('idb-passphrase');
      setVaultPassphrase('');
      setVaultStatus({
        kind: 'ok',
        msg: 'Encrypted vault saved to IndexedDB (PBKDF2-SHA-384 200k + AES-256-GCM). Zero raw keys in localStorage.',
      });
    } catch (err) {
      setVaultStatus({ kind: 'err', msg: err instanceof Error ? err.message : 'Failed to save vault' });
    } finally {
      setVaultBusy(false);
    }
  }, [vaultPassphrase]);

  const handleSaveLocalPasskeyVault = useCallback(async () => {
    setVaultBusy(true);
    setVaultStatus(null);
    try {
      const prfVault = await createWebAuthnPrfVault(identityRef.current);
      const record: StoredLocalVault = {
        kind: 'passkey-prf',
        savedAt: Date.now(),
        userIdHint: identityRef.current.userId,
        vault: prfVault,
      };
      await saveVaultToIndexedDb(record);
      setStoredLocalVault(record);
      setCustodyMode('idb-passkey-prf');
      setVaultStatus({
        kind: 'ok',
        msg: 'Hardware-bound WebAuthn Passkey PRF vault saved to IndexedDB.',
      });
    } catch (err) {
      setVaultStatus({ kind: 'err', msg: err instanceof Error ? err.message : 'Passkey PRF failed' });
    } finally {
      setVaultBusy(false);
    }
  }, []);

  const handleClearLocalVault = useCallback(async () => {
    setVaultBusy(true);
    try {
      await clearVaultFromIndexedDb();
      setStoredLocalVault(null);
      setCustodyMode('ram-only');
      setVaultStatus({ kind: 'ok', msg: 'IndexedDB encrypted vault wiped. Returned to RAM-Only mode.' });
    } finally {
      setVaultBusy(false);
    }
  }, []);

  const handleExportVaultFile = useCallback(async () => {
    setVaultBusy(true);
    setVaultStatus(null);
    try {
      const vault = await exportEncryptedVault(identityRef.current, vaultPassphrase);
      const blob = new Blob([JSON.stringify(vault, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${identityRef.current.userId}.cocoon-v2.vault.json`;
      a.click();
      URL.revokeObjectURL(url);
      setVaultPassphrase('');
      setVaultStatus({ kind: 'ok', msg: 'Encrypted .vault.json exported (PBKDF2-SHA-384 + AES-256-GCM).' });
    } catch (err) {
      setVaultStatus({ kind: 'err', msg: err instanceof Error ? err.message : 'Export failed' });
    } finally {
      setVaultBusy(false);
    }
  }, [vaultPassphrase]);

  const handleImportVaultFile = useCallback(async () => {
    setVaultBusy(true);
    setVaultStatus(null);
    try {
      const parsed = JSON.parse(vaultImportText) as EncryptedVault;
      const restored = await importEncryptedVault(parsed, vaultPassphrase);
      relayRef.current.disconnect();
      for (const s of sessionsRef.current.values()) s.destroy();
      sessionsRef.current.clear();
      setRatchetSnapshots({});
      destroyIdentity(identityRef.current);
      identityRef.current = restored;
      setIdentity(restored);
      setVaultPassphrase('');
      setVaultImportText('');
      setModal(null);
      connectToRelay(restored, wsUrl.trim());
    } catch (err) {
      setVaultStatus({ kind: 'err', msg: err instanceof Error ? err.message : 'Import failed' });
    } finally {
      setVaultBusy(false);
    }
  }, [vaultImportText, vaultPassphrase, wsUrl, connectToRelay]);

  const handleImportSneakernetDrop = useCallback(() => {
    setSneakernetStatus(null);
    try {
      const drop = parseSneakernetDrop(sneakernetImportText);
      if (drop.kind === 'invite') {
        upsertContact(drop.bundle, false, 'sneakernet');
        setActiveThread(drop.bundle.userId);
        setSneakernetStatus({ kind: 'ok', msg: `Verified offline invite for @${drop.bundle.userId}` });
      } else if (drop.kind === 'handshake') {
        handleIncomingHandshake(drop.handshake.from, drop.handshake, 'sneakernet', false, 0);
        setActiveThread(drop.handshake.from);
        setSneakernetStatus({
          kind: 'ok',
          msg: `Accepted offline Epoch ${drop.handshake.epoch} handshake from @${drop.handshake.from}`,
        });
      } else if (drop.kind === 'envelope') {
        handleIncomingEnvelope(drop.envelope.from, drop.envelope, 'sneakernet', false, 0);
        setActiveThread(drop.envelope.from);
        setSneakernetStatus({
          kind: 'ok',
          msg: `Decrypted offline envelope #${drop.envelope.seq} from @${drop.envelope.from}`,
        });
      }
      setSneakernetImportText('');
    } catch (err) {
      setSneakernetStatus({
        kind: 'err',
        msg: err instanceof Error ? err.message : 'Failed to process .cocoon packet',
      });
    }
  }, [sneakernetImportText, upsertContact, handleIncomingHandshake, handleIncomingEnvelope]);

  const handleDownloadSneakernetDrop = useCallback(() => {
    if (!sneakernetExportText) return;
    const blob = new Blob([sneakernetExportText], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `packet-${Date.now()}.cocoon`;
    a.click();
    URL.revokeObjectURL(url);
  }, [sneakernetExportText]);

  const filteredContacts = useMemo(() => {
    const q = contactSearch.trim().toLowerCase();
    return Object.values(contacts)
      .filter((c) => !q || c.userId.toLowerCase().includes(q))
      .sort((a, b) => b.lastTs - a.lastTs);
  }, [contacts, contactSearch]);

  // ============================================================================
  // 1-Click Onboarding View (Chiral Library v2)
  // ============================================================================
  if (!onboarded) {
    return (
      <div className="onboard-shell">
        <div className="onboard-card reticle-host">
          <Reticle />
          <div className="onboard-brand">
            <span className="brand-mark">
              <CocoonArchMark size={24} />
            </span>
            <div>
              <div className="brand-title">COCOON</div>
              <div className="onboard-sub">v3 · POST-QUANTUM MESH + TEE + E2EE · ZERO VPN</div>
            </div>
          </div>

          {initialInvite && (
            <div className="notice ok">
              <ShieldCheckIcon size={16} />
              <div>
                <strong>1-Click Verified Invite from @{initialInvite.bundle.userId}</strong>
                <div className="muted">
                  ML-DSA-87 signature verified. Choose a handle below to establish an X25519 + ML-KEM-1024 chat immediately.
                </div>
              </div>
            </div>
          )}

          <div className="field">
            <label htmlFor="onboard-handle">Choose Your Display Handle</label>
            <input
              id="onboard-handle"
              type="text"
              className="mono"
              value={handleInput}
              onChange={(e) => setHandleInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') handleEnterMessenger();
              }}
              placeholder="alice"
              autoFocus
            />
          </div>

          <div className="cta-pad" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <button
              className="btn chip on reticle-host"
              style={{ width: '100%', padding: '11px 16px', fontSize: 13.5 }}
              onClick={handleEnterMessenger}
            >
              <Reticle />
              <LockIcon size={14} />
              {initialInvite
                ? `Enter & Connect to @${initialInvite.bundle.userId}`
                : wsUrl.trim() === LOCAL_MESH_URL
                  ? 'Enter Instant Browser Mesh (Zero Server)'
                  : 'Enter COCOON (RAM-Only Identity)'}
            </button>

            {wsUrl.trim() !== LOCAL_MESH_URL && !initialInvite && (
              <button
                className="btn"
                style={{ width: '100%', padding: '9px 14px', fontSize: 12.5 }}
                onClick={handleEnterLocalMeshDemo}
                title="Run 100% real ML-KEM-1024 + ML-DSA-87 chat across browser tabs with zero relay server"
              >
                <RadioIcon size={13} />
                Try Instant Demo Without Running a Server
              </button>
            )}
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 11.5 }}>
            <span className="muted mono-sm">
              Transport: {wsUrl.trim() === LOCAL_MESH_URL ? 'Zero-Server Browser Mesh' : wsUrl.trim()}
            </span>
            <button
              type="button"
              className="btn"
              style={{ padding: '3px 8px', fontSize: 11 }}
              onClick={() => setShowRelayConfig((v) => !v)}
            >
              {showRelayConfig ? 'Hide Relay' : 'Change Relay'}
            </button>
          </div>

          {showRelayConfig && (
            <div className="field">
              <label htmlFor="onboard-relay">Relay Endpoint (or local://browser-mesh for zero-server)</label>
              <input
                id="onboard-relay"
                type="text"
                className="mono"
                value={wsUrl}
                onChange={(e) => setWsUrl(e.target.value)}
              />
            </div>
          )}

          {storedLocalVault && (
            <div className="onboard-unlock">
              <div className="divider-label">OR UNLOCK SAVED LOCAL VAULT (@{storedLocalVault.userIdHint})</div>
              {storedLocalVault.kind === 'passphrase' && (
                <input
                  type="password"
                  value={unlockPassphrase}
                  onChange={(e) => setUnlockPassphrase(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void handleUnlockLocalVaultOnStart();
                  }}
                  placeholder="Enter vault passphrase..."
                />
              )}
              <button
                className="btn"
                disabled={unlockBusy}
                onClick={() => void handleUnlockLocalVaultOnStart()}
              >
                <KeyIcon size={14} />
                {storedLocalVault.kind === 'passkey-prf'
                  ? `Unlock @${storedLocalVault.userIdHint} with Passkey PRF`
                  : `Unlock @${storedLocalVault.userIdHint} from IndexedDB`}
              </button>
            </div>
          )}

          {onboardingError && (
            <div className="notice err">
              <AlertIcon size={14} />
              <span>{onboardingError}</span>
            </div>
          )}

          <div className="onboard-foot">
            <span>X25519 + ML-KEM-1024</span>
            <span>ML-DSA-87</span>
            <span>XChaCha20-Poly1305</span>
            <span>NO LOCALSTORAGE KEYS</span>
          </div>
        </div>
      </div>
    );
  }

  // ============================================================================
  // Main 3-Column Daily-Usable Messenger Shell
  // ============================================================================
  const activeRatchet = activeContact ? ratchetSnapshots[activeContact.userId] ?? null : null;
  const activeWebRtc = activeContact ? webrtcStates[activeContact.userId] ?? 'idle' : 'idle';
  const meshStats = meshRouterRef.current.getStats();
  void meshStatsTick;

  const isLocalMesh = wsUrl.trim() === LOCAL_MESH_URL;

  const teeBadgeClass = isLocalMesh
    ? 'tee-btn dev'
    : attestation?.pinMismatch
      ? 'tee-btn mismatch'
      : attestation?.valid && attestation.mode === 'HARDWARE_TEE'
        ? 'tee-btn hw'
        : attestation?.valid
          ? 'tee-btn dev'
          : 'tee-btn';

  const teeBadgeLabel = isLocalMesh
    ? 'ZERO-SERVER MESH'
    : attestation?.pinMismatch
      ? 'TEE KEY MISMATCH'
      : attestation?.valid && attestation.mode === 'HARDWARE_TEE'
        ? 'TEE ATTESTED'
        : attestation?.valid
          ? 'LOCAL DEV QUOTE'
          : 'TEE PENDING';

  return (
    <div className="app-shell">
      {/* Architectural Topbar */}
      <header className="telemetry-bar">
        <div className="brand-group">
          <span className="brand-mark">
            <CocoonArchMark size={20} />
          </span>
          <span className="brand-title">COCOON</span>
          <span className="brand-version">v3</span>
          <span className="handle-chip" title={`ML-DSA-87 Fingerprint: ${myFingerprint}`}>
            @{identity.userId}
          </span>
        </div>

        <div className="telemetry-metrics">
          <button
            className={teeBadgeClass}
            onClick={() => setModal('tee-inspector')}
            title="Inspect Relay TEE Attestation Quote (ML-DSA-87 + PCR0/MRTD)"
          >
            <CpuIcon size={13} />
            <strong>{teeBadgeLabel}</strong>
          </button>

          <div className="telemetry-chip" title={connDetail}>
            <span className={`dot-live ${connState}`} aria-hidden="true" />
            <strong>{connState.toUpperCase()}</strong>
          </div>

          {connState === 'error' && !isLocalMesh && (
            <button
              className="btn chip on"
              style={{ padding: '5px 10px', fontSize: 11.5 }}
              onClick={handleSwitchToLocalMesh}
              title="No local relay detected — switch to zero-server Browser Mesh across tabs"
            >
              <RadioIcon size={12} />
              Use Browser Mesh
            </button>
          )}

          <button
            className="btn chip on"
            style={{ padding: '5px 11px', fontSize: 12 }}
            onClick={() => setModal('share-invite')}
            title="Share 1-Click Signed Invite Link & QR Code"
          >
            <ShareLinkIcon size={13} />
            Share Invite
          </button>

          <button
            className={`btn ${inspectorOpen ? 'inspector-toggle-on' : ''}`}
            style={{ padding: '5px 10px', fontSize: 12 }}
            onClick={() => setInspectorOpen((v) => !v)}
            title="Toggle Mesh Route, PQC Telemetry, Safety Number & Wire Inspector"
          >
            <SlidersIcon size={13} />
            Inspector
          </button>
        </div>

        <div className="topbar-hairline" aria-hidden="true">
          <span className="nub-l" />
          <span className="nub-r" />
        </div>
      </header>

      {/* Responsive 3-Column Messenger Body */}
      <div className={`messenger-grid ${inspectorOpen ? 'with-inspector' : ''}`}>
        {/* Column 1: Contacts & Mesh Channels Rail */}
        <aside className="contacts-rail">
          <div className="rail-controls">
            <div className="search-wrap">
              <SearchIcon size={14} />
              <input
                type="text"
                value={contactSearch}
                onChange={(e) => setContactSearch(e.target.value)}
                placeholder="Search contacts..."
                aria-label="Search contacts"
              />
            </div>
            <button
              className="btn chip on"
              style={{ padding: '7px 10px' }}
              onClick={() => {
                setAddError(null);
                setModal('add-contact');
              }}
              title="Add Contact via Invite Link or Relay Lookup"
            >
              <PlusIcon size={14} />
            </button>
          </div>

          <div className="rail-scroll">
            <div className="rail-section-label">MESH CHANNELS</div>
            <button
              className={`contact-row ${activeThread === PUBLIC_MESH_CHANNEL ? 'active' : ''}`}
              onClick={() => handleSelectThread(PUBLIC_MESH_CHANNEL)}
            >
              <div className="contact-row-top">
                <span className="contact-name">
                  <HashIcon size={13} /> public-mesh
                </span>
                {publicUnread > 0 && <span className="unread-badge">{publicUnread}</span>}
              </div>
              <div className="contact-row-sub">
                <span>ML-DSA-87 signed beacons</span>
                <span className="transport-pill mesh-gossip">BROADCAST</span>
              </div>
            </button>

            <div className="rail-section-label">
              DIRECT CHATS ({filteredContacts.length})
            </div>

            {filteredContacts.length === 0 ? (
              <div className="rail-empty">
                <p>No direct contacts yet. Open a paired tab to test live E2EE in one click:</p>
                <div className="btn-row" style={{ flexWrap: 'wrap' }}>
                  <button
                    className="btn chip on"
                    style={{ fontSize: 11.5, width: '100%' }}
                    onClick={handleOpenPairedTab}
                    title="Opens a second tab pre-loaded with your signed ML-DSA-87 invite link"
                  >
                    <PlusIcon size={12} /> Open Paired 2nd Tab
                  </button>
                  <button
                    className="btn"
                    style={{ fontSize: 11.5 }}
                    onClick={() => setModal('share-invite')}
                  >
                    <ShareLinkIcon size={12} /> Share Link
                  </button>
                  <button
                    className="btn"
                    style={{ fontSize: 11.5 }}
                    onClick={() => setModal('add-contact')}
                  >
                    <PlusIcon size={12} /> Add Peer
                  </button>
                </div>
              </div>
            ) : (
              filteredContacts.map((c) => (
                <button
                  key={c.userId}
                  className={`contact-row ${activeThread === c.userId ? 'active' : ''}`}
                  onClick={() => handleSelectThread(c.userId)}
                >
                  <div className="contact-row-top">
                    <span className="contact-name">
                      <span className={`dot-live ${c.online ? 'connected' : ''}`} />
                      @{c.userId}
                    </span>
                    {c.unread > 0 && <span className="unread-badge">{c.unread}</span>}
                  </div>
                  <div className="contact-row-sub">
                    <span className="contact-preview">{c.lastPreview}</span>
                    <span className={`transport-pill ${c.transport}`}>
                      {transportBadgeText(c.transport, c.hopCount)}
                    </span>
                  </div>
                </button>
              ))
            )}

            {onlinePeers.filter((p) => !contacts[p]).length > 0 && (
              <>
                <div className="rail-section-label">DISCOVERED ON RELAY</div>
                <div className="peer-pills" style={{ padding: '4px 12px 10px' }}>
                  {onlinePeers
                    .filter((p) => !contacts[p])
                    .map((peerId) => (
                      <button
                        key={peerId}
                        className="peer-pill"
                        onClick={() => relayRef.current.lookupPeer(peerId)}
                        title={`Add @${peerId} and verify ML-DSA-87 bundle`}
                      >
                        + @{peerId}
                      </button>
                    ))}
                </div>
              </>
            )}
          </div>

          <div className="rail-footer">
            <button
              className="btn"
              style={{ flex: 1, fontSize: 11.5 }}
              onClick={() => {
                setVaultStatus(null);
                setModal('custody');
              }}
              title="Manage RAM-Only / IndexedDB Passkey PRF / Encrypted Vault"
            >
              <KeyIcon size={13} />
              {custodyMode === 'ram-only' ? 'RAM-Only' : 'Vault Saved'}
            </button>
            <button
              className="btn"
              style={{ flex: 1, fontSize: 11.5 }}
              onClick={() => {
                setSneakernetStatus(null);
                setModal('sneakernet');
              }}
              title="Export or import offline .cocoon encrypted packet drops"
            >
              <PackageIcon size={13} /> Sneakernet
            </button>
          </div>
        </aside>

        {/* Column 2: Clean Chat Thread */}
        <main
          className={`chat-stage ${dragActive ? 'drag-over' : ''}`}
          onDragOver={(e) => {
            if (activeThread === PUBLIC_MESH_CHANNEL) return;
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            if (activeThread === PUBLIC_MESH_CHANNEL) return;
            handleAttachFile(e.dataTransfer.files?.[0]);
          }}
        >
          {/* Thread Header */}
          <div className="session-header">
            {activeThread === PUBLIC_MESH_CHANNEL ? (
              <div className="session-peer">
                <span className="session-peer-name">
                  <HashIcon size={14} /> public-mesh
                </span>
                <span className="badge azure">ML-DSA-87 SIGNED BEACONS</span>
                <span className="muted" style={{ fontSize: 12 }}>
                  {onlinePeers.length + (connState === 'connected' ? 1 : 0)} node(s) on mesh
                </span>
              </div>
            ) : activeContact ? (
              <>
                <div className="session-peer">
                  <span className={`dot-live ${activeContact.online ? 'connected' : ''}`} />
                  <span className="session-peer-name">@{activeContact.userId}</span>
                  <span className={`transport-pill ${activeContact.transport}`}>
                    {transportBadgeText(activeContact.transport, activeContact.hopCount)}
                  </span>
                  <button
                    className={`badge ${isActiveSafetyVerified ? 'verified' : 'unverified'}`}
                    style={{ cursor: 'pointer' }}
                    onClick={() => setModal('safety-qr')}
                    title="View 12x5-digit Safety Number & QR"
                  >
                    {isActiveSafetyVerified ? 'SAFETY VERIFIED' : 'VERIFY SAFETY #'}
                  </button>
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    className="btn"
                    style={{ padding: '5px 10px', fontSize: 11.5 }}
                    disabled={connState !== 'connected'}
                    onClick={() => void webrtcRef.current?.connectPeer(activeContact.userId)}
                    title="Establish direct P2P WebRTC DataChannel (no VPN)"
                  >
                    <RadioIcon size={12} />
                    {activeWebRtc === 'connected' ? 'P2P Linked' : 'Dial P2P'}
                  </button>
                </div>
              </>
            ) : null}
          </div>

          {dragActive && (
            <div className="drop-overlay">
              <div className="drop-box reticle-host">
                <Reticle />
                <PaperclipIcon size={22} />
                <span>Drop image or file to encrypt client-side with XChaCha20-Poly1305</span>
              </div>
            </div>
          )}

          {/* Message Stream */}
          <div className="message-stream">
            {activeThread === PUBLIC_MESH_CHANNEL ? (
              publicBeacons.length === 0 ? (
                <div className="empty-state reticle-host">
                  <Reticle />
                  <div className="empty-eyebrow">
                    <span className="dot-atlas" /> LOCAL MESH BROADCAST
                  </div>
                  <h3>#public-mesh</h3>
                  <p>
                    Broadcast authenticated presence beacons signed with your <strong>ML-DSA-87</strong> identity key, or click{' '}
                    <strong>Share Invite</strong> in the topbar to open a private hybrid-encrypted 1-on-1 chat.
                  </p>
                </div>
              ) : (
                publicBeacons.map((b) => {
                  const isMine = b.from === identity.userId;
                  return (
                    <div key={b.id} className={`msg-row ${isMine ? 'out' : 'in'}`}>
                      <div className="msg-bubble">
                        {!isMine && (
                          <div className="beacon-author">
                            <span>@{b.from}</span>
                            <span className="badge verified" style={{ padding: '1px 5px', fontSize: 9 }}>
                              ML-DSA-87
                            </span>
                          </div>
                        )}
                        {b.text}
                      </div>
                      <div className="msg-meta">
                        <span>{formatTime(b.ts)}</span>
                        <span>SIGNED BEACON</span>
                      </div>
                    </div>
                  );
                })
              )
            ) : activeContact ? (
              activeContact.messages.length === 0 ? (
                <div className="empty-state reticle-host">
                  <Reticle />
                  <div className="empty-eyebrow">
                    <span className="dot-atlas" /> END-TO-END ENCRYPTED
                  </div>
                  <h3>Chat with @{activeContact.userId}</h3>
                  <p>
                    Messages and files are encrypted client-side with <strong>X25519 + ML-KEM-1024</strong> &amp;{' '}
                    <strong>XChaCha20-Poly1305</strong>. If @{activeContact.userId} is offline, frames queue safely in the zero-knowledge mailbox.
                  </p>
                </div>
              ) : (
                activeContact.messages.map((m) => (
                  <div
                    key={m.id}
                    className={`msg-row ${m.kind}${m.level === 'error' ? ' error' : ''}`}
                  >
                    <div className="msg-bubble">
                      {m.attachment && (
                        <div className="attachment-card">
                          {isSafeImageMime(m.attachment.mime) ? (
                            <img
                              src={`data:${m.attachment.mime};base64,${m.attachment.dataB64}`}
                              alt={m.attachment.name}
                              className="attachment-img"
                            />
                          ) : (
                            <div className="attachment-file-row">
                              <FileIcon size={16} />
                              <div style={{ minWidth: 0, flex: 1 }}>
                                <div className="attachment-name">{m.attachment.name}</div>
                                <div className="muted" style={{ fontSize: 11 }}>
                                  {formatBytes(m.attachment.size)} · E2EE
                                </div>
                              </div>
                            </div>
                          )}
                          <a
                            href={`data:${m.attachment.mime};base64,${m.attachment.dataB64}`}
                            download={m.attachment.name}
                            className="btn"
                            style={{ padding: '4px 9px', fontSize: 11, textDecoration: 'none' }}
                          >
                            <DownloadIcon size={12} /> Save {m.attachment.name}
                          </a>
                        </div>
                      )}
                      {m.text}
                    </div>
                    {m.kind !== 'sys' && (
                      <div className="msg-meta">
                        <span>{formatTime(m.ts)}</span>
                        {m.epoch !== undefined && m.seq !== undefined && (
                          <span>
                            E{m.epoch}·#{m.seq}
                          </span>
                        )}
                        {m.delivery && <span className="delivery-tag">{m.delivery}</span>}
                      </div>
                    )}
                  </div>
                ))
              )
            ) : null}
            <div ref={streamEndRef} />
          </div>

          {/* Pending attachment chip */}
          {pendingAttachment && (
            <div className="pending-attachment-bar">
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <PaperclipIcon size={14} />
                <strong>{pendingAttachment.name}</strong>
                <span className="muted">({formatBytes(pendingAttachment.size)} · will encrypt with XChaCha20-Poly1305)</span>
              </span>
              <button className="btn btn-icon" onClick={() => setPendingAttachment(null)}>
                <CloseIcon size={13} />
              </button>
            </div>
          )}

          {/* Clean Bottom Composer */}
          <div className="composer">
            {activeThread !== PUBLIC_MESH_CHANNEL && (
              <>
                <input
                  ref={fileInputRef}
                  type="file"
                  style={{ display: 'none' }}
                  onChange={(e) => {
                    handleAttachFile(e.target.files?.[0]);
                    e.target.value = '';
                  }}
                />
                <button
                  className="btn btn-icon"
                  style={{ height: 42, width: 42 }}
                  onClick={() => fileInputRef.current?.click()}
                  title="Attach encrypted file or image (max 256 KiB)"
                >
                  <PaperclipIcon size={16} />
                </button>
              </>
            )}

            <textarea
              rows={1}
              value={draftMessage}
              onChange={(e) => setDraftMessage(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  handleSendMessage();
                }
              }}
              placeholder={
                activeThread === PUBLIC_MESH_CHANNEL
                  ? 'Broadcast ML-DSA-87 signed message to #public-mesh (Enter to send)...'
                  : activeContact
                    ? `Encrypted message to @${activeContact.userId} (Enter to send, drop files here)...`
                    : 'Select a contact...'
              }
            />

            <button
              className="btn chip on reticle-host"
              style={{ height: 42, padding: '0 16px' }}
              disabled={!draftMessage.trim() && !pendingAttachment}
              onClick={handleSendMessage}
            >
              <Reticle />
              <SendIcon size={14} /> Send
            </button>
          </div>
        </main>

        {/* Column 3: Collapsible Inspector Drawer (Off by default!) */}
        {inspectorOpen && (
          <InspectorDrawer
            localUserId={identity.userId}
            peerUserId={activeContact?.userId ?? null}
            activeTransport={activeContact?.transport ?? 'relay-tee'}
            webrtcState={activeWebRtc}
            relayConnected={connState === 'connected'}
            loraSerialConnected={loraSerialConnected}
            loraSerialSupported={isWebSerialSupported()}
            lastLoraSim={lastLoraSim}
            meshStats={meshStats}
            hopCount={activeContact?.hopCount ?? 1}
            ratchetSnapshot={activeRatchet}
            safetyNumber={activeSafetyNumber}
            isSafetyVerified={isActiveSafetyVerified}
            attestation={attestation}
            wireEvents={wireEvents}
            onClose={() => setInspectorOpen(false)}
            onDialWebRtc={() => {
              if (activeContact) void webrtcRef.current?.connectPeer(activeContact.userId);
            }}
            onSimulateLora={handleSimulateLoraHop}
            onToggleLoraSerial={() => void handleToggleLoraSerial()}
            onRekeyEpoch={() => {
              if (activeContact) initiateHandshakeWithContact(activeContact.bundle, true);
            }}
            onToggleSafetyVerified={() => {
              if (!activeContact || !activeSafetyNumber) return;
              setVerifiedPeers((prev) => {
                const next = { ...prev };
                if (next[activeContact.userId] === activeSafetyNumber.digestHex) {
                  delete next[activeContact.userId];
                } else {
                  next[activeContact.userId] = activeSafetyNumber.digestHex;
                }
                return next;
              });
            }}
            onOpenSafetyQr={() => setModal('safety-qr')}
            onOpenTeeModal={() => setModal('tee-inspector')}
            onClearWire={() => setWireEvents([])}
          />
        )}
      </div>

      {/* Modals */}
      <Modals
        modal={modal}
        onClose={() => setModal(null)}
        attestation={attestation}
        pinnedRelay={pinnedRelay}
        wsUrl={wsUrl}
        onResetRelayPin={handleResetRelayPin}
        myBundle={myBundle}
        inviteUrl={inviteUrl}
        inviteDeepUri={inviteDeepUri}
        qrDataUrl={qrDataUrl}
        copiedFlag={copiedFlag}
        onCopy={(l, v) => void handleCopy(l, v)}
        onOpenPairedTab={handleOpenPairedTab}
        addPeerIdInput={addPeerIdInput}
        onChangeAddPeerId={setAddPeerIdInput}
        addInviteText={addInviteText}
        onChangeAddInviteText={setAddInviteText}
        addError={addError}
        relayConnected={connState === 'connected'}
        onLookupRelayPeer={handleLookupRelayPeerModal}
        onImportInviteText={handleImportInviteModal}
        safetyNumber={activeSafetyNumber}
        peerUserId={activeContact?.userId ?? null}
        custodyMode={custodyMode}
        storedLocalVault={storedLocalVault}
        webAuthnSupported={isWebAuthnSupported()}
        vaultPassphrase={vaultPassphrase}
        onChangeVaultPassphrase={setVaultPassphrase}
        vaultImportText={vaultImportText}
        onChangeVaultImportText={setVaultImportText}
        vaultStatus={vaultStatus}
        vaultBusy={vaultBusy}
        onSaveLocalPassphraseVault={() => void handleSaveLocalPassphraseVault()}
        onSaveLocalPasskeyVault={() => void handleSaveLocalPasskeyVault()}
        onClearLocalVault={() => void handleClearLocalVault()}
        onExportVaultFile={() => void handleExportVaultFile()}
        onImportVaultFile={() => void handleImportVaultFile()}
        onVaultFileSelect={(ev) => {
          const file = ev.target.files?.[0];
          if (!file) return;
          const reader = new FileReader();
          reader.onload = () => {
            if (typeof reader.result === 'string') setVaultImportText(reader.result);
          };
          reader.readAsText(file);
        }}
        sneakernetExportText={sneakernetExportText}
        sneakernetImportText={sneakernetImportText}
        onChangeSneakernetImportText={setSneakernetImportText}
        sneakernetStatus={sneakernetStatus}
        onDownloadSneakernetDrop={handleDownloadSneakernetDrop}
        onImportSneakernetDrop={handleImportSneakernetDrop}
        onSneakernetFileSelect={(ev) => {
          const file = ev.target.files?.[0];
          if (!file) return;
          const reader = new FileReader();
          reader.onload = () => {
            if (typeof reader.result === 'string') setSneakernetImportText(reader.result);
          };
          reader.readAsText(file);
        }}
      />
    </div>
  );
}
