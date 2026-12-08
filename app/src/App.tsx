import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import QRCode from 'qrcode';
import {
  AlertIcon,
  CheckIcon,
  CloseIcon,
  CocoonArchMark,
  CopyIcon,
  DownloadIcon,
  KeyIcon,
  LockIcon,
  QrCodeIcon,
  RefreshIcon,
  Reticle,
  SearchIcon,
  SendIcon,
  ShieldCheckIcon,
  TerminalIcon,
  UploadIcon,
} from './components/Icons';
import {
  decryptRatchetedMessage,
  encryptRatchetedMessage,
  formatCanonicalAad,
  type WireEnvelope,
} from './crypto/envelope';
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
  SUITE_ID,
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
  exportEncryptedVault,
  importEncryptedVault,
  type EncryptedVault,
} from './crypto/vault';
import {
  DEFAULT_WS_URL,
  RelayClient,
  type RelayConnectionState,
  type WireTapEvent,
} from './transport/ws';

interface ChatMessage {
  id: string;
  ts: number;
  kind: 'out' | 'in' | 'sys';
  level?: 'info' | 'error';
  text: string;
  epoch?: number;
  seq?: number;
}

type ActiveModal = null | 'identity-qr' | 'safety-qr' | 'vault-export' | 'vault-import';

function randomHandle(): string {
  return `node-${toHex(randomBytes(3))}`;
}

function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function splitFingerprintLines(fp: string): [string, string] {
  const parts = fp.split(':');
  return [parts.slice(0, 4).join(':'), parts.slice(4).join(':')];
}

function compactWirePayload(payload: unknown): string {
  const clone = JSON.parse(
    JSON.stringify(payload, (key, val) => {
      if (typeof val === 'string' && val.length > 72 && key !== 'from' && key !== 'to') {
        return `${val.slice(0, 36)}...[${val.length} chars]`;
      }
      return val;
    }),
  );
  return JSON.stringify(clone, null, 2);
}

export default function App() {
  // RAM-only cryptographic identity (ZERO secret keys in localStorage)
  const [identity, setIdentity] = useState<IdentityKeys>(() => generateIdentity(randomHandle()));
  const [draftUserId, setDraftUserId] = useState<string>(() => identity.userId);
  const [wsUrl, setWsUrl] = useState<string>(DEFAULT_WS_URL);

  const [connState, setConnState] = useState<RelayConnectionState>('disconnected');
  const [connDetail, setConnDetail] = useState<string>('Idle (in-memory identity ready)');
  const [onlinePeers, setOnlinePeers] = useState<string[]>([]);

  // Peer & Session state
  const [peerInput, setPeerInput] = useState<string>('');
  const [pasteBundleOpen, setPasteBundleOpen] = useState<boolean>(false);
  const [pasteBundleText, setPasteBundleText] = useState<string>('');
  const [peerBundle, setPeerBundle] = useState<SignedIdentityBundle | null>(null);
  const [peerOnline, setPeerOnline] = useState<boolean | null>(null);
  const [peerError, setPeerError] = useState<string | null>(null);
  const [verifiedPeers, setVerifiedPeers] = useState<Record<string, string>>({});

  const [ratchetSnapshot, setRatchetSnapshot] = useState<RatchetSnapshot | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [draftMessage, setDraftMessage] = useState<string>('');
  const [inspectorOpen, setInspectorOpen] = useState<boolean>(true);
  const [wireEvents, setWireEvents] = useState<WireTapEvent[]>([]);

  // Modals & transient UI feedback
  const [modal, setModal] = useState<ActiveModal>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [copiedFlag, setCopiedFlag] = useState<string | null>(null);
  const [vaultPassphrase, setVaultPassphrase] = useState<string>('');
  const [vaultImportText, setVaultImportText] = useState<string>('');
  const [vaultStatus, setVaultStatus] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(null);
  const [vaultBusy, setVaultBusy] = useState<boolean>(false);

  // Refs for stable event callbacks without stale closures
  const relayRef = useRef<RelayClient>(new RelayClient());
  const sessionRef = useRef<RatchetSession | null>(null);
  const identityRef = useRef<IdentityKeys>(identity);
  const peerBundleRef = useRef<SignedIdentityBundle | null>(peerBundle);
  const streamEndRef = useRef<HTMLDivElement | null>(null);

  identityRef.current = identity;
  peerBundleRef.current = peerBundle;

  const myBundle = useMemo(() => createSignedBundle(identity), [identity]);
  const myFingerprint = useMemo(
    () => formatIdentityFingerprint(identity.dsa.publicKey),
    [identity],
  );
  const myIdHash = useMemo(() => hashIdentityKey(identity.dsa.publicKey), [identity]);

  const peerFingerprint = useMemo(() => {
    if (!peerBundle) return null;
    try {
      return formatIdentityFingerprint(fromBase64(peerBundle.dsaPubB64));
    } catch {
      return null;
    }
  }, [peerBundle]);

  const safetyNumber: SafetyNumber | null = useMemo(() => {
    if (!peerBundle) return null;
    try {
      return computeSafetyNumber(identity.dsa.publicKey, fromBase64(peerBundle.dsaPubB64));
    } catch {
      return null;
    }
  }, [identity, peerBundle]);

  const isSafetyVerified = Boolean(
    peerBundle && safetyNumber && verifiedPeers[peerBundle.userId] === safetyNumber.digestHex,
  );

  const pushSystemMessage = useCallback((text: string, level: 'info' | 'error' = 'info') => {
    setMessages((prev) => [
      ...prev,
      { id: `sys-${Date.now()}-${Math.random()}`, ts: Date.now(), kind: 'sys', level, text },
    ]);
  }, []);

  const pushWireEvent = useCallback((ev: WireTapEvent) => {
    setWireEvents((prev) => [ev, ...prev].slice(0, 60));
  }, []);

  const resetSession = useCallback(() => {
    if (sessionRef.current) {
      sessionRef.current.destroy();
      sessionRef.current = null;
    }
    setRatchetSnapshot(null);
  }, []);

  // Auto-scroll chat stream
  useEffect(() => {
    streamEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length]);

  // Cleanup sockets and zeroize keys on unmount
  useEffect(() => {
    const relay = relayRef.current;
    return () => {
      relay.disconnect();
      if (sessionRef.current) {
        sessionRef.current.destroy();
        sessionRef.current = null;
      }
      destroyIdentity(identityRef.current);
    };
  }, []);

  // Generate QR data URL when QR modal opens
  useEffect(() => {
    let cancelled = false;
    async function renderQr() {
      let payload = '';
      if (modal === 'identity-qr') {
        payload = `cocoon-v2://id/${identity.userId}/${myIdHash.slice(0, 48)}`;
      } else if (modal === 'safety-qr' && safetyNumber) {
        payload = safetyNumber.qrPayload;
      } else {
        setQrDataUrl('');
        return;
      }
      try {
        const url = await QRCode.toDataURL(payload, {
          width: 220,
          margin: 1,
          color: { dark: '#0B0E11', light: '#FFFFFF' },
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
  }, [modal, identity.userId, myIdHash, safetyNumber]);

  const copyText = useCallback(async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedFlag(label);
      setTimeout(() => setCopiedFlag((curr) => (curr === label ? null : curr)), 1800);
    } catch {
      pushSystemMessage('Clipboard write blocked by browser permissions', 'error');
    }
  }, [pushSystemMessage]);

  const handleIncomingHandshake = useCallback(
    (from: string, handshake: SignedHandshake) => {
      const currentIdentity = identityRef.current;
      const existingPeer = peerBundleRef.current;
      const pinnedKey =
        existingPeer && existingPeer.userId === from ? existingPeer.dsaPubB64 : undefined;

      try {
        const { rootSecret, peerBundle: verifiedSenderBundle } = acceptSignedHandshake(
          currentIdentity,
          handshake,
          pinnedKey,
        );
        try {
          const activeSession = sessionRef.current;
          if (activeSession && activeSession.peerId === from) {
            if (handshake.epoch <= activeSession.getEpoch()) {
              pushSystemMessage(
                `Rejected stale handshake from ${from} (epoch ${handshake.epoch} <= ${activeSession.getEpoch()})`,
                'error',
              );
              return;
            }
            activeSession.rekey(rootSecret, handshake.epoch);
            setRatchetSnapshot(activeSession.getSnapshot());
            pushSystemMessage(
              `Rekeyed hybrid session with ${from} to Epoch ${handshake.epoch} (X25519 + ML-KEM-1024, ML-DSA-87 verified)`,
            );
          } else {
            if (activeSession) activeSession.destroy();
            const nextSession = new RatchetSession(
              rootSecret,
              currentIdentity.userId,
              from,
              handshake.epoch,
            );
            sessionRef.current = nextSession;
            setPeerBundle(verifiedSenderBundle);
            setPeerInput(from);
            setPeerOnline(true);
            setPeerError(null);
            setRatchetSnapshot(nextSession.getSnapshot());
            pushSystemMessage(
              `Accepted hybrid X25519+ML-KEM-1024 handshake from ${from} (Epoch ${handshake.epoch}, ML-DSA-87 verified)`,
            );
          }
        } finally {
          zeroize(rootSecret);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Handshake verification failed';
        pushSystemMessage(`Security alert [${from}]: ${msg}`, 'error');
      }
    },
    [pushSystemMessage],
  );

  const handleIncomingEnvelope = useCallback(
    (from: string, envelope: WireEnvelope) => {
      const activeSession = sessionRef.current;
      const currentPeer = peerBundleRef.current;
      if (!activeSession || !currentPeer || activeSession.peerId !== from) {
        pushSystemMessage(
          `Dropped encrypted frame from ${from}: no active hybrid session established`,
          'error',
        );
        return;
      }
      try {
        const expectedHash = hashIdentityKey(fromBase64(currentPeer.dsaPubB64));
        const plaintextBytes = decryptRatchetedMessage(activeSession, envelope, expectedHash);
        const text = utf8Decode(plaintextBytes);
        setRatchetSnapshot(activeSession.getSnapshot());
        setMessages((prev) => [
          ...prev,
          {
            id: `in-${Date.now()}-${envelope.epoch}-${envelope.seq}`,
            ts: Date.now(),
            kind: 'in',
            text,
            epoch: envelope.epoch,
            seq: envelope.seq,
          },
        ]);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Decryption failed';
        pushSystemMessage(`Rejected frame from ${from}: ${msg}`, 'error');
      }
    },
    [pushSystemMessage],
  );

  const handleConnect = useCallback(() => {
    const trimmed = draftUserId.trim();
    if (!isValidUserId(trimmed)) {
      setConnState('error');
      setConnDetail('User ID must be 1-48 chars matching [a-zA-Z0-9._-]');
      return;
    }

    let activeIdentity = identityRef.current;
    if (trimmed !== activeIdentity.userId) {
      relayRef.current.disconnect();
      resetSession();
      const old = activeIdentity;
      activeIdentity = generateIdentity(trimmed);
      destroyIdentity(old);
      identityRef.current = activeIdentity;
      setIdentity(activeIdentity);
      pushSystemMessage(`Generated fresh in-memory CNSA 2.0 keypair for "${trimmed}"`);
    }

    const bundle = createSignedBundle(activeIdentity);
    relayRef.current.connect(wsUrl.trim(), activeIdentity, bundle, {
      onStateChange: (state, detail) => {
        setConnState(state);
        if (detail) setConnDetail(detail);
      },
      onAuthenticated: (uid, onlineCount) => {
        pushSystemMessage(
          `Relay ML-DSA-87 challenge-response verified as "${uid}" (${onlineCount} online)`,
        );
      },
      onPeers: (peers) => {
        setOnlinePeers(peers);
      },
      onBundle: (uid, online, bundleData) => {
        if (!verifySignedBundle(bundleData, uid)) {
          setPeerError(`Rejected bundle for "${uid}": invalid ML-DSA-87 signature`);
          pushSystemMessage(`SECURITY ALERT: Relay returned forged bundle for "${uid}"`, 'error');
          return;
        }
        setPeerBundle(bundleData);
        setPeerOnline(online);
        setPeerError(null);
        pushSystemMessage(`Verified ML-DSA-87 signed identity bundle for "${uid}"`);
      },
      onHandshake: handleIncomingHandshake,
      onEnvelope: handleIncomingEnvelope,
      onError: (code, error) => {
        pushSystemMessage(`Relay [${code}]: ${error}`, 'error');
        if (code === 'not_found') {
          setPeerError(error);
        }
      },
      onWireFrame: pushWireEvent,
    });
  }, [
    draftUserId,
    wsUrl,
    resetSession,
    pushSystemMessage,
    handleIncomingHandshake,
    handleIncomingEnvelope,
    pushWireEvent,
  ]);

  const handleDisconnect = useCallback(() => {
    relayRef.current.disconnect();
    setOnlinePeers([]);
    pushSystemMessage('Disconnected from relay');
  }, [pushSystemMessage]);

  const handleRegenerateKeys = useCallback(() => {
    const trimmed = draftUserId.trim();
    const nextId = isValidUserId(trimmed) ? trimmed : randomHandle();
    relayRef.current.disconnect();
    resetSession();
    setPeerBundle(null);
    setPeerOnline(null);
    setPeerError(null);
    setOnlinePeers([]);

    const old = identityRef.current;
    const fresh = generateIdentity(nextId);
    destroyIdentity(old);
    identityRef.current = fresh;
    setIdentity(fresh);
    setDraftUserId(nextId);
    pushSystemMessage(`Zeroized old keys and generated fresh ML-DSA-87 / ML-KEM-1024 / X25519 identity`);
  }, [draftUserId, resetSession, pushSystemMessage]);

  const handleLookupPeer = useCallback(
    (targetId?: string) => {
      const uid = (targetId ?? peerInput).trim();
      if (!isValidUserId(uid)) {
        setPeerError('Enter a valid peer User ID');
        return;
      }
      if (uid === identityRef.current.userId) {
        setPeerError('Cannot start a session with your own User ID');
        return;
      }
      setPeerInput(uid);
      setPeerError(null);
      if (!relayRef.current.lookupPeer(uid)) {
        setPeerError('Connect to relay first, or paste a Signed Identity Bundle offline');
      }
    },
    [peerInput],
  );

  const handleVerifyPastedBundle = useCallback(() => {
    try {
      const parsed = JSON.parse(pasteBundleText) as SignedIdentityBundle;
      if (!verifySignedBundle(parsed)) {
        setPeerError('ML-DSA-87 signature verification FAILED on pasted bundle');
        return;
      }
      if (parsed.userId === identityRef.current.userId) {
        setPeerError('Pasted bundle belongs to your own identity');
        return;
      }
      setPeerBundle(parsed);
      setPeerInput(parsed.userId);
      setPeerOnline(null);
      setPeerError(null);
      setPasteBundleOpen(false);
      setPasteBundleText('');
      pushSystemMessage(`Verified offline ML-DSA-87 signed bundle for "${parsed.userId}"`);
    } catch {
      setPeerError('Invalid JSON bundle');
    }
  }, [pasteBundleText, pushSystemMessage]);

  const handleInitiateOrRekey = useCallback(() => {
    if (!peerBundle) {
      setPeerError('Lookup or paste a verified peer bundle first');
      return;
    }
    if (connState !== 'connected') {
      setPeerError('Connect to relay before sending a hybrid handshake');
      return;
    }

    const active = sessionRef.current;
    const isRekey = Boolean(active && active.peerId === peerBundle.userId);
    const nextEpoch = isRekey && active ? active.getEpoch() + 1 : 1;

    try {
      const { handshake, rootSecret } = createSignedHandshake(
        identityRef.current,
        peerBundle,
        nextEpoch,
      );
      try {
        const sent = relayRef.current.sendHandshake(peerBundle.userId, handshake);
        if (!sent) {
          setPeerError('Failed to send handshake over WebSocket');
          return;
        }
        if (isRekey && active) {
          active.rekey(rootSecret, nextEpoch);
          setRatchetSnapshot(active.getSnapshot());
          pushSystemMessage(
            `Initiated Epoch ${nextEpoch} rekey with ${peerBundle.userId} (fresh X25519 + ML-KEM-1024 encapsulation)`,
          );
        } else {
          if (active) active.destroy();
          const nextSession = new RatchetSession(
            rootSecret,
            identityRef.current.userId,
            peerBundle.userId,
            nextEpoch,
          );
          sessionRef.current = nextSession;
          setRatchetSnapshot(nextSession.getSnapshot());
          pushSystemMessage(
            `Initiated Hybrid X25519+ML-KEM-1024 handshake with ${peerBundle.userId} (Epoch ${nextEpoch})`,
          );
        }
      } finally {
        zeroize(rootSecret);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Handshake failed';
      setPeerError(msg);
      pushSystemMessage(`Handshake error: ${msg}`, 'error');
    }
  }, [peerBundle, connState, pushSystemMessage]);

  const handleSendMessage = useCallback(() => {
    const text = draftMessage.trim();
    if (!text) return;
    const active = sessionRef.current;
    if (!active) {
      pushSystemMessage('Complete a hybrid handshake before sending messages', 'error');
      return;
    }
    if (connState !== 'connected') {
      pushSystemMessage('Relay is disconnected', 'error');
      return;
    }

    try {
      const envelope = encryptRatchetedMessage(active, utf8Encode(text), myIdHash);
      const sent = relayRef.current.sendEnvelope(active.peerId, envelope);
      if (!sent) {
        pushSystemMessage('Failed to send encrypted frame', 'error');
        return;
      }
      setRatchetSnapshot(active.getSnapshot());
      setMessages((prev) => [
        ...prev,
        {
          id: `out-${Date.now()}-${envelope.epoch}-${envelope.seq}`,
          ts: Date.now(),
          kind: 'out',
          text,
          epoch: envelope.epoch,
          seq: envelope.seq,
        },
      ]);
      setDraftMessage('');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Encryption error';
      pushSystemMessage(`Send error: ${msg}`, 'error');
    }
  }, [draftMessage, connState, myIdHash, pushSystemMessage]);

  const handleExportVault = useCallback(async () => {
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
      setVaultStatus({
        kind: 'ok',
        msg: 'Encrypted vault downloaded (PBKDF2-SHA-384 200k + AES-256-GCM)',
      });
    } catch (err) {
      setVaultStatus({
        kind: 'err',
        msg: err instanceof Error ? err.message : 'Vault export failed',
      });
    } finally {
      setVaultBusy(false);
    }
  }, [vaultPassphrase]);

  const handleImportVault = useCallback(async () => {
    setVaultBusy(true);
    setVaultStatus(null);
    try {
      const parsed = JSON.parse(vaultImportText) as EncryptedVault;
      const restored = await importEncryptedVault(parsed, vaultPassphrase);

      relayRef.current.disconnect();
      resetSession();
      setPeerBundle(null);
      setPeerOnline(null);
      setOnlinePeers([]);

      const old = identityRef.current;
      destroyIdentity(old);
      identityRef.current = restored;
      setIdentity(restored);
      setDraftUserId(restored.userId);
      setVaultPassphrase('');
      setVaultImportText('');
      setModal(null);
      pushSystemMessage(
        `Restored CNSA 2.0 identity "${restored.userId}" from encrypted vault into RAM`,
      );
    } catch (err) {
      setVaultStatus({
        kind: 'err',
        msg: err instanceof Error ? err.message : 'Vault import failed',
      });
    } finally {
      setVaultBusy(false);
    }
  }, [vaultImportText, vaultPassphrase, resetSession, pushSystemMessage]);

  const handleVaultFileSelect = useCallback((ev: React.ChangeEvent<HTMLInputElement>) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setVaultImportText(reader.result);
      }
    };
    reader.readAsText(file);
  }, []);

  const toggleSafetyVerified = useCallback(() => {
    if (!peerBundle || !safetyNumber) return;
    setVerifiedPeers((prev) => {
      const next = { ...prev };
      if (next[peerBundle.userId] === safetyNumber.digestHex) {
        delete next[peerBundle.userId];
      } else {
        next[peerBundle.userId] = safetyNumber.digestHex;
      }
      return next;
    });
  }, [peerBundle, safetyNumber]);

  const isSessionActiveForPeer = Boolean(
    ratchetSnapshot && peerBundle && ratchetSnapshot.peerId === peerBundle.userId,
  );

  return (
    <div className="app-shell">
      {/* Top PQC Telemetry Strip */}
      <header className="telemetry-bar">
        <div className="brand-group">
          <span className="brand-mark">
            <CocoonArchMark size={22} />
          </span>
          <span className="brand-title">COCOON</span>
          <span className="brand-version">v2 · CNSA 2.0</span>
        </div>

        <div className="telemetry-metrics">
          <div className="telemetry-chip featured" title="Active Cryptographic Suite">
            <span className="dot-atlas" aria-hidden="true" />
            <strong>{SUITE_ID}</strong>
          </div>
          <div className="telemetry-chip" title="Active Hybrid Rekey Epoch">
            EPOCH <strong>{ratchetSnapshot ? `E${ratchetSnapshot.epoch}` : '—'}</strong>
          </div>
          <div className="telemetry-chip" title="HKDF-SHA-384 Symmetric Ratchet Counters">
            RATCHET{' '}
            <strong>
              {ratchetSnapshot
                ? `TX ${ratchetSnapshot.sendSeq} / RX ${ratchetSnapshot.recvNextSeq}`
                : 'IDLE'}
            </strong>
          </div>
          <div className="telemetry-chip" title={connDetail}>
            <span className={`dot-live ${connState}`} aria-hidden="true" />
            <strong>{connState.toUpperCase()}</strong>
          </div>
        </div>

        <div className="topbar-hairline" aria-hidden="true">
          <span className="nub-l" />
          <span className="nub-r" />
        </div>
      </header>

      <div className="workspace">
        {/* Left Rail */}
        <aside className="sidebar">
          {/* Identity Card */}
          <section className="card">
            <div className="card-header">
              <h2 className="card-title">
                <KeyIcon size={14} /> Your Identity
              </h2>
              <span className="ram-pill">RAM-ONLY</span>
            </div>

            <div className="field">
              <label htmlFor="user-id-input">User ID</label>
              <div className="input-row">
                <input
                  id="user-id-input"
                  type="text"
                  className="mono"
                  value={draftUserId}
                  onChange={(e) => setDraftUserId(e.target.value)}
                  disabled={connState === 'connected' || connState === 'authenticating'}
                  placeholder="alice-01"
                />
                {connState === 'connected' || connState === 'authenticating' ? (
                  <button className="btn btn-danger" onClick={handleDisconnect}>
                    Disconnect
                  </button>
                ) : (
                  <button className="btn chip on reticle-host" onClick={handleConnect}>
                    <Reticle />
                    Connect
                  </button>
                )}
              </div>
            </div>

            <div className="field">
              <label htmlFor="relay-url-input">Zero-Knowledge Relay URL</label>
              <input
                id="relay-url-input"
                type="text"
                className="mono"
                value={wsUrl}
                onChange={(e) => setWsUrl(e.target.value)}
                disabled={connState === 'connected' || connState === 'authenticating'}
              />
            </div>

            <div className="field">
              <label>ML-DSA-87 Identity Fingerprint (SHA-384)</label>
              <div className="fingerprint-box">
                <div className="fingerprint-lines">
                  <span>{splitFingerprintLines(myFingerprint)[0]}</span>
                  <span>{splitFingerprintLines(myFingerprint)[1]}</span>
                </div>
                <button
                  className="btn btn-icon"
                  title="Copy fingerprint"
                  onClick={() => void copyText('fp', myFingerprint)}
                >
                  {copiedFlag === 'fp' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
                </button>
              </div>
            </div>

            <div className="btn-row">
              <button className="btn" onClick={() => setModal('identity-qr')}>
                <QrCodeIcon size={14} /> Show QR / Bundle
              </button>
              <button
                className="btn"
                onClick={handleRegenerateKeys}
                title="Destroy current RAM keys and generate new ML-DSA-87 + ML-KEM-1024 + X25519 keys"
              >
                <RefreshIcon size={14} /> Rotate
              </button>
            </div>

            <div className="btn-row">
              <button
                className="btn"
                onClick={() => {
                  setVaultStatus(null);
                  setVaultPassphrase('');
                  setModal('vault-export');
                }}
              >
                <DownloadIcon size={14} /> Export Vault
              </button>
              <button
                className="btn"
                onClick={() => {
                  setVaultStatus(null);
                  setVaultPassphrase('');
                  setVaultImportText('');
                  setModal('vault-import');
                }}
              >
                <UploadIcon size={14} /> Import Vault
              </button>
            </div>
          </section>

          {/* Peer & Hybrid Handshake Card */}
          <section className="card">
            <div className="card-header">
              <h2 className="card-title">
                <ShieldCheckIcon size={14} /> Peer & Hybrid Handshake
              </h2>
              {connState === 'connected' && (
                <button
                  className="btn btn-icon"
                  title="Refresh online peers"
                  onClick={() => relayRef.current.listPeers()}
                >
                  <RefreshIcon size={13} />
                </button>
              )}
            </div>

            <div className="field">
              <label htmlFor="peer-id-input">Peer User ID</label>
              <div className="input-row">
                <input
                  id="peer-id-input"
                  type="text"
                  className="mono"
                  value={peerInput}
                  onChange={(e) => setPeerInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') handleLookupPeer();
                  }}
                  placeholder="bob-02"
                />
                <button
                  className="btn"
                  onClick={() => handleLookupPeer()}
                  disabled={connState !== 'connected'}
                >
                  <SearchIcon size={14} /> Lookup
                </button>
              </div>
            </div>

            {onlinePeers.length > 0 && (
              <div className="field">
                <label>Online on Relay</label>
                <div className="peer-pills">
                  {onlinePeers.map((pid) => (
                    <button
                      key={pid}
                      className="peer-pill"
                      onClick={() => handleLookupPeer(pid)}
                    >
                      {pid}
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div>
              <button
                className="btn"
                style={{ width: '100%' }}
                onClick={() => setPasteBundleOpen((v) => !v)}
              >
                {pasteBundleOpen ? 'Hide Offline Bundle Input' : 'Paste Signed Bundle JSON (Offline)'}
              </button>
              {pasteBundleOpen && (
                <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <textarea
                    rows={4}
                    className="mono"
                    value={pasteBundleText}
                    onChange={(e) => setPasteBundleText(e.target.value)}
                    placeholder='{"v":2,"userId":"...","dsaPubB64":"...","sigB64":"..."}'
                  />
                  <button className="btn chip on" onClick={handleVerifyPastedBundle}>
                    Verify ML-DSA-87 Signature
                  </button>
                </div>
              )}
            </div>

            {peerError && (
              <div className="notice err">
                <AlertIcon size={15} />
                <span>{peerError}</span>
              </div>
            )}

            {peerBundle && (
              <>
                <div className="notice ok">
                  <ShieldCheckIcon size={15} />
                  <div>
                    <div>
                      <strong>{peerBundle.userId}</strong> — ML-DSA-87 bundle verified
                      {peerOnline !== null ? (peerOnline ? ' (online)' : ' (offline)') : ''}
                    </div>
                    {peerFingerprint && (
                      <div
                        className="fingerprint-lines"
                        style={{ fontFamily: 'var(--font-mono)', fontSize: 11, marginTop: 4 }}
                      >
                        <span>{splitFingerprintLines(peerFingerprint)[0]}</span>
                        <span>{splitFingerprintLines(peerFingerprint)[1]}</span>
                      </div>
                    )}
                  </div>
                </div>

                <div className="btn-row cta-pad">
                  {isSessionActiveForPeer ? (
                    <button
                      className="btn chip on reticle-host"
                      onClick={handleInitiateOrRekey}
                      disabled={connState !== 'connected'}
                    >
                      <Reticle />
                      <RefreshIcon size={14} /> Rekey Epoch (E{(ratchetSnapshot?.epoch ?? 1) + 1})
                    </button>
                  ) : (
                    <button
                      className="btn chip on reticle-host"
                      onClick={handleInitiateOrRekey}
                      disabled={connState !== 'connected'}
                    >
                      <Reticle />
                      <LockIcon size={14} /> Initiate Hybrid Handshake
                    </button>
                  )}
                </div>

                {safetyNumber && (
                  <div className="safety-box reticle-host">
                    <Reticle />
                    <div className="card-header">
                      <span className="card-title">Safety Number (SHA-384)</span>
                      <button
                        className="btn btn-icon"
                        title="Compare QR Code"
                        onClick={() => setModal('safety-qr')}
                      >
                        <QrCodeIcon size={14} />
                      </button>
                    </div>
                    <div className="safety-grid">
                      {safetyNumber.blocks.map((block, idx) => (
                        <span key={idx} className="safety-block">
                          {block}
                        </span>
                      ))}
                    </div>
                    <button
                      className={isSafetyVerified ? 'btn btn-mint' : 'btn'}
                      style={{ width: '100%' }}
                      onClick={toggleSafetyVerified}
                    >
                      <CheckIcon size={14} />
                      {isSafetyVerified ? 'Safety Number Verified' : 'Mark Safety Number Verified'}
                    </button>
                  </div>
                )}
              </>
            )}
          </section>
        </aside>

        {/* Main Console Pane */}
        <main className="console-pane">
          <div className="session-header">
            <div className="session-peer">
              <LockIcon size={15} />
              <span className="session-peer-name">
                {ratchetSnapshot ? ratchetSnapshot.peerId : 'No Active Hybrid Session'}
              </span>
              {ratchetSnapshot && (
                <>
                  <span className="badge">Epoch E{ratchetSnapshot.epoch}</span>
                  <span className={`badge ${isSafetyVerified ? 'verified' : 'unverified'}`}>
                    {isSafetyVerified ? 'Verified Out-of-Band' : 'Unverified Safety Number'}
                  </span>
                </>
              )}
            </div>

            <button
              className={inspectorOpen ? 'btn chip on' : 'btn'}
              onClick={() => setInspectorOpen((v) => !v)}
              aria-pressed={inspectorOpen}
            >
              <TerminalIcon size={14} />
              {inspectorOpen ? 'Hide Wire Inspector' : 'Show Wire Inspector'}
            </button>
          </div>

          <div className="console-body">
            <div className="chat-column">
              <div className="message-stream">
                {messages.length === 0 ? (
                  <div className="empty-state reticle-host">
                    <Reticle />
                    <div className="empty-eyebrow">
                      <span className="dot-atlas" aria-hidden="true" />
                      FIPS 203 · FIPS 204 · HKDF-SHA-384
                    </div>
                    <h3>Zero-Knowledge Post-Quantum Channel</h3>
                    <p>
                      Private keys live exclusively in volatile memory (zero secrets written to
                      localStorage). Every session combines X25519 + ML-KEM-1024 under ML-DSA-87
                      authentication and advances a forward-secret HKDF-SHA-384 chain per message.
                    </p>
                    <ol className="empty-steps">
                      <li>Click <strong>Connect</strong> to authenticate to the relay via ML-DSA-87 challenge-response.</li>
                      <li>Lookup a peer User ID or paste their signed identity bundle JSON.</li>
                      <li>Click <strong>Initiate Hybrid Handshake</strong> and compare Safety Numbers out-of-band.</li>
                    </ol>
                  </div>
                ) : (
                  messages.map((m) => (
                    <div
                      key={m.id}
                      className={`msg-row ${m.kind} ${m.level === 'error' ? 'error' : ''}`}
                    >
                      <div className="msg-bubble">{m.text}</div>
                      <div className="msg-meta">
                        <span>{formatTime(m.ts)}</span>
                        {m.epoch !== undefined && m.seq !== undefined && (
                          <span>
                            E{m.epoch} · #{m.seq} · XChaCha20-Poly1305
                          </span>
                        )}
                      </div>
                    </div>
                  ))
                )}
                <div ref={streamEndRef} />
              </div>

              <div className="composer">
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
                  disabled={!ratchetSnapshot || connState !== 'connected'}
                  placeholder={
                    ratchetSnapshot
                      ? `Encrypt & send to ${ratchetSnapshot.peerId} (Enter to send, Shift+Enter for newline)`
                      : 'Establish a hybrid X25519 + ML-KEM-1024 handshake to enable messaging'
                  }
                />
                <button
                  className="btn chip on reticle-host"
                  onClick={handleSendMessage}
                  disabled={!ratchetSnapshot || connState !== 'connected' || !draftMessage.trim()}
                >
                  <Reticle />
                  <SendIcon size={14} /> Send
                </button>
              </div>
            </div>

            {inspectorOpen && (
              <aside className="wire-inspector" aria-label="Wire Inspector">
                <div className="wire-header">
                  <span>WIRE INSPECTOR ({wireEvents.length})</span>
                  {wireEvents.length > 0 && (
                    <button
                      className="btn btn-icon"
                      style={{ fontSize: 11, padding: '2px 6px' }}
                      onClick={() => setWireEvents([])}
                    >
                      Clear
                    </button>
                  )}
                </div>
                <div className="wire-list">
                  {wireEvents.length === 0 ? (
                    <div className="muted" style={{ padding: 8 }}>
                      No wire frames captured yet. Connect to observe ML-DSA-87 challenges,
                      1568-byte ML-KEM-1024 ciphertexts, 24-byte nonces, and bound AADs crossing the
                      relay.
                    </div>
                  ) : (
                    wireEvents.map((ev) => {
                      let boundAad: string | null = null;
                      if (ev.type === 'msg') {
                        const env = (ev.payload as { envelope?: WireEnvelope }).envelope;
                        if (env && env.v === 2) {
                          try {
                            boundAad = formatCanonicalAad(env);
                          } catch {
                            boundAad = null;
                          }
                        }
                      }
                      return (
                        <div key={ev.id} className="wire-item">
                          <div className="wire-item-head">
                            <span className={`wire-dir ${ev.direction}`}>{ev.direction}</span>
                            <span className="muted">
                              {ev.bytes.toLocaleString()} B · {formatTime(ev.ts)}
                            </span>
                          </div>
                          <div className="wire-summary">{ev.summary}</div>
                          {boundAad && <div className="wire-aad">AAD: {boundAad}</div>}
                          <pre className="wire-pre">{compactWirePayload(ev.payload)}</pre>
                        </div>
                      );
                    })
                  )}
                </div>
              </aside>
            )}
          </div>
        </main>
      </div>

      {/* Identity QR & Signed Bundle Modal */}
      {modal === 'identity-qr' && (
        <div className="modal-backdrop" onClick={() => setModal(null)}>
          <div className="modal-card reticle-host" onClick={(e) => e.stopPropagation()}>
            <Reticle />
            <div className="modal-head">
              <h3>Signed Identity Bundle — {identity.userId}</h3>
              <button className="btn btn-icon" onClick={() => setModal(null)}>
                <CloseIcon size={16} />
              </button>
            </div>
            <div className="qr-frame">
              {qrDataUrl && <img src={qrDataUrl} alt="Identity verification QR code" />}
              <div
                className="fingerprint-lines"
                style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5, textAlign: 'center', color: 'var(--azure-hi)' }}
              >
                <span>{splitFingerprintLines(myFingerprint)[0]}</span>
                <span>{splitFingerprintLines(myFingerprint)[1]}</span>
              </div>
            </div>
            <div className="field">
              <label>ML-DSA-87 Signed Bundle JSON (ML-KEM-1024 + X25519 + Signature)</label>
              <textarea
                readOnly
                rows={5}
                className="mono"
                value={JSON.stringify(myBundle)}
              />
            </div>
            <div className="btn-row">
              <button
                className="btn chip on"
                onClick={() => void copyText('bundle', JSON.stringify(myBundle))}
              >
                {copiedFlag === 'bundle' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
                {copiedFlag === 'bundle' ? 'Copied Signed Bundle' : 'Copy Signed Bundle JSON'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Safety Number Compare QR Modal */}
      {modal === 'safety-qr' && safetyNumber && peerBundle && (
        <div className="modal-backdrop" onClick={() => setModal(null)}>
          <div className="modal-card reticle-host" onClick={(e) => e.stopPropagation()}>
            <Reticle />
            <div className="modal-head">
              <h3>Compare Safety Number with {peerBundle.userId}</h3>
              <button className="btn btn-icon" onClick={() => setModal(null)}>
                <CloseIcon size={16} />
              </button>
            </div>
            <div className="qr-frame">
              {qrDataUrl && <img src={qrDataUrl} alt="Safety number QR code" />}
              <div className="safety-grid" style={{ width: '100%' }}>
                {safetyNumber.blocks.map((block, idx) => (
                  <span key={idx} className="safety-block">
                    {block}
                  </span>
                ))}
              </div>
              <div className="muted" style={{ textAlign: 'center' }}>
                Both peers independently compute identical SHA-384 blocks from sorted ML-DSA-87
                identity keys. Compare in person or over a trusted voice channel.
              </div>
            </div>
            <button
              className={isSafetyVerified ? 'btn btn-mint' : 'btn chip on'}
              onClick={() => {
                toggleSafetyVerified();
                setModal(null);
              }}
            >
              <CheckIcon size={14} />
              {isSafetyVerified ? 'Unmark Verified' : 'Confirm Match & Mark Verified'}
            </button>
          </div>
        </div>
      )}

      {/* Export Encrypted Vault Modal */}
      {modal === 'vault-export' && (
        <div className="modal-backdrop" onClick={() => setModal(null)}>
          <div className="modal-card reticle-host" onClick={(e) => e.stopPropagation()}>
            <Reticle />
            <div className="modal-head">
              <h3>Export Encrypted Identity Vault</h3>
              <button className="btn btn-icon" onClick={() => setModal(null)}>
                <CloseIcon size={16} />
              </button>
            </div>
            <p className="muted" style={{ margin: 0 }}>
              Keys are never written to localStorage. Export an encrypted backup protected with
              PBKDF2-SHA-384 (200,000 iterations) and AES-256-GCM.
            </p>
            <div className="field">
              <label htmlFor="vault-export-pass">Passphrase (minimum 8 characters)</label>
              <input
                id="vault-export-pass"
                type="password"
                value={vaultPassphrase}
                onChange={(e) => setVaultPassphrase(e.target.value)}
                placeholder="Enter strong passphrase"
              />
            </div>
            {vaultStatus && (
              <div className={`notice ${vaultStatus.kind}`}>{vaultStatus.msg}</div>
            )}
            <button
              className="btn chip on"
              disabled={vaultBusy || vaultPassphrase.length < 8}
              onClick={() => void handleExportVault()}
            >
              <DownloadIcon size={14} />
              {vaultBusy ? 'Deriving PBKDF2-SHA-384 Key...' : 'Encrypt & Download Vault JSON'}
            </button>
          </div>
        </div>
      )}

      {/* Import Encrypted Vault Modal */}
      {modal === 'vault-import' && (
        <div className="modal-backdrop" onClick={() => setModal(null)}>
          <div className="modal-card reticle-host" onClick={(e) => e.stopPropagation()}>
            <Reticle />
            <div className="modal-head">
              <h3>Import Encrypted Identity Vault</h3>
              <button className="btn btn-icon" onClick={() => setModal(null)}>
                <CloseIcon size={16} />
              </button>
            </div>
            <div className="field">
              <label htmlFor="vault-file">Select .cocoon-v2.vault.json file</label>
              <input id="vault-file" type="file" accept=".json,application/json" onChange={handleVaultFileSelect} />
            </div>
            <div className="field">
              <label htmlFor="vault-json">Or paste encrypted vault JSON</label>
              <textarea
                id="vault-json"
                rows={4}
                className="mono"
                value={vaultImportText}
                onChange={(e) => setVaultImportText(e.target.value)}
                placeholder='{"format":"cocoon-vault-v2",...}'
              />
            </div>
            <div className="field">
              <label htmlFor="vault-import-pass">Vault Passphrase</label>
              <input
                id="vault-import-pass"
                type="password"
                value={vaultPassphrase}
                onChange={(e) => setVaultPassphrase(e.target.value)}
                placeholder="Enter passphrase"
              />
            </div>
            {vaultStatus && (
              <div className={`notice ${vaultStatus.kind}`}>{vaultStatus.msg}</div>
            )}
            <button
              className="btn chip on"
              disabled={vaultBusy || !vaultImportText.trim() || !vaultPassphrase}
              onClick={() => void handleImportVault()}
            >
              <UploadIcon size={14} />
              {vaultBusy ? 'Decrypting Vault...' : 'Unlock Identity into RAM'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
