import React, { useEffect, useState } from 'react';
import type { ChatMessage } from '../engine/session';
import {
  exportArchivePassphraseWasm,
  exportArchiveRecoveryWasm,
  generateRecoverySecretWasm,
  openArchiveWasm,
  type ArchivePayload,
  type RoomAttachment,
} from '../engine/wasm';
import {
  AlertIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  DownloadIcon,
  FileIcon,
  LockIcon,
  ShieldCheckIcon,
  UploadIcon,
} from './Icons';

interface ArchiveModalProps {
  mode: 'export' | 'view';
  roomName?: string;
  participants?: string[];
  messages?: ChatMessage[];
  onStartNewRoomFromArchive?: (archive: ArchivePayload, selectedIndices: number[]) => void;
  onClose: () => void;
}

const UNSAFE_NAME_CHARS_RE =
  /[\u0000-\u001F\u007F\u061C\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
const RESERVED_WIN_NAMES = new Set([
  'CON', 'PRN', 'AUX', 'NUL',
  'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
  'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9',
]);

function sanitizeDownloadName(raw: string): string {
  const base = raw.split(/[\\/]/).pop() ?? '';
  let clean = base
    .replace(UNSAFE_NAME_CHARS_RE, '')
    .replace(/[\\/:*?"<>|]/g, '_')
    .replace(/\.{2,}/g, '.')
    .replace(/^[.\s]+|[.\s]+$/g, '')
    .slice(0, 120);
  if (!clean) return 'cocoon-file.bin';
  const stem = clean.split('.')[0]?.toUpperCase() ?? '';
  if (RESERVED_WIN_NAMES.has(stem)) clean = `file_${clean}`;
  return clean;
}

function assessPassphrase(p: string): { cls: string; label: string } {
  if (p.length < 8) return { cls: 'state--err', label: 'Too short (minimum 8 characters)' };
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((re) => re.test(p)).length;
  if (p.length >= 16 && classes >= 3) {
    return { cls: 'state--ok', label: 'Strong passphrase' };
  }
  if (p.length >= 12 && classes >= 2) {
    return { cls: 'state--wait', label: 'Fair — 16+ characters or recovery secret recommended' };
  }
  return { cls: 'state--err', label: 'Weak — vulnerable to offline dictionary cracking; use 16+ chars or recovery secret' };
}

function downloadAttachment(att: RoomAttachment) {
  try {
    const bin = atob(att.data_b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = sanitizeDownloadName(att.name);
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    // ignore malformed attachment
  }
}

export function ArchiveModal({
  mode,
  roomName = 'Private Room',
  participants = [],
  messages = [],
  onStartNewRoomFromArchive,
  onClose,
}: ArchiveModalProps) {
  const [protectWith, setProtectWith] = useState<'passphrase' | 'recovery'>('passphrase');
  const [passphrase, setPassphrase] = useState('');
  const [recoverySecret, setRecoverySecret] = useState('');
  const [copiedRecovery, setCopiedRecovery] = useState(false);
  const [status, setStatus] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const exportablePool = messages.filter((m) => m.kind === 'in' || m.kind === 'out');
  const [selectedExportIds, setSelectedExportIds] = useState<Set<string>>(
    () => new Set(exportablePool.map((m) => m.id)),
  );

  // Offline viewer & continuation state
  const [rawArchiveText, setRawArchiveText] = useState('');
  const [unlockSecret, setUnlockSecret] = useState('');
  const [opened, setOpened] = useState<ArchivePayload | null>(null);
  const [selectedContinueIndices, setSelectedContinueIndices] = useState<Set<number>>(new Set());

  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const ensureRecovery = () => {
    if (!recoverySecret) {
      setRecoverySecret(generateRecoverySecretWasm());
    }
  };

  const handleExport = () => {
    setStatus(null);
    const exportableMessages = exportablePool
      .filter((m) => selectedExportIds.has(m.id))
      .map((m) => ({
        sender_name: m.senderName ?? (m.kind === 'out' ? 'You' : 'Participant'),
        text: m.text,
        sent_at_ms: m.ts,
        ...(m.attachment ? { attachment: m.attachment } : {}),
      }));

    const payload: ArchivePayload = {
      room_name: roomName,
      exported_at_ms: Date.now(),
      participants,
      messages: exportableMessages,
    };

    try {
      const archiveJson =
        protectWith === 'passphrase'
          ? exportArchivePassphraseWasm(payload, passphrase)
          : exportArchiveRecoveryWasm(payload, recoverySecret);

      const url = URL.createObjectURL(new Blob([archiveJson], { type: 'application/json' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = `cocoon-archive-${Date.now()}.cocoon`;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);

      setPassphrase('');
      setRecoverySecret('');
      setStatus({
        kind: 'ok',
        text: `Encrypted archive saved (${exportableMessages.length} messages). No live room keys were exported.`,
      });
    } catch (err) {
      setStatus({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to create encrypted archive.',
      });
    }
  };

  const handleFileSelect = (ev: React.ChangeEvent<HTMLInputElement>) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setRawArchiveText(reader.result);
        setStatus(null);
      }
    };
    reader.readAsText(file);
    ev.target.value = '';
  };

  const handleUnlock = () => {
    setStatus(null);
    try {
      const decoded = openArchiveWasm(rawArchiveText, unlockSecret.trim());
      setOpened(decoded);
      setSelectedContinueIndices(new Set(decoded.messages.map((_, i) => i)));
      setUnlockSecret('');
    } catch (err) {
      setOpened(null);
      setStatus({
        kind: 'err',
        text:
          err instanceof Error
            ? `Could not open archive: ${err.message}`
            : 'Wrong password/recovery secret or tampered archive.',
      });
    }
  };

  const title =
    mode === 'export'
      ? 'Save encrypted copy (.cocoon)'
      : opened
        ? opened.room_name || 'Saved conversation'
        : 'Open encrypted archive (.cocoon)';

  return (
    <div className="scrim" onClick={onClose}>
      <section
        className={opened ? 'dialog dialog--wide' : 'dialog'}
        role="dialog"
        aria-modal="true"
        aria-labelledby="archive-dlg-title"
        onClick={(e) => e.stopPropagation()}
      >
        <header>
          <h2 className="h2" id="archive-dlg-title">
            {title}
          </h2>
          <button
            type="button"
            className="btn btn--icon btn--quiet"
            onClick={onClose}
            aria-label="Close"
          >
            <CloseIcon />
          </button>
        </header>

        {mode === 'export' ? (
          <>
            <p className="callout callout--warn">
              <AlertIcon />
              <span>
                There is no password recovery. If you lose your passphrase or recovery secret, this
                copy cannot be opened. Saved copies are not deleted when the room expires.
              </span>
            </p>

            <fieldset className="group">
              <legend className="label">Protection</legend>
              <label className="choice">
                <input
                  type="radio"
                  name="archiveProtect"
                  checked={protectWith === 'passphrase'}
                  onChange={() => setProtectWith('passphrase')}
                />
                <b>Passphrase</b>
                <span className="hint">
                  You choose it. At least 8 characters. Argon2id + XChaCha20-Poly1305.
                </span>
              </label>
              <label className="choice">
                <input
                  type="radio"
                  name="archiveProtect"
                  checked={protectWith === 'recovery'}
                  onChange={() => {
                    setProtectWith('recovery');
                    ensureRecovery();
                  }}
                />
                <b>Generated 256-bit recovery secret</b>
                <span className="hint">
                  Made on this computer inside WASM memory. Keep it somewhere safe.
                </span>
              </label>
            </fieldset>

            {protectWith === 'passphrase' ? (
              <div className="field">
                <label className="label" htmlFor="archive-pass">
                  Archive passphrase
                </label>
                <input
                  id="archive-pass"
                  type="password"
                  className="input"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="At least 8 characters (16+ recommended)"
                  autoFocus
                />
                {passphrase.length > 0 && (() => {
                  const s = assessPassphrase(passphrase);
                  return (
                    <p className="status">
                      <span className={`state ${s.cls}`}>{s.label}</span>
                    </p>
                  );
                })()}
              </div>
            ) : (
              <div className="field">
                <label className="label" htmlFor="archive-rec">
                  Save this recovery secret before exporting
                </label>
                <textarea
                  id="archive-rec"
                  readOnly
                  className="input input--data"
                  value={recoverySecret}
                />
                <div>
                  <button
                    type="button"
                    className="btn btn--sm"
                    onClick={() => {
                      void navigator.clipboard.writeText(recoverySecret);
                      setCopiedRecovery(true);
                      window.setTimeout(() => setCopiedRecovery(false), 1800);
                    }}
                  >
                    {copiedRecovery ? <CheckIcon /> : <CopyIcon />}
                    {copiedRecovery ? 'Recovery secret copied' : 'Copy recovery secret'}
                  </button>
                </div>
              </div>
            )}

            {exportablePool.length > 0 && (
              <fieldset className="group">
                <legend className="label">
                  Messages and files to include ({selectedExportIds.size} of {exportablePool.length})
                </legend>
                <div className="archive-select-list">
                  {exportablePool.map((m) => (
                    <label key={m.id} className="choice">
                      <input
                        type="checkbox"
                        checked={selectedExportIds.has(m.id)}
                        onChange={(e) => {
                          const next = new Set(selectedExportIds);
                          if (e.target.checked) next.add(m.id);
                          else next.delete(m.id);
                          setSelectedExportIds(next);
                        }}
                      />
                      <span>
                        <b>{m.senderName ?? 'Participant'}:</b>{' '}
                        {m.text
                          ? m.text.slice(0, 72)
                          : m.attachment
                            ? `[File: ${m.attachment.name}]`
                            : ''}
                      </span>
                    </label>
                  ))}
                </div>
              </fieldset>
            )}

            <footer>
              <button
                type="button"
                className="btn btn--primary btn--lg btn--block"
                disabled={
                  protectWith === 'passphrase' ? passphrase.length < 8 : recoverySecret.length < 64
                }
                onClick={handleExport}
              >
                <DownloadIcon /> Download encrypted .cocoon archive
              </button>
            </footer>
          </>
        ) : !opened ? (
          <>
            <p className="sm muted">
              Opens entirely offline on this computer. Read-only; no external links or images are
              loaded.
            </p>
            <div className="field">
              <label className="label" htmlFor="archive-file">
                Archive file (.cocoon)
              </label>
              <input
                id="archive-file"
                type="file"
                className="input"
                accept=".cocoon,.json,application/json"
                onChange={handleFileSelect}
              />
            </div>
            <div className="field">
              <label className="label" htmlFor="archive-secret">
                Passphrase or recovery secret
              </label>
              <input
                id="archive-secret"
                type="password"
                className="input"
                value={unlockSecret}
                onChange={(e) => setUnlockSecret(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && rawArchiveText.trim() && unlockSecret.trim()) {
                    handleUnlock();
                  }
                }}
                placeholder="Enter passphrase or 256-bit recovery secret"
              />
            </div>

            <footer>
              <button
                type="button"
                className="btn btn--primary btn--lg btn--block"
                disabled={!rawArchiveText.trim() || !unlockSecret.trim()}
                onClick={handleUnlock}
              >
                <LockIcon /> Decrypt and view offline
              </button>
            </footer>
          </>
        ) : (
          <>
            <p className="status">
              <span className="state state--ok">Decrypted on this computer</span>
              <span>Read-only</span>
              <span>Offline</span>
              <span className="data">
                Exported {new Date(opened.exported_at_ms).toLocaleString()} ·{' '}
                {opened.messages.length} message(s)
              </span>
            </p>

            {onStartNewRoomFromArchive && (
              <p className="hint">
                Starting a new room creates fresh encryption keys and invitations. Selected messages
                appear locally for context only and are never sent to the new room.
              </p>
            )}

            <div className="transcript">
              {opened.messages.length === 0 ? (
                <p className="notice">This archive contains no messages.</p>
              ) : (
                opened.messages.map((m, idx) => (
                  <article key={idx} className="msg msg--in">
                    <div className="msg-meta">
                      {onStartNewRoomFromArchive ? (
                        <label className="row">
                          <input
                            type="checkbox"
                            checked={selectedContinueIndices.has(idx)}
                            onChange={(e) => {
                              const next = new Set(selectedContinueIndices);
                              if (e.target.checked) next.add(idx);
                              else next.delete(idx);
                              setSelectedContinueIndices(next);
                            }}
                          />
                          <span>{m.sender_name}</span>
                        </label>
                      ) : (
                        <span>{m.sender_name}</span>
                      )}
                      <time>{new Date(m.sent_at_ms).toLocaleString()}</time>
                    </div>
                    {m.text && <p className="msg-text">{m.text}</p>}
                    {m.attachment && (
                      <div className="msg-link">
                        <span className="drop-name sm">
                          <FileIcon /> {m.attachment.name}
                        </span>
                        <button
                          type="button"
                          className="btn btn--sm"
                          onClick={() => downloadAttachment(m.attachment!)}
                        >
                          <DownloadIcon /> Extract
                        </button>
                      </div>
                    )}
                  </article>
                ))
              )}
            </div>

            <footer>
              <button
                type="button"
                className="btn btn--lg"
                onClick={() => {
                  setOpened(null);
                  setRawArchiveText('');
                }}
              >
                <UploadIcon /> Open another
              </button>
              <button type="button" className="btn btn--lg" onClick={onClose}>
                Close
              </button>
              {onStartNewRoomFromArchive && (
                <button
                  type="button"
                  className="btn btn--primary btn--lg"
                  onClick={() => {
                    const chosen = Array.from(selectedContinueIndices).sort((a, b) => a - b);
                    onStartNewRoomFromArchive(opened, chosen);
                    onClose();
                  }}
                >
                  Start a new room from this conversation
                </button>
              )}
            </footer>
          </>
        )}

        {status && (
          <p className={`callout callout--${status.kind}`} role="status">
            {status.kind === 'ok' ? <ShieldCheckIcon /> : <AlertIcon />}
            <span>{status.text}</span>
          </p>
        )}
      </section>
    </div>
  );
}
