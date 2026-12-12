import React, { useState } from 'react';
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

function downloadAttachment(att: RoomAttachment) {
  try {
    const bin = atob(att.data_b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = att.name.replace(/[\\/:*?"<>|]/g, '_');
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

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={mode === 'export' ? 'Save encrypted copy' : 'Open encrypted archive'}
      onClick={onClose}
    >
      <div className="modal-card modal-wide" onClick={(e) => e.stopPropagation()}>
        <div className="panel-row">
          <h3>
            {mode === 'export' ? 'Save encrypted copy (.cocoon)' : 'Open encrypted archive (.cocoon)'}
          </h3>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close dialog">
            <CloseIcon size={15} />
          </button>
        </div>

        {mode === 'export' ? (
          <>
            <div className="callout warn">
              <AlertIcon size={15} />
              <span>
                There is no password recovery. If you lose your password or recovery secret, this
                archive cannot be opened. Room expiration will not delete exported files.
              </span>
            </div>

            <fieldset className="radio-fieldset">
              <legend>Protection method</legend>
              <label className="radio-row">
                <input
                  type="radio"
                  name="archiveProtect"
                  checked={protectWith === 'passphrase'}
                  onChange={() => setProtectWith('passphrase')}
                />
                <span>
                  <strong>Passphrase (Argon2id + XChaCha20-Poly1305)</strong>
                  <small>Choose a passphrase of at least 8 characters.</small>
                </span>
              </label>
              <label className="radio-row">
                <input
                  type="radio"
                  name="archiveProtect"
                  checked={protectWith === 'recovery'}
                  onChange={() => {
                    setProtectWith('recovery');
                    ensureRecovery();
                  }}
                />
                <span>
                  <strong>Generated 256-bit recovery secret</strong>
                  <small>High-entropy key generated locally inside WASM memory.</small>
                </span>
              </label>
            </fieldset>

            {protectWith === 'passphrase' ? (
              <div className="field">
                <label htmlFor="archive-pass">Archive passphrase</label>
                <input
                  id="archive-pass"
                  type="password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="At least 8 characters…"
                  autoFocus
                />
              </div>
            ) : (
              <div className="field">
                <label htmlFor="archive-rec">Save this recovery secret before exporting</label>
                <textarea
                  id="archive-rec"
                  rows={2}
                  readOnly
                  className="mono-input"
                  value={recoverySecret}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    void navigator.clipboard.writeText(recoverySecret);
                    setCopiedRecovery(true);
                    window.setTimeout(() => setCopiedRecovery(false), 1800);
                  }}
                >
                  {copiedRecovery ? <CheckIcon size={13} /> : <CopyIcon size={13} />}
                  {copiedRecovery ? 'Recovery secret copied' : 'Copy recovery secret'}
                </button>
              </div>
            )}

            {exportablePool.length > 0 && (
              <div className="field">
                <label>
                  Select messages &amp; attachments to include ({selectedExportIds.size} of{' '}
                  {exportablePool.length})
                </label>
                <div className="archive-select-list">
                  {exportablePool.map((m) => (
                    <label key={m.id} className="checkbox-row archive-select-row">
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
                        <strong>{m.senderName ?? 'Participant'}:</strong>{' '}
                        {m.text ? m.text.slice(0, 64) : m.attachment ? `[File: ${m.attachment.name}]` : ''}
                      </span>
                    </label>
                  ))}
                </div>
              </div>
            )}

            <button
              type="button"
              className="btn btn-primary btn-lg"
              disabled={
                protectWith === 'passphrase' ? passphrase.length < 8 : recoverySecret.length < 64
              }
              onClick={handleExport}
            >
              <DownloadIcon size={14} /> Download encrypted .cocoon archive
            </button>
          </>
        ) : !opened ? (
          <>
            <p className="caption">
              Opens entirely offline inside Rust/WASM. Read-only; no external links or images are
              fetched.
            </p>
            <div className="field">
              <label htmlFor="archive-file">Select .cocoon archive file</label>
              <input
                id="archive-file"
                type="file"
                accept=".cocoon,.json,application/json"
                onChange={handleFileSelect}
              />
            </div>
            <div className="field">
              <label htmlFor="archive-secret">Passphrase or recovery secret</label>
              <input
                id="archive-secret"
                type="password"
                value={unlockSecret}
                onChange={(e) => setUnlockSecret(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') handleUnlock();
                }}
                placeholder="Enter passphrase or 256-bit recovery secret…"
              />
            </div>
            {exportablePool.length > 0 && (
              <div className="field">
                <label>
                  Select messages &amp; attachments to include ({selectedExportIds.size} of{' '}
                  {exportablePool.length})
                </label>
                <div className="archive-select-list">
                  {exportablePool.map((m) => (
                    <label key={m.id} className="checkbox-row archive-select-row">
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
                        <strong>{m.senderName ?? 'Participant'}:</strong>{' '}
                        {m.text ? m.text.slice(0, 64) : m.attachment ? `[File: ${m.attachment.name}]` : ''}
                      </span>
                    </label>
                  ))}
                </div>
              </div>
            )}

            <button
              type="button"
              className="btn btn-primary btn-lg"
              disabled={!rawArchiveText.trim() || !unlockSecret.trim()}
              onClick={handleUnlock}
            >
              <LockIcon size={14} /> Decrypt &amp; view offline
            </button>
          </>
        ) : (
          <div className="archive-viewer">
            <div className="panel-row">
              <div>
                <strong>{opened.room_name}</strong>
                <div className="caption">
                  Read-only offline copy · Exported {new Date(opened.exported_at_ms).toLocaleString()} ·{' '}
                  {opened.messages.length} message(s)
                </div>
              </div>
              <div className="btn-group">
                {onStartNewRoomFromArchive && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => {
                      const chosen = Array.from(selectedContinueIndices).sort((a, b) => a - b);
                      onStartNewRoomFromArchive(opened, chosen);
                      onClose();
                    }}
                  >
                    Start a new room from this conversation
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setOpened(null);
                    setRawArchiveText('');
                  }}
                >
                  <UploadIcon size={12} /> Open another
                </button>
              </div>
            </div>

            {onStartNewRoomFromArchive && (
              <p className="caption">
                Starting a new room creates fresh encryption keys and invitations. Selected messages
                appear locally for context only and are never sent to the new room.
              </p>
            )}

            <div className="archive-list">
              {opened.messages.length === 0 ? (
                <p className="caption">This archive contains no messages.</p>
              ) : (
                opened.messages.map((m, idx) => (
                  <article key={idx} className="archive-msg">
                    <div className="msg-head">
                      <label className="checkbox-row">
                        {onStartNewRoomFromArchive && (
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
                        )}
                        <span className="msg-author">{m.sender_name}</span>
                      </label>
                      <span className="msg-time">{new Date(m.sent_at_ms).toLocaleString()}</span>
                    </div>
                    {m.text && <p className="msg-text">{m.text}</p>}
                    {m.attachment && (
                      <div className="attachment-meta">
                        <span className="attachment-name">
                          <FileIcon size={13} /> {m.attachment.name}
                        </span>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => downloadAttachment(m.attachment!)}
                        >
                          <DownloadIcon size={12} /> Extract
                        </button>
                      </div>
                    )}
                  </article>
                ))
              )}
            </div>
          </div>
        )}

        {status && (
          <div className={`callout ${status.kind}`} role="status">
            <span>{status.text}</span>
          </div>
        )}
      </div>
    </div>
  );
}
