import React, { useEffect, useRef, useState } from 'react';
import {
  MAX_ATTACHMENT_BYTES,
  type FileTransferItem,
  type PendingApproval,
  type SessionState,
} from '../engine/session';
import type { RoomAttachment, RoomMemberPublic, SafetyNumber } from '../engine/wasm';
import {
  AlertIcon,
  CloseIcon,
  CocoonArchMark,
  DownloadIcon,
  FileIcon,
  LockIcon,
  PaperclipIcon,
  SendIcon,
  ShareLinkIcon,
  ShieldCheckIcon,
  SlidersIcon,
} from './Icons';
import { TourTooltip, type TourStep } from './TourTooltip';

const SAFE_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);
const EXTERNAL_REF_RE = /\b(?:https?:\/\/[^\s<>"]+|magnet:\?xt=urn:[^\s<>"]+)/gi;
const MAGNET_STRICT_RE =
  /^magnet:\?xt=urn:[a-z0-9]+:[a-zA-Z0-9._-]+(?:&[a-zA-Z0-9._~%-]+=[a-zA-Z0-9._~%+:/-]*)*$/i;
const UNSAFE_UI_CHARS_RE = /[\u0000-\u001F\u007F\u061C\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
const UNSAFE_UI_CHARS_TEST_RE = /[\u0000-\u001F\u007F\u061C\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;
const RESERVED_WIN_NAMES = new Set([
  'CON', 'PRN', 'AUX', 'NUL',
  'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
  'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9',
]);

function sanitizeDownloadFilename(raw: string): string {
  const base = raw.split(/[\\/]/).pop() ?? '';
  let clean = base
    .replace(UNSAFE_UI_CHARS_RE, '')
    .replace(/[\\/:*?"<>|]/g, '_')
    .replace(/\.{2,}/g, '.')
    .replace(/^[.\s]+|[.\s]+$/g, '')
    .slice(0, 120);
  if (!clean) return 'cocoon-file.bin';
  const stem = clean.split('.')[0]?.toUpperCase() ?? '';
  if (RESERVED_WIN_NAMES.has(stem)) clean = `file_${clean}`;
  return clean;
}

function isSafeExternalUrl(raw: string): boolean {
  if (!raw || raw.length > 2048 || UNSAFE_UI_CHARS_TEST_RE.test(raw) || /\s/.test(raw)) {
    return false;
  }
  if (raw.toLowerCase().startsWith('magnet:')) {
    return MAGNET_STRICT_RE.test(raw);
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    if (!parsed.hostname || parsed.username || parsed.password) return false;
    return true;
  } catch {
    return false;
  }
}

function inspectExternalUrl(raw: string): { isHomograph: boolean; asciiHost: string } {
  if (raw.toLowerCase().startsWith('magnet:')) {
    return { isHomograph: false, asciiHost: '' };
  }
  try {
    const parsed = new URL(raw);
    const asciiHost = parsed.hostname;
    const isHomograph =
      asciiHost.toLowerCase().includes('xn--') || /[^\x20-\x7E]/.test(raw);
    return { isHomograph, asciiHost };
  } catch {
    return { isHomograph: false, asciiHost: '' };
  }
}

function matchesImageMagic(bytes: Uint8Array, mime: string): boolean {
  if (bytes.length < 12) return false;
  switch (mime.toLowerCase()) {
    case 'image/png':
      return bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
    case 'image/jpeg':
      return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
    case 'image/gif':
      return (
        bytes[0] === 0x47 &&
        bytes[1] === 0x49 &&
        bytes[2] === 0x46 &&
        bytes[3] === 0x38 &&
        (bytes[4] === 0x37 || bytes[4] === 0x39) &&
        bytes[5] === 0x61
      );
    case 'image/webp':
      return (
        bytes[0] === 0x52 &&
        bytes[1] === 0x49 &&
        bytes[2] === 0x46 &&
        bytes[3] === 0x46 &&
        bytes[8] === 0x57 &&
        bytes[9] === 0x45 &&
        bytes[10] === 0x42 &&
        bytes[11] === 0x50
      );
    default:
      return false;
  }
}

function formatCountdown(expiresAtMs: number, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((expiresAtMs - nowMs) / 1000));
  if (diffSec === 0) return 'Expired';
  const hrs = Math.floor(diffSec / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  const secs = diffSec % 60;
  return hrs > 0
    ? `${hrs}h ${String(mins).padStart(2, '0')}m`
    : `${mins}m ${String(secs).padStart(2, '0')}s`;
}

function formatClock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function extractExternalRefs(text: string): string[] {
  const matches = text.match(EXTERNAL_REF_RE) ?? [];
  const clean: string[] = [];
  for (const m of matches) {
    const trimmed = m.replace(/[.,);\]>]+$/, '');
    if (isSafeExternalUrl(trimmed) && !clean.includes(trimmed)) {
      clean.push(trimmed);
      if (clean.length >= 4) break;
    }
  }
  return clean;
}

function base64ToBlobUrl(b64: string, mime: string, requireImageMagic = false): string | null {
  try {
    const bin = atob(b64);
    if (requireImageMagic && bin.length > MAX_ATTACHMENT_BYTES) return null;
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    if (requireImageMagic && !matchesImageMagic(bytes, mime)) return null;
    return URL.createObjectURL(new Blob([bytes], { type: mime }));
  } catch {
    return null;
  }
}

function SafeAttachment({
  attachment,
  onTrackUrl,
  onRevokeUrl,
}: {
  attachment: RoomAttachment;
  onTrackUrl: (url: string) => string;
  onRevokeUrl: (url: string) => void;
}) {
  const isSafeImage = SAFE_IMAGE_MIMES.has(attachment.mime.toLowerCase());
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);

  useEffect(() => {
    if (!isSafeImage) return;
    const url = base64ToBlobUrl(attachment.data_b64, attachment.mime, true);
    if (url) onTrackUrl(url);
    setPreviewUrl(url);
    return () => {
      if (url) onRevokeUrl(url);
    };
  }, [attachment.data_b64, attachment.mime, isSafeImage, onTrackUrl, onRevokeUrl]);

  const download = () => {
    const url = base64ToBlobUrl(attachment.data_b64, 'application/octet-stream');
    if (!url) return;
    const a = document.createElement('a');
    a.href = url;
    a.download = sanitizeDownloadFilename(attachment.name);
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="msg-attachment">
      {previewUrl && <img className="msg-attachment-img" src={previewUrl} alt={attachment.name} />}
      <div className="row between">
        <span className="drop-name sm">
          <FileIcon /> {attachment.name} ({formatBytes(attachment.size)})
        </span>
        <button type="button" className="btn btn--sm" onClick={download}>
          <DownloadIcon /> Save
        </button>
      </div>
    </div>
  );
}

function TransferCard({
  item,
  onAccept,
  onDecline,
  onCancel,
  onSave,
}: {
  item: FileTransferItem;
  onAccept: (id: string) => void;
  onDecline: (id: string) => void;
  onCancel: (id: string) => void;
  onSave: (id: string) => void;
}) {
  const pct =
    item.totalBytes > 0
      ? Math.min(100, Math.round((item.transferredBytes / item.totalBytes) * 100))
      : item.status === 'complete'
        ? 100
        : 0;
  const isErr =
    item.status === 'error' ||
    item.status === 'cancelled' ||
    item.status === 'sender-disconnected';

  return (
    <article className={`drop drop--${item.direction}${isErr ? ' drop--err' : ''}`}>
      <div>
        <p className="drop-name">
          <FileIcon /> {item.fileName}
        </p>
        <p className="sm muted">
          {formatBytes(item.totalBytes)} ·{' '}
          {item.direction === 'out' ? 'Sending' : `From ${item.peerName}`} ·{' '}
          <b>{item.statusText}</b>
          {item.status === 'transferring' ? ` (${pct}%)` : ''}
        </p>
      </div>

      <div className="row">
        {item.direction === 'in' && item.status === 'offered' && (
          <>
            <button
              type="button"
              className="btn btn--sm btn--accent"
              onClick={() => onAccept(item.transferId)}
            >
              Accept
            </button>
            <button
              type="button"
              className="btn btn--sm"
              onClick={() => onDecline(item.transferId)}
            >
              Decline
            </button>
          </>
        )}
        {(item.status === 'waiting' || item.status === 'transferring') && (
          <button
            type="button"
            className="btn btn--sm btn--danger"
            onClick={() => onCancel(item.transferId)}
          >
            Cancel
          </button>
        )}
        {item.status === 'complete' && item.downloadReady && (
          <button
            type="button"
            className="btn btn--sm btn--accent"
            onClick={() => onSave(item.transferId)}
          >
            <DownloadIcon /> Save file
          </button>
        )}
      </div>

      {item.status === 'transferring' && (
        <progress value={pct} max={100} aria-label={`${item.fileName} transfer progress`} />
      )}
    </article>
  );
}

interface RoomViewProps {
  state: SessionState;
  tourStep: TourStep | null;
  peopleOpen: boolean;
  advancedOpen: boolean;
  advancedDrawer?: React.ReactNode;
  onDismissTour: () => void;
  onAdvanceTour: () => void;
  onReplayTour: () => void;
  onOpenInvite: () => void;
  onSaveArchive: () => void;
  onTogglePeople: () => void;
  onToggleAdvanced: () => void;
  onSendMessage: (text: string, attachment?: RoomAttachment | null) => boolean;
  onOfferFile: (file: File) => void;
  onAcceptFile: (transferId: string) => void;
  onDeclineFile: (transferId: string) => void;
  onCancelFile: (transferId: string) => void;
  onSaveTransfer: (transferId: string) => void;
  onLockSession: () => void;
  onRenameSelf: (name: string) => void;
  onApprovePending: (item: PendingApproval) => void;
  onDenyPending: (memberId: string) => void;
  onRemoveMember: (member: RoomMemberPublic) => void;
  onGetSafetyNumber: (memberId: string) => SafetyNumber | null;
  onLeave: (terminateIfHost: boolean) => void;
  onTrackObjectUrl: (url: string) => string;
  onRevokeObjectUrl: (url: string) => void;
}

function honestStatus(state: SessionState): { cls: string; text: string } {
  if (state.phase === 'locked') {
    return { cls: 'state--err', text: 'Session locked' };
  }
  if (state.phase === 'expired' || state.room?.terminated) {
    return { cls: 'state--err', text: 'Room expired' };
  }
  if (state.connectionStatus === 'reconnecting') {
    return { cls: 'state--wait', text: 'Reconnecting' };
  }
  if (state.phase === 'joining' || state.connectionStatus === 'connecting') {
    return { cls: 'state--wait', text: 'Connecting' };
  }
  if (state.connectionStatus === 'error') {
    return { cls: 'state--err', text: 'Disconnected' };
  }
  return { cls: 'state--ok', text: 'Encrypted' };
}

export function RoomView(props: RoomViewProps) {
  const { state } = props;
  const [draft, setDraft] = useState('');
  const [attachment, setAttachment] = useState<RoomAttachment | null>(null);
  const [renameInput, setRenameInput] = useState('');
  const [dragging, setDragging] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [expandedSafetyId, setExpandedSafetyId] = useState<string | null>(null);
  const [confirmExternalUrl, setConfirmExternalUrl] = useState<string | null>(null);
  const streamEndRef = useRef<HTMLDivElement | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    streamEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [state.messages.length, state.transfers.length]);

  useEffect(() => {
    if (!confirmExternalUrl) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') setConfirmExternalUrl(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [confirmExternalUrl]);

  const statusInfo = honestStatus(state);
  const ended =
    state.phase === 'expired' || state.phase === 'locked' || Boolean(state.room?.terminated);
  const joining = state.phase === 'joining';
  const countdown = state.room ? formatCountdown(state.room.expires_at_ms, nowMs) : '…';
  const me = state.room?.members.find((m) => m.member_id === state.room?.local_member_id);

  const handleSelectedFile = (file: File | null | undefined) => {
    if (!file || ended || joining) return;
    // Small safe images (<= 256 KiB) can attach inline; other files stream via COCOON Drop
    if (file.size <= MAX_ATTACHMENT_BYTES && SAFE_IMAGE_MIMES.has(file.type.toLowerCase())) {
      const reader = new FileReader();
      reader.onload = () => {
        if (reader.result instanceof ArrayBuffer) {
          const bytes = new Uint8Array(reader.result);
          let bin = '';
          for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
          setAttachment({
            name: file.name,
            mime: file.type || 'application/octet-stream',
            size: file.size,
            data_b64: btoa(bin),
          });
        }
      };
      reader.readAsArrayBuffer(file);
      return;
    }
    props.onOfferFile(file);
  };

  const hasBanners =
    Boolean(state.epochSyncWarning) ||
    Boolean(state.room?.is_legacy_v40) ||
    state.pendingApprovals.length > 0;

  return (
    <>
      <div
        className={`room${dragging ? ' drop-active' : ''}`}
        aria-label="Encrypted room"
        onDragOver={(e) => {
          e.preventDefault();
          if (!ended && !joining) setDragging(true);
        }}
        onDragLeave={(e) => {
          if (e.currentTarget === e.target) setDragging(false);
        }}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const file = e.dataTransfer?.files?.[0];
          if (file) handleSelectedFile(file);
        }}
      >
        <header className="room-head">
          <div className="room-id">
            <CocoonArchMark />
            <div>
              <h1 className="room-name">
                {state.room ? state.room.room_name : 'Joining room…'}
              </h1>
              <p className="status">
                <span className={`state ${statusInfo.cls}`}>{statusInfo.text}</span>
                {state.room?.is_legacy_v40 && (
                  <span className="state state--wait">Legacy room protocol</span>
                )}
                {state.room && !ended && <span className="data">Expires in {countdown}</span>}
                {state.reachability.kind !== 'network' && (
                  <span>{state.reachability.label}</span>
                )}
              </p>
            </div>
          </div>

          <nav className="room-actions" aria-label="Room">
            {state.room && (
              <button
                type="button"
                className="btn"
                aria-expanded={props.peopleOpen}
                onClick={props.onTogglePeople}
              >
                People ({state.room.members.length})
              </button>
            )}

            {state.room?.is_host && !ended && (
              <span className={`anchor${props.tourStep === 2 ? ' brackets' : ''}`}>
                <button
                  type="button"
                  className="btn btn--accent"
                  onClick={props.onOpenInvite}
                >
                  <ShareLinkIcon /> Invite
                </button>
                {props.tourStep === 2 && (
                  <TourTooltip
                    step={2}
                    placement="below"
                    onDismiss={props.onDismissTour}
                    onNext={props.onAdvanceTour}
                  />
                )}
              </span>
            )}

            {state.room && (
              <button
                type="button"
                className="btn btn--quiet"
                onClick={props.onSaveArchive}
              >
                <DownloadIcon /> Save encrypted copy
              </button>
            )}

            {!ended && (
              <button
                type="button"
                className="btn btn--quiet"
                onClick={props.onLockSession}
                title="Immediately disconnect, wipe keys, and clear messages from memory"
              >
                <LockIcon /> Lock session
              </button>
            )}

            <button type="button" className="btn btn--quiet" onClick={props.onReplayTour}>
              Help
            </button>

            <button
              type="button"
              className="btn btn--quiet"
              aria-expanded={props.advancedOpen}
              onClick={props.onToggleAdvanced}
            >
              <SlidersIcon /> Advanced
            </button>
          </nav>

          <span className={`anchor${props.tourStep === 3 ? ' brackets' : ''}`}>
            <button
              type="button"
              className="btn btn--danger"
              onClick={() => props.onLeave(Boolean(state.room?.is_host))}
            >
              Leave
            </button>
            {props.tourStep === 3 && (
              <TourTooltip
                step={3}
                placement="below-end"
                onDismiss={props.onDismissTour}
              />
            )}
          </span>
        </header>

        {hasBanners && (
          <div className="room-banners">
            {state.epochSyncWarning && (
              <div className="banner banner--err" role="alert">
                <span>
                  <b>Sync warning:</b> {state.epochSyncWarning}
                </span>
              </div>
            )}

            {state.pendingApprovals.map((p) => (
              <div
                key={p.memberId}
                className="banner"
                role="region"
                aria-label="Pending room request"
              >
                <span>
                  <b>{p.displayName}</b> wants to join
                </span>
                <div className="row">
                  <button
                    type="button"
                    className="btn btn--sm btn--accent"
                    onClick={() => props.onApprovePending(p)}
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    className="btn btn--sm btn--danger"
                    onClick={() => props.onDenyPending(p.memberId)}
                  >
                    Deny
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        <main className="feed" role="log" aria-live="polite">
          {state.messages.map((m) => {
            if (m.kind === 'sys') {
              const levelCls =
                m.level === 'warn'
                  ? ' notice--warn'
                  : m.level === 'err'
                    ? ' notice--err'
                    : '';
              return (
                <p key={m.id} className={`notice${levelCls}`}>
                  {m.text}
                </p>
              );
            }
            const refs = m.text ? extractExternalRefs(m.text) : [];
            return (
              <article
                key={m.id}
                className={`msg msg--${m.kind}${m.localContextOnly ? ' msg--local' : ''}`}
              >
                <div className="msg-meta">
                  <span>{m.senderName ?? 'Participant'}</span>
                  <time>
                    {formatClock(m.ts)}
                    {m.localContextOnly ? ' · Local context only' : ''}
                    {m.kind === 'out' && m.delivered ? ' · Delivered' : ''}
                  </time>
                </div>
                {m.text && <p className="msg-text">{m.text}</p>}
                {refs.map((url) => (
                  <div key={url} className="msg-link">
                    <span className="data">
                      {url.length > 64 ? `${url.slice(0, 60)}…` : url}
                    </span>
                    <button
                      type="button"
                      className="btn btn--sm"
                      onClick={() => setConfirmExternalUrl(url)}
                    >
                      Open outside COCOON
                    </button>
                  </div>
                ))}
                {m.attachment && (
                  <SafeAttachment
                    attachment={m.attachment}
                    onTrackUrl={props.onTrackObjectUrl}
                    onRevokeUrl={props.onRevokeObjectUrl}
                  />
                )}
              </article>
            );
          })}

          {state.transfers.map((item) => (
            <TransferCard
              key={item.transferId}
              item={item}
              onAccept={props.onAcceptFile}
              onDecline={props.onDeclineFile}
              onCancel={props.onCancelFile}
              onSave={props.onSaveTransfer}
            />
          ))}

          <div ref={streamEndRef} />
        </main>

        <div className="composer-wrap">
          {attachment && (
            <div className="composer-pending">
              <span className="drop-name sm">
                <FileIcon /> {attachment.name} ({formatBytes(attachment.size)})
              </span>
              <button
                type="button"
                className="btn btn--icon btn--quiet btn--sm"
                onClick={() => setAttachment(null)}
                aria-label="Remove attachment"
              >
                <CloseIcon />
              </button>
            </div>
          )}
          <form
            className="composer"
            onSubmit={(e) => {
              e.preventDefault();
              if (props.onSendMessage(draft, attachment)) {
                setDraft('');
                setAttachment(null);
              }
            }}
          >
            <input
              ref={fileRef}
              type="file"
              className="sr-only"
              onChange={(e) => {
                handleSelectedFile(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              className="btn btn--icon"
              disabled={ended || joining}
              onClick={() => fileRef.current?.click()}
              title="Attach or share an encrypted file (or drag and drop)"
              aria-label="Attach a file"
            >
              <PaperclipIcon />
            </button>
            <input
              type="text"
              className="input"
              aria-label="Message"
              disabled={ended || joining}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder={
                ended
                  ? 'Room ended — keys wiped'
                  : joining
                    ? 'Connecting…'
                    : 'Write a message or drop a file…'
              }
            />
            <button
              type="submit"
              className="btn"
              disabled={ended || joining || (!draft.trim() && !attachment)}
            >
              <SendIcon /> Send
            </button>
          </form>
        </div>

        {props.peopleOpen && state.room && (
          <aside className="side side--people" aria-label="People">
            <div className="side-head">
              <h2 className="h3">People in this room</h2>
              <button
                type="button"
                className="btn btn--icon btn--quiet"
                onClick={props.onTogglePeople}
                aria-label="Close people"
              >
                <CloseIcon />
              </button>
            </div>
            <div className="side-body">
              <ul>
                {state.room.members.map((m) => {
                  const isMe = m.member_id === state.room!.local_member_id;
                  const safetyOpen = expandedSafetyId === m.member_id;
                  const safety = safetyOpen ? props.onGetSafetyNumber(m.member_id) : null;
                  return (
                    <li key={m.member_id} className="person">
                      {isMe ? (
                        <p>
                          <b>{m.display_name}</b>{' '}
                          <span className="quiet">
                            · You{m.is_host ? ' · Host' : ''}
                          </span>
                        </p>
                      ) : (
                        <>
                          <div className="row between">
                            <span>
                              <b>{m.display_name}</b>
                              {m.is_host ? <span className="quiet"> · Host</span> : null}
                            </span>
                            <div className="row">
                              <button
                                type="button"
                                className="btn btn--sm"
                                aria-expanded={safetyOpen}
                                onClick={() =>
                                  setExpandedSafetyId((cur) =>
                                    cur === m.member_id ? null : m.member_id,
                                  )
                                }
                              >
                                <ShieldCheckIcon /> Safety number
                              </button>
                              {state.room!.is_host && !ended && (
                                <button
                                  type="button"
                                  className="btn btn--sm btn--danger"
                                  onClick={() => props.onRemoveMember(m)}
                                >
                                  Remove
                                </button>
                              )}
                            </div>
                          </div>
                          {safety && (
                            <>
                              <div
                                className="safety"
                                role="group"
                                aria-label={`Safety number for ${m.display_name}`}
                              >
                                {safety.blocks.map((b, i) => (
                                  <span key={i}>{b}</span>
                                ))}
                              </div>
                              <p className="hint">
                                Compare these with {m.display_name} on a call or in person. If both
                                lists match, your keys really are each other&apos;s.
                              </p>
                            </>
                          )}
                        </>
                      )}
                    </li>
                  );
                })}
              </ul>

              {!ended && (
                <form
                  className="field"
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (!renameInput.trim()) return;
                    props.onRenameSelf(renameInput);
                    setRenameInput('');
                  }}
                >
                  <label className="label" htmlFor="rename-self">
                    Your display name
                  </label>
                  <div className="row">
                    <input
                      id="rename-self"
                      type="text"
                      className="input grow"
                      maxLength={48}
                      value={renameInput}
                      onChange={(e) => setRenameInput(e.target.value)}
                      placeholder={me?.display_name ?? 'anonymous'}
                    />
                    <button
                      type="submit"
                      className="btn btn--lg"
                      disabled={!renameInput.trim()}
                    >
                      Update
                    </button>
                  </div>
                </form>
              )}
            </div>
          </aside>
        )}

        {props.advancedOpen && props.advancedDrawer}
      </div>

      {confirmExternalUrl && (() => {
        const urlInfo = inspectExternalUrl(confirmExternalUrl);
        return (
          <div className="scrim" onClick={() => setConfirmExternalUrl(null)}>
            <section
              className="dialog"
              role="dialog"
              aria-modal="true"
              aria-labelledby="ext-link-dlg-title"
              onClick={(e) => e.stopPropagation()}
            >
              <header>
                <h2 className="h2" id="ext-link-dlg-title">
                  Open this link outside COCOON?
                </h2>
                <button
                  type="button"
                  className="btn btn--icon btn--quiet"
                  onClick={() => setConfirmExternalUrl(null)}
                  aria-label="Close"
                >
                  <CloseIcon />
                </button>
              </header>
              {urlInfo.isHomograph && (
                <p className="callout callout--warn" role="alert">
                  <AlertIcon />
                  <span>
                    Punycode / internationalized domain detected ({urlInfo.asciiHost}). Visually
                    similar non-ASCII characters can spoof trusted websites.
                  </span>
                </p>
              )}
              <p className="box data">{confirmExternalUrl}</p>
              <p className="muted">
                External links and BitTorrent magnet links are outside COCOON&apos;s encryption and
                privacy boundary. Nothing is opened or fetched until you confirm.
              </p>
              <footer>
                <button
                  type="button"
                  className="btn btn--lg"
                  onClick={() => setConfirmExternalUrl(null)}
                >
                  Cancel
                </button>
                <a
                  href={confirmExternalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn--primary btn--lg"
                  onClick={() => setConfirmExternalUrl(null)}
                >
                  Open externally
                </a>
              </footer>
            </section>
          </div>
        );
      })()}
    </>
  );
}
