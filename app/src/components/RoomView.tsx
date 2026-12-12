import React, { useEffect, useRef, useState } from 'react';
import {
  MAX_ATTACHMENT_BYTES,
  type PendingApproval,
  type SessionState,
} from '../engine/session';
import type { RoomAttachment, RoomMemberPublic } from '../engine/wasm';
import {
  CloseIcon,
  CocoonArchMark,
  DownloadIcon,
  FileIcon,
  LockIcon,
  PaperclipIcon,
  SendIcon,
  ShareLinkIcon,
  SlidersIcon,
} from './Icons';
import { TourTooltip, type TourStep } from './TourTooltip';

const SAFE_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);

function formatCountdown(expiresAtMs: number, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((expiresAtMs - nowMs) / 1000));
  if (diffSec === 0) return 'Expired';
  const hrs = Math.floor(diffSec / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  const secs = diffSec % 60;
  return hrs > 0 ? `${hrs}h ${String(mins).padStart(2, '0')}m` : `${mins}m ${String(secs).padStart(2, '0')}s`;
}

function formatClock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
}

function formatBytes(n: number): string {
  return n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KiB`;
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

function SafeAttachment({ attachment }: { attachment: RoomAttachment }) {
  const isSafeImage = SAFE_IMAGE_MIMES.has(attachment.mime.toLowerCase());
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);

  useEffect(() => {
    if (!isSafeImage) return;
    const url = base64ToBlobUrl(attachment.data_b64, attachment.mime);
    setPreviewUrl(url);
    return () => {
      if (url) URL.revokeObjectURL(url);
    };
  }, [attachment.data_b64, attachment.mime, isSafeImage]);

  const download = () => {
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
        <button type="button" className="btn btn-sm" onClick={download}>
          <DownloadIcon size={12} /> Save
        </button>
      </div>
    </div>
  );
}

interface RoomViewProps {
  state: SessionState;
  tourStep: TourStep | null;
  advancedOpen: boolean;
  onDismissTour: () => void;
  onAdvanceTour: () => void;
  onReplayTour: () => void;
  onOpenInvite: () => void;
  onSaveArchive: () => void;
  onToggleAdvanced: () => void;
  onSendMessage: (text: string, attachment?: RoomAttachment | null) => boolean;
  onRenameSelf: (name: string) => void;
  onApprovePending: (item: PendingApproval) => void;
  onDenyPending: (memberId: string) => void;
  onRemoveMember: (member: RoomMemberPublic) => void;
  onVerifyMember: (member: RoomMemberPublic) => void;
  onLeave: (terminateIfHost: boolean) => void;
}

function honestStatusPill(state: SessionState): { cls: string; text: string } {
  if (state.phase === 'expired' || state.room?.terminated) {
    return { cls: 'status-pill err', text: 'Room expired' };
  }
  if (state.connectionStatus === 'reconnecting') {
    return { cls: 'status-pill warn', text: 'Reconnecting' };
  }
  if (state.phase === 'joining' || state.connectionStatus === 'connecting') {
    return { cls: 'status-pill info', text: 'Connecting' };
  }
  if (state.connectionStatus === 'error') {
    return { cls: 'status-pill err', text: 'Disconnected' };
  }
  return { cls: 'status-pill ok', text: 'Encrypted' };
}

export function RoomView(props: RoomViewProps) {
  const { state } = props;
  const [draft, setDraft] = useState('');
  const [attachment, setAttachment] = useState<RoomAttachment | null>(null);
  const [peopleOpen, setPeopleOpen] = useState(false);
  const [renameInput, setRenameInput] = useState('');
  const [nowMs, setNowMs] = useState(() => Date.now());
  const streamEndRef = useRef<HTMLDivElement | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    streamEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [state.messages.length]);

  const pill = honestStatusPill(state);
  const ended = state.phase === 'expired' || Boolean(state.room?.terminated);
  const joining = state.phase === 'joining';
  const countdown = state.room ? formatCountdown(state.room.expires_at_ms, nowMs) : '…';
  const me = state.room?.members.find((m) => m.member_id === state.room?.local_member_id);

  const attachFile = (file: File | null | undefined) => {
    if (!file || file.size > MAX_ATTACHMENT_BYTES) return;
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
  };

  return (
    <section className="chat-column" aria-label="Encrypted room">
      <header className="topbar">
        <div className="topbar-left">
          <span className="brand-icon-sm" aria-hidden="true">
            <CocoonArchMark size={18} />
          </span>
          <div className="room-heading">
            <strong>{state.room ? state.room.room_name : 'Joining room…'}</strong>
            <div className="status-row">
              <span className={pill.cls}>
                <LockIcon size={11} /> {pill.text}
              </span>
              {state.room && !ended && (
                <span className="status-pill muted">Expires in {countdown}</span>
              )}
              {state.reachability.kind !== 'network' && (
                <span className="status-pill muted">{state.reachability.label}</span>
              )}
            </div>
          </div>
        </div>

        <div className="topbar-actions">
          {state.room && (
            <button
              type="button"
              className="btn"
              aria-expanded={peopleOpen}
              onClick={() => setPeopleOpen((v) => !v)}
            >
              People ({state.room.members.length})
            </button>
          )}

          {state.room?.is_host && !ended && (
            <div className="tour-anchor">
              <button
                type="button"
                className="btn btn-primary"
                onClick={props.onOpenInvite}
              >
                <ShareLinkIcon size={14} /> Invite
              </button>
              {props.tourStep === 2 && (
                <TourTooltip
                  step={2}
                  align="right"
                  onDismiss={props.onDismissTour}
                  onNext={props.onAdvanceTour}
                />
              )}
            </div>
          )}

          {state.room && (
            <button type="button" className="btn" onClick={props.onSaveArchive}>
              <DownloadIcon size={13} /> Save encrypted copy
            </button>
          )}

          <button type="button" className="btn" onClick={props.onReplayTour}>
            Help
          </button>

          <button
            type="button"
            className={`btn ${props.advancedOpen ? 'active' : ''}`}
            aria-expanded={props.advancedOpen}
            onClick={props.onToggleAdvanced}
          >
            <SlidersIcon size={14} /> Advanced
          </button>

          <div className="tour-anchor">
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => props.onLeave(Boolean(state.room?.is_host))}
            >
              Leave
            </button>
            {props.tourStep === 3 && (
              <TourTooltip step={3} align="right" onDismiss={props.onDismissTour} />
            )}
          </div>
        </div>
      </header>

      {state.pendingApprovals.length > 0 && (
        <div className="approval-banner" role="region" aria-label="Pending room requests">
          {state.pendingApprovals.map((p) => (
            <div key={p.memberId} className="approval-item">
              <span>
                <strong>{p.displayName}</strong> wants to join
              </span>
              <div className="btn-group">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => props.onApprovePending(p)}
                >
                  Approve
                </button>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={() => props.onDenyPending(p.memberId)}
                >
                  Deny
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {peopleOpen && state.room && (
        <div className="members-panel" role="region" aria-label="Participants">
          <div className="panel-row">
            <span className="eyebrow">Participants ({state.room.members.length})</span>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setPeopleOpen(false)}
              aria-label="Close participants"
            >
              <CloseIcon size={14} />
            </button>
          </div>
          <div className="member-list">
            {state.room.members.map((m) => {
              const isMe = m.member_id === state.room!.local_member_id;
              return (
                <div key={m.member_id} className="member-row">
                  <div>
                    <strong>
                      {m.display_name} {isMe ? '(You)' : ''}
                    </strong>
                    <span className="member-meta">{m.is_host ? 'Host' : 'Participant'}</span>
                  </div>
                  <div className="btn-group">
                    {!isMe && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => props.onVerifyMember(m)}
                      >
                        Verify
                      </button>
                    )}
                    {state.room!.is_host && !isMe && !ended && (
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => props.onRemoveMember(m)}
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          {!ended && (
            <form
              className="rename-form"
              onSubmit={(e) => {
                e.preventDefault();
                if (!renameInput.trim()) return;
                props.onRenameSelf(renameInput);
                setRenameInput('');
              }}
            >
              <input
                type="text"
                maxLength={48}
                value={renameInput}
                onChange={(e) => setRenameInput(e.target.value)}
                placeholder={`Change your name (${me?.display_name ?? 'anonymous'})`}
              />
              <button type="submit" className="btn btn-sm" disabled={!renameInput.trim()}>
                Update
              </button>
            </form>
          )}
        </div>
      )}

      <div className="message-stream" role="log" aria-live="polite">
        {state.messages.map((m) =>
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
                  {m.kind === 'out' && m.delivered ? ' · Message delivered' : ''}
                </span>
              </div>
              {m.text && <p className="msg-text">{m.text}</p>}
              {m.attachment && <SafeAttachment attachment={m.attachment} />}
            </article>
          ),
        )}
        <div ref={streamEndRef} />
      </div>

      <footer className="composer-bar">
        {attachment && (
          <div className="pending-file">
            <span>
              <FileIcon size={13} /> {attachment.name} ({formatBytes(attachment.size)})
            </span>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setAttachment(null)}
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
              attachFile(e.target.files?.[0]);
              e.target.value = '';
            }}
          />
          <button
            type="button"
            className="icon-btn"
            disabled={ended || joining}
            onClick={() => fileRef.current?.click()}
            title="Attach file (max 256 KiB)"
            aria-label="Attach file"
          >
            <PaperclipIcon size={16} />
          </button>
          <input
            type="text"
            className="composer-input"
            disabled={ended || joining}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder={
              ended
                ? 'Room expired — keys wiped'
                : joining
                  ? 'Connecting…'
                  : 'Write a message…'
            }
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={ended || joining || (!draft.trim() && !attachment)}
          >
            <SendIcon size={14} /> Send
          </button>
        </form>
      </footer>
    </section>
  );
}
