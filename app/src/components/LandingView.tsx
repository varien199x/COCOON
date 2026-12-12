import React, { useEffect, useState } from 'react';
import type { SessionState } from '../engine/session';
import type { PrivacyMode } from '../engine/transport';
import {
  AlertIcon,
  CocoonArchMark,
  LockIcon,
  RadioIcon,
  ShareLinkIcon,
  ShieldCheckIcon,
} from './Icons';
import { TourTooltip } from './TourTooltip';

interface LandingViewProps {
  state: SessionState;
  showCreateTour: boolean;
  onDismissTour: () => void;
  onReplayTour: () => void;
  onOpenArchiveViewer: () => void;
  onCreateRoom: (opts: {
    roomName?: string;
    displayName?: string;
    ttlMs?: number;
    requireApproval?: boolean;
    demoSecondTab?: boolean;
  }) => void;
  onJoinRoom: (rawInvite: string, displayName?: string) => void;
  onChangePrivacyMode: (mode: PrivacyMode) => void;
  onChangeRelayUrl: (url: string) => void;
}

export function LandingView({
  state,
  showCreateTour,
  onDismissTour,
  onReplayTour,
  onOpenArchiveViewer,
  onCreateRoom,
  onJoinRoom,
  onChangePrivacyMode,
  onChangeRelayUrl,
}: LandingViewProps) {
  const [joinOpen, setJoinOpen] = useState(Boolean(state.initialInviteToken));
  const [joinInput, setJoinInput] = useState(state.initialInviteToken ?? '');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [roomName, setRoomName] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [requireApproval, setRequireApproval] = useState(false);

  useEffect(() => {
    if (state.initialInviteToken) {
      setJoinInput(state.initialInviteToken);
      setJoinOpen(true);
    }
  }, [state.initialInviteToken]);

  const disabled = !state.wasmReady;

  return (
    <main className="landing-shell">
      <div className="landing-card">
        <header className="brand-header">
          <span className="brand-icon" aria-hidden="true">
            <CocoonArchMark size={24} />
          </span>
          <div>
            <h1 className="brand-name">COCOON</h1>
            <p className="hero-title">A private place to talk.</p>
            <p className="brand-tagline">No accounts. No permanent conversations.</p>
          </div>
        </header>

        {state.wasmError && (
          <div className="callout err" role="alert">
            <AlertIcon size={15} />
            <span>{state.wasmError}</span>
          </div>
        )}

        {state.initialInviteToken && (
          <div className="callout ok">
            <ShieldCheckIcon size={15} />
            <span>
              {state.initialInviteIsDemo
                ? 'Same-device demo invite loaded. Click Join below to connect to the other tab.'
                : 'Room invite loaded and cleared from your browser address bar.'}
            </span>
          </div>
        )}

        {!joinOpen ? (
          <div className="stack">
            <div className="tour-anchor">
              <button
                type="button"
                className="btn btn-primary btn-lg btn-block"
                disabled={disabled}
                onClick={() =>
                  onCreateRoom({
                    roomName,
                    displayName,
                    ttlMs: ttlMinutes * 60_000,
                    requireApproval,
                  })
                }
              >
                <LockIcon size={15} />
                {disabled ? 'Starting encryption engine…' : 'Create room'}
              </button>
              {showCreateTour && !disabled && (
                <TourTooltip step={1} align="inline" onDismiss={onDismissTour} />
              )}
            </div>

            <button
              type="button"
              className="btn btn-lg btn-block"
              disabled={disabled}
              onClick={() => setJoinOpen(true)}
            >
              <ShareLinkIcon size={15} /> Join room
            </button>

            <button
              type="button"
              className="btn btn-block"
              disabled={disabled}
              onClick={() =>
                onCreateRoom({
                  roomName: 'Demo Room',
                  displayName,
                  ttlMs: 30 * 60_000,
                  demoSecondTab: true,
                })
              }
            >
              <RadioIcon size={14} /> Try COCOON
            </button>
            <p className="caption demo-note">
              Opens a paired second tab in this browser with real end-to-end encryption.
            </p>
          </div>
        ) : (
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              onJoinRoom(joinInput, displayName);
            }}
          >
            <div className="field">
              <label htmlFor="join-link">Invite link or code</label>
              <textarea
                id="join-link"
                rows={2}
                className="mono-input"
                value={joinInput}
                onChange={(e) => setJoinInput(e.target.value)}
                placeholder="Paste your invite link or short code…"
                autoFocus
              />
            </div>

            <div className="field">
              <label htmlFor="join-name">Display name (optional)</label>
              <input
                id="join-name"
                type="text"
                maxLength={48}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Leave blank for an anonymous name"
              />
            </div>

            <div className="btn-group">
              <button
                type="submit"
                className="btn btn-primary btn-lg flex-1"
                disabled={disabled || !joinInput.trim()}
              >
                <LockIcon size={15} /> Join room
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => setJoinOpen(false)}
              >
                Back
              </button>
            </div>
          </form>
        )}

        {state.lastError && (
          <div className="callout err" role="alert">
            <AlertIcon size={14} />
            <span>{state.lastError}</span>
          </div>
        )}

        <div className="conn-footer">
          <span className="muted-text">{state.reachability.label}</span>
          <div className="btn-group">
            <button type="button" className="link-btn" disabled={disabled} onClick={onOpenArchiveViewer}>
              Open archive
            </button>
            <button type="button" className="link-btn" onClick={onReplayTour}>
              Help
            </button>
            <button
              type="button"
              className="link-btn"
              aria-expanded={advancedOpen}
              onClick={() => setAdvancedOpen((v) => !v)}
            >
              {advancedOpen ? 'Hide Advanced' : 'Advanced'}
            </button>
          </div>
        </div>

        {advancedOpen && (
          <div className="advanced-box stack">
            <fieldset className="radio-fieldset">
              <legend>Connection privacy</legend>
              <label className="radio-row">
                <input
                  type="radio"
                  name="privacyMode"
                  checked={state.privacyMode === 'auto'}
                  onChange={() => onChangePrivacyMode('auto')}
                />
                <span>
                  <strong>Automatic connection</strong>
                  <small>Uses direct peer connections when available, with encrypted relay fallback.</small>
                </span>
              </label>
              <label className="radio-row">
                <input
                  type="radio"
                  name="privacyMode"
                  checked={state.privacyMode === 'hide-ip'}
                  onChange={() => onChangePrivacyMode('hide-ip')}
                />
                <span>
                  <strong>Hide my IP from other participants</strong>
                  <small>
                    Routes exclusively through the relay and never opens direct peer connections.
                    The relay still observes connection metadata (such as your IP and timing).
                  </small>
                </span>
              </label>
            </fieldset>

            <div className="field-row">
              <div className="field">
                <label htmlFor="adv-room-name">Room name (optional)</label>
                <input
                  id="adv-room-name"
                  type="text"
                  maxLength={48}
                  value={roomName}
                  onChange={(e) => setRoomName(e.target.value)}
                  placeholder="Private Room"
                />
              </div>
              <div className="field">
                <label htmlFor="adv-ttl">Expires after</label>
                <select
                  id="adv-ttl"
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
              <span>Ask my approval before new participants enter</span>
            </label>

            <div className="field">
              <label htmlFor="adv-relay">Relay address</label>
              <input
                id="adv-relay"
                type="text"
                className="mono-input"
                value={state.relayUrl}
                onChange={(e) => onChangeRelayUrl(e.target.value)}
              />
            </div>
          </div>
        )}
      </div>
    </main>
  );
}
