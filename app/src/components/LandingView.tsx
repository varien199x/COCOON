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
  onAdvanceTour: () => void;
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
  onAdvanceTour,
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
  const tourActive = showCreateTour && !disabled && !joinOpen;

  return (
    <>
      <header className="top">
        <a
          className="brand"
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            setJoinOpen(false);
          }}
        >
          <CocoonArchMark />
          <span className="wordmark">Cocoon</span>
        </a>
        <span className="sm quiet">{state.reachability.label}</span>
      </header>
      <hr className="rule" />

      <main className="landing">
        <div className="stack">
          <h1 className="title">A private place to talk.</h1>
          <p className="lead">No accounts. No permanent conversations.</p>
        </div>

        {state.wasmError && (
          <p className="callout callout--err" role="alert">
            <AlertIcon />
            <span>{state.wasmError}</span>
          </p>
        )}

        {state.initialInviteToken && (
          <p className="callout callout--ok">
            <ShieldCheckIcon />
            <span>
              {state.initialInviteIsDemo
                ? 'Same-device demo invite loaded. Click Join room below to connect to the other tab.'
                : 'Room invite loaded and cleared from your browser address bar.'}
            </span>
          </p>
        )}

        {!joinOpen ? (
          <div className="actions">
            <div className={`anchor span${tourActive ? ' brackets' : ''}`}>
              <button
                type="button"
                className="btn btn--primary btn--lg btn--block"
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
                <LockIcon />
                {disabled ? 'Starting encryption engine…' : 'Create room'}
              </button>
              {tourActive && (
                <TourTooltip
                  step={1}
                  placement="right"
                  onDismiss={onDismissTour}
                  onNext={onAdvanceTour}
                />
              )}
            </div>

            <button
              type="button"
              className="btn btn--lg"
              disabled={disabled}
              onClick={() => setJoinOpen(true)}
            >
              <ShareLinkIcon /> Join room
            </button>

            <button
              type="button"
              className="btn btn--lg"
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
              <RadioIcon /> Try COCOON
            </button>

            <p className="hint span">
              Try COCOON opens a second tab in this browser so you can see both sides of a room.
              The encryption is real.
            </p>
          </div>
        ) : (
          <form
            className="panel"
            onSubmit={(e) => {
              e.preventDefault();
              onJoinRoom(joinInput, displayName);
            }}
          >
            <div className="field">
              <label className="label" htmlFor="join-link">
                Invite link or code
              </label>
              <textarea
                id="join-link"
                className="input input--data"
                value={joinInput}
                onChange={(e) => setJoinInput(e.target.value)}
                placeholder="Paste your invite link or short code"
                autoFocus
              />
            </div>

            <div className="field">
              <label className="label" htmlFor="join-name">
                Display name (optional)
              </label>
              <input
                id="join-name"
                type="text"
                className="input"
                maxLength={48}
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Leave blank for an anonymous name"
              />
            </div>

            <div className="row">
              <button
                type="submit"
                className="btn btn--primary btn--lg grow"
                disabled={disabled || !joinInput.trim()}
              >
                <LockIcon /> Join room
              </button>
              <button
                type="button"
                className="btn btn--lg"
                onClick={() => setJoinOpen(false)}
              >
                Back
              </button>
            </div>
          </form>
        )}

        {state.lastError && (
          <p className="callout callout--err" role="alert">
            <AlertIcon />
            <span>{state.lastError}</span>
          </p>
        )}

        <div className="foot">
          <hr className="rule" />
          <nav aria-label="More">
            <button
              type="button"
              className="link"
              disabled={disabled}
              onClick={onOpenArchiveViewer}
            >
              Open archive
            </button>
            <button type="button" className="link" onClick={onReplayTour}>
              Help
            </button>
            <button
              type="button"
              className="link"
              aria-expanded={advancedOpen}
              onClick={() => setAdvancedOpen((v) => !v)}
            >
              {advancedOpen ? 'Hide advanced' : 'Advanced'}
            </button>
          </nav>
        </div>

        {advancedOpen && (
          <section className="panel" aria-label="Advanced">
            <fieldset className="group">
              <legend className="label">Connection privacy</legend>
              <label className="choice">
                <input
                  type="radio"
                  name="privacyMode"
                  checked={state.privacyMode === 'auto'}
                  onChange={() => onChangePrivacyMode('auto')}
                />
                <b>Automatic connection</b>
                <span className="hint">
                  Connects directly to other participants when it can, with an encrypted relay as
                  the fallback.
                </span>
              </label>
              <label className="choice">
                <input
                  type="radio"
                  name="privacyMode"
                  checked={state.privacyMode === 'hide-ip'}
                  onChange={() => onChangePrivacyMode('hide-ip')}
                />
                <b>Hide my IP from other participants</b>
                <span className="hint">
                  Always goes through the relay and never opens a direct connection. The relay can
                  still see connection details such as your IP and timing.
                </span>
              </label>
            </fieldset>

            <div className="row row--end">
              <div className="field grow">
                <label className="label" htmlFor="adv-room-name">
                  Room name (optional)
                </label>
                <input
                  id="adv-room-name"
                  type="text"
                  className="input"
                  maxLength={48}
                  value={roomName}
                  onChange={(e) => setRoomName(e.target.value)}
                  placeholder="Private Room"
                />
              </div>
              <div className="field">
                <label className="label" htmlFor="adv-ttl">
                  Expires after
                </label>
                <select
                  id="adv-ttl"
                  className="input"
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

            <label className="choice">
              <input
                type="checkbox"
                checked={requireApproval}
                onChange={(e) => setRequireApproval(e.target.checked)}
              />
              <b>Ask my approval before new participants enter</b>
            </label>

            <div className="field">
              <label className="label" htmlFor="adv-relay">
                Relay address
              </label>
              <input
                id="adv-relay"
                type="text"
                className="input input--data"
                value={state.relayUrl}
                onChange={(e) => onChangeRelayUrl(e.target.value)}
                placeholder="wss://relay.example.org"
              />
            </div>
          </section>
        )}
      </main>
    </>
  );
}
