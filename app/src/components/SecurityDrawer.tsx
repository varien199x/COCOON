import React, { useState } from 'react';
import type { SessionState } from '../engine/session';
import type { PrivacyMode } from '../engine/transport';
import type { AttestationVerification } from '../engine/wasm';
import {
  AlertIcon,
  CloseIcon,
  CpuIcon,
  PackageIcon,
  RefreshIcon,
  ShieldCheckIcon,
  TerminalIcon,
  UploadIcon,
} from './Icons';

interface SecurityDrawerProps {
  state: SessionState;
  onClose: () => void;
  onRekeyRoom: () => void;
  onResetRelayPin: () => void;
  onChangePrivacyMode: (mode: PrivacyMode) => void;
  onImportSneakernet: (raw: string) => void;
  onClearWireTap: () => void;
}

type TabKey = 'security' | 'network' | 'wire';

function formatClock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function trustBadge(att: AttestationVerification | null): { cls: string; label: string } {
  if (!att) return { cls: 'chip', label: 'LOCAL / OFFLINE' };
  if (att.pin_mismatch) return { cls: 'chip chip--err', label: 'IDENTITY CHANGED' };
  if (!att.signature_valid) return { cls: 'chip chip--err', label: 'INVALID QUOTE' };
  if (att.trust_level === 'HARDWARE_TEE_VERIFIED') {
    return { cls: 'chip chip--ok', label: 'HARDWARE TEE VERIFIED' };
  }
  if (att.trust_level === 'HARDWARE_REPORT_UNVERIFIED_CHAIN') {
    return { cls: 'chip chip--warn', label: 'HW REPORT (UNVERIFIED)' };
  }
  return { cls: 'chip', label: 'SOFTWARE RELAY (TOFU)' };
}

export function SecurityDrawer(props: SecurityDrawerProps) {
  const { state } = props;
  const [tab, setTab] = useState<TabKey>('security');
  const [importText, setImportText] = useState('');
  const badge = trustBadge(state.attestation);

  const downloadSneakernet = () => {
    if (!state.sneakernetExport) return;
    const url = URL.createObjectURL(
      new Blob([state.sneakernetExport], { type: 'application/json' }),
    );
    const a = document.createElement('a');
    a.href = url;
    a.download = `cocoon-v4-${Date.now()}.cocoon`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <aside className="side" aria-label="Advanced inspector">
      <div className="side-head">
        <h2 className="h3">
          <TerminalIcon /> Advanced inspector
        </h2>
        <button
          type="button"
          className="btn btn--icon btn--quiet"
          onClick={props.onClose}
          aria-label="Close advanced inspector"
        >
          <CloseIcon />
        </button>
      </div>

      <div className="tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'security'}
          className="tab"
          onClick={() => setTab('security')}
        >
          Security
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'network'}
          className="tab"
          onClick={() => setTab('network')}
        >
          Transport
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'wire'}
          className="tab"
          onClick={() => setTab('wire')}
        >
          Wire ({state.wireTap.length})
        </button>
      </div>

      <div className="side-body" role="tabpanel">
        {tab === 'security' && (
          <>
            <section className="stack">
              <div className="row between">
                <h3 className="h3">Room crypto</h3>
                <span className="chip chip--ok">
                  <CpuIcon /> RUST / WASM
                </span>
              </div>

              {state.protocolInfo && (
                <dl className="dl">
                  <div>
                    <dt>Suite</dt>
                    <dd>{state.protocolInfo.suite_id}</dd>
                  </div>
                  <div>
                    <dt>Room protocol</dt>
                    <dd>
                      SealedRoomCommit + Hybrid KEM + Sealed-Sender ML-DSA-87 + Per-Sender HKDF
                      Chains
                    </dd>
                  </div>
                  <div>
                    <dt>Epoch</dt>
                    <dd>
                      {state.room
                        ? `Epoch ${state.room.epoch} (${state.room.confirmed_member_ids.length}/${state.room.members.length} confirmed)`
                        : '—'}
                    </dd>
                  </div>
                  <div>
                    <dt>Your fingerprint</dt>
                    <dd>{state.localFingerprint || '—'}</dd>
                  </div>
                  <div>
                    <dt>Room fingerprint</dt>
                    <dd>{state.roomSafetyFingerprint || '—'}</dd>
                  </div>
                </dl>
              )}

              {state.room && !state.room.terminated && (
                <div>
                  <button type="button" className="btn" onClick={props.onRekeyRoom}>
                    <RefreshIcon /> {state.room.is_host ? 'Rotate room keys' : 'Rotate my prekey'}
                  </button>
                </div>
              )}
            </section>

            <hr className="rule" />

            <section className="stack">
              <div className="row between">
                <h3 className="h3">Relay identity and pinning</h3>
                <span className={badge.cls}>{badge.label}</span>
              </div>

              {state.attestation ? (
                <>
                  <p className={`callout${state.attestation.pin_mismatch ? ' callout--err' : ''}`}>
                    <AlertIcon />
                    <span>{state.attestation.reason}</span>
                  </p>
                  {state.attestationQuote && (
                    <dl className="dl">
                      <div>
                        <dt>Relay ID</dt>
                        <dd>{state.attestationQuote.relay_id}</dd>
                      </div>
                      <div>
                        <dt>Platform</dt>
                        <dd>{state.attestationQuote.platform}</dd>
                      </div>
                      <div>
                        <dt>Binary SHA-384 (self-reported)</dt>
                        <dd>{state.attestationQuote.code_measurement_sha384.slice(0, 24)}…</dd>
                      </div>
                    </dl>
                  )}
                  {state.pinnedRelay && (
                    <button
                      type="button"
                      className="btn btn--danger btn--block"
                      onClick={props.onResetRelayPin}
                    >
                      Clear relay key pin
                    </button>
                  )}
                </>
              ) : (
                <p className="hint">No remote relay quote (same-device demo or offline).</p>
              )}
            </section>
          </>
        )}

        {tab === 'network' && (
          <>
            <section className="stack">
              <div className="row between">
                <h3 className="h3">Transport</h3>
                <span className="chip">{state.transportKind.toUpperCase()}</span>
              </div>

              <fieldset className="group">
                <legend className="label">
                  Connection privacy (applies to the next connection)
                </legend>
                <label className="choice">
                  <input
                    type="radio"
                    name="drawerPrivacy"
                    checked={state.privacyMode === 'auto'}
                    onChange={() => props.onChangePrivacyMode('auto')}
                  />
                  <b>Automatic connection</b>
                  <span className="hint">
                    Direct P2P when possible (peers see each other&apos;s IP), relay fallback.
                  </span>
                </label>
                <label className="choice">
                  <input
                    type="radio"
                    name="drawerPrivacy"
                    checked={state.privacyMode === 'hide-ip'}
                    onChange={() => props.onChangePrivacyMode('hide-ip')}
                  />
                  <b>Hide my IP from other participants</b>
                  <span className="hint">
                    Relay-only. Relay infrastructure can still observe IP, timing and volume.
                  </span>
                </label>
              </fieldset>
            </section>

            <hr className="rule" />

            <section className="stack">
              <h3 className="h3">Offline packet exchange</h3>
              {state.sneakernetExport && (
                <button type="button" className="btn btn--block" onClick={downloadSneakernet}>
                  <PackageIcon /> Download latest packet (.cocoon)
                </button>
              )}
              <div className="field">
                <label className="label" htmlFor="offline-packet">
                  Packet from another device
                </label>
                <textarea
                  id="offline-packet"
                  className="input input--data"
                  value={importText}
                  onChange={(e) => setImportText(e.target.value)}
                  placeholder="Paste .cocoon JSON packet…"
                />
              </div>
              <button
                type="button"
                className="btn btn--block"
                disabled={!importText.trim()}
                onClick={() => {
                  props.onImportSneakernet(importText);
                  setImportText('');
                }}
              >
                <UploadIcon /> Import offline packet
              </button>
              {state.sneakernetNotice && (
                <p className={`callout callout--${state.sneakernetNotice.kind}`}>
                  {state.sneakernetNotice.kind === 'ok' ? <ShieldCheckIcon /> : <AlertIcon />}
                  <span>{state.sneakernetNotice.text}</span>
                </p>
              )}
            </section>
          </>
        )}

        {tab === 'wire' && (
          <>
            <div className="row between">
              <h3 className="h3">Opaque wire frames</h3>
              {state.wireTap.length > 0 && (
                <button type="button" className="btn btn--sm" onClick={props.onClearWireTap}>
                  Clear
                </button>
              )}
            </div>
            {state.wireTap.length === 0 ? (
              <p className="hint">No frames observed yet.</p>
            ) : (
              <div className="stack">
                {state.wireTap.map((entry) => (
                  <details key={entry.id} className="frame">
                    <summary>
                      <span className={entry.direction}>{entry.direction.toUpperCase()}</span>
                      <b>{entry.frameType}</b>
                      <span>{entry.bytes} B</span>
                      <time>{formatClock(entry.ts)}</time>
                    </summary>
                    <p>{entry.summary}</p>
                    <pre>{entry.preview}</pre>
                  </details>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </aside>
  );
}
