import React, { useRef, useState } from 'react';
import type { SessionState } from '../engine/session';
import type { PrivacyMode } from '../engine/transport';
import {
  chunkLoraSlipWasm,
  WasmLoraBridgeCodec,
  type AttestationVerification,
  type SafetyNumber,
} from '../engine/wasm';
import {
  AlertIcon,
  CheckIcon,
  CloseIcon,
  CpuIcon,
  DownloadIcon,
  PackageIcon,
  RadioIcon,
  RefreshIcon,
  ShieldCheckIcon,
  TerminalIcon,
  UploadIcon,
} from './Icons';

interface SerialPortLike {
  open(options: { baudRate: number }): Promise<void>;
  close(): Promise<void>;
  writable: WritableStream<Uint8Array> | null;
}

interface SecurityDrawerProps {
  state: SessionState;
  selectedPeerSafety: { name: string; safety: SafetyNumber } | null;
  onClose: () => void;
  onRekeyRoom: () => void;
  onRunSelfTest: () => void;
  onResetRelayPin: () => void;
  onChangePrivacyMode: (mode: PrivacyMode) => void;
  onSimulateLora: () => void;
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
  if (!att) return { cls: 'badge muted', label: 'LOCAL / OFFLINE' };
  if (att.pin_mismatch) return { cls: 'badge err', label: 'IDENTITY CHANGED' };
  if (!att.signature_valid) return { cls: 'badge err', label: 'INVALID QUOTE' };
  if (att.trust_level === 'HARDWARE_TEE_VERIFIED') return { cls: 'badge ok', label: 'HARDWARE TEE VERIFIED' };
  if (att.trust_level === 'HARDWARE_REPORT_UNVERIFIED_CHAIN') {
    return { cls: 'badge warn', label: 'HW REPORT (UNVERIFIED)' };
  }
  return { cls: 'badge info', label: 'SOFTWARE RELAY' };
}

export function SecurityDrawer(props: SecurityDrawerProps) {
  const { state } = props;
  const [tab, setTab] = useState<TabKey>('security');
  const [importText, setImportText] = useState('');
  const [loraConnected, setLoraConnected] = useState(false);
  const [loraStatus, setLoraStatus] = useState<string | null>(null);
  const portRef = useRef<SerialPortLike | null>(null);
  const codecRef = useRef<WasmLoraBridgeCodec | null>(null);
  const serialSupported = typeof navigator !== 'undefined' && 'serial' in navigator;
  const badge = trustBadge(state.attestation);

  const toggleLoraSerial = async () => {
    if (portRef.current) {
      try {
        await portRef.current.close();
      } catch {
        // ignore
      }
      portRef.current = null;
      codecRef.current?.free();
      codecRef.current = null;
      setLoraConnected(false);
      setLoraStatus('USB radio disconnected.');
      return;
    }
    try {
      const serial = (navigator as unknown as { serial?: { requestPort: () => Promise<SerialPortLike> } }).serial;
      if (!serial) return;
      const port = await serial.requestPort();
      await port.open({ baudRate: 115200 });
      portRef.current = port;
      codecRef.current = new WasmLoraBridgeCodec();
      setLoraConnected(true);
      setLoraStatus('USB LoRa TNC connected.');
      if (state.sneakernetExport && port.writable) {
        const frames = chunkLoraSlipWasm(new TextEncoder().encode(state.sneakernetExport));
        const writer = port.writable.getWriter();
        try {
          for (const f of frames) await writer.write(f);
        } finally {
          writer.releaseLock();
        }
        setLoraStatus(`Sent ${frames.length} binary 230B LoRa frame(s) over USB Serial.`);
      }
    } catch (err) {
      setLoraStatus(err instanceof Error ? err.message : 'USB LoRa connection cancelled.');
    }
  };

  const downloadSneakernet = () => {
    if (!state.sneakernetExport) return;
    const url = URL.createObjectURL(new Blob([state.sneakernetExport], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `cocoon-v4-${Date.now()}.cocoon`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <aside className="drawer" aria-label="Advanced Security and Network Inspector">
      <div className="drawer-head">
        <span className="drawer-title">
          <TerminalIcon size={14} /> Advanced Inspector
        </span>
        <button type="button" className="icon-btn" onClick={props.onClose} aria-label="Close inspector">
          <CloseIcon size={15} />
        </button>
      </div>

      <div className="drawer-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'security'}
          className={`drawer-tab ${tab === 'security' ? 'active' : ''}`}
          onClick={() => setTab('security')}
        >
          Security
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'network'}
          className={`drawer-tab ${tab === 'network' ? 'active' : ''}`}
          onClick={() => setTab('network')}
        >
          Transport &amp; Radio
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'wire'}
          className={`drawer-tab ${tab === 'wire' ? 'active' : ''}`}
          onClick={() => setTab('wire')}
        >
          Wire ({state.wireTap.length})
        </button>
      </div>

      <div className="drawer-body">
        {tab === 'security' && (
          <>
            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">Cryptographic State</span>
                <span className="badge ok">RUST / WASM</span>
              </div>
              {state.protocolInfo && (
                <div className="kv-list">
                  <div>
                    <span>Suite</span>
                    <code>{state.protocolInfo.suite_id}</code>
                  </div>
                  <div>
                    <span>Epoch</span>
                    <code>{state.room ? `Epoch ${state.room.epoch}` : '—'}</code>
                  </div>
                  <div>
                    <span>Your Fingerprint</span>
                    <code>{state.localFingerprint || '—'}</code>
                  </div>
                  <div>
                    <span>Room Fingerprint</span>
                    <code>{state.roomSafetyFingerprint || '—'}</code>
                  </div>
                </div>
              )}

              <div className="btn-group">
                {state.room && !state.room.terminated && (
                  <button type="button" className="btn btn-primary" onClick={props.onRekeyRoom}>
                    <RefreshIcon size={13} /> Rotate Keys
                  </button>
                )}
                <button type="button" className="btn" onClick={props.onRunSelfTest}>
                  <ShieldCheckIcon size={13} /> Run WASM Self-Test
                </button>
              </div>

              {state.selfTest && (
                <div className={`callout ${state.selfTest.ok ? 'ok' : 'err'}`}>
                  <CheckIcon size={14} />
                  <span>
                    Triple Ratchet KAT passed (PQ epoch {state.selfTest.pq_epoch}, padded ciphertext{' '}
                    {state.selfTest.padded_ct_bytes}B).
                  </span>
                </div>
              )}
            </section>

            {props.selectedPeerSafety && (
              <section className="panel-block">
                <span className="eyebrow">Safety Number · {props.selectedPeerSafety.name}</span>
                <div className="safety-grid">
                  {props.selectedPeerSafety.safety.blocks.map((b, i) => (
                    <span key={i} className="safety-cell">
                      {b}
                    </span>
                  ))}
                </div>
                <p className="caption">Compare out-of-band to verify no key substitution occurred.</p>
              </section>
            )}

            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">Relay Attestation</span>
                <span className={badge.cls}>{badge.label}</span>
              </div>
              {state.attestation ? (
                <>
                  <div className={`callout ${state.attestation.pin_mismatch ? 'err' : 'info'}`}>
                    {state.attestation.pin_mismatch ? <AlertIcon size={14} /> : <CpuIcon size={14} />}
                    <span>{state.attestation.reason}</span>
                  </div>
                  {state.attestationQuote && (
                    <div className="kv-list">
                      <div>
                        <span>Relay ID</span>
                        <code>{state.attestationQuote.relay_id}</code>
                      </div>
                      <div>
                        <span>Platform</span>
                        <code>{state.attestationQuote.platform}</code>
                      </div>
                      <div>
                        <span>Binary SHA-384</span>
                        <code>{state.attestationQuote.code_measurement_sha384.slice(0, 24)}…</code>
                      </div>
                    </div>
                  )}
                  {state.pinnedRelay && (
                    <button type="button" className="btn btn-danger" onClick={props.onResetRelayPin}>
                      Clear Relay Key Pin
                    </button>
                  )}
                </>
              ) : (
                <p className="caption">No remote relay quote (same-device demo or offline).</p>
              )}
            </section>
          </>
        )}

        {tab === 'network' && (
          <>
            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">Transport Policy</span>
                <span className="badge info">{state.transportKind.toUpperCase()}</span>
              </div>
              <fieldset className="radio-fieldset">
                <legend>Preference (applies to next connection)</legend>
                <label className="radio-row">
                  <input
                    type="radio"
                    name="drawerPrivacy"
                    checked={state.privacyMode === 'auto'}
                    onChange={() => props.onChangePrivacyMode('auto')}
                  />
                  <span>
                    <strong>Automatic connection</strong>
                    <small>Direct P2P when possible, relay fallback.</small>
                  </span>
                </label>
                <label className="radio-row">
                  <input
                    type="radio"
                    name="drawerPrivacy"
                    checked={state.privacyMode === 'hide-ip'}
                    onChange={() => props.onChangePrivacyMode('hide-ip')}
                  />
                  <span>
                    <strong>Hide my IP from other participants</strong>
                    <small>Relay-only; relay infrastructure can still observe connection metadata.</small>
                  </span>
                </label>
              </fieldset>
            </section>

            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">LoRa / Meshtastic 230B Radio</span>
                <span className="badge muted">{loraConnected ? 'CONNECTED' : 'OPTIONAL'}</span>
              </div>
              <div className="btn-group">
                <button type="button" className="btn" onClick={props.onSimulateLora}>
                  <RadioIcon size={13} /> Simulate 230B Hop
                </button>
                {serialSupported && (
                  <button type="button" className="btn" onClick={() => void toggleLoraSerial()}>
                    <RadioIcon size={13} /> {loraConnected ? 'Disconnect USB' : 'USB Serial TNC'}
                  </button>
                )}
              </div>
              {loraStatus && <p className="caption">{loraStatus}</p>}
              {state.lastLoraSim && (
                <div className="callout ok">
                  <CheckIcon size={14} />
                  <span>
                    {state.lastLoraSim.total_bytes}B → {state.lastLoraSim.chunk_count} frames (max{' '}
                    {state.lastLoraSim.max_chunk_bytes}B, {state.lastLoraSim.corrupted_frames_dropped}{' '}
                    corrupt dropped, {state.lastLoraSim.retransmitted_chunks} SACK recovered).
                  </span>
                </div>
              )}
            </section>

            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">Offline .cocoon Transfer</span>
                <PackageIcon size={14} />
              </div>
              {state.sneakernetExport && (
                <button type="button" className="btn" onClick={downloadSneakernet}>
                  <DownloadIcon size={13} /> Download Latest Packet (.cocoon)
                </button>
              )}
              <textarea
                rows={3}
                className="mono-input"
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder="Paste .cocoon JSON packet…"
              />
              <button
                type="button"
                className="btn"
                disabled={!importText.trim()}
                onClick={() => {
                  props.onImportSneakernet(importText);
                  setImportText('');
                }}
              >
                <UploadIcon size={13} /> Import Offline Packet
              </button>
              {state.sneakernetNotice && (
                <div className={`callout ${state.sneakernetNotice.kind}`}>
                  <span>{state.sneakernetNotice.text}</span>
                </div>
              )}
            </section>
          </>
        )}

        {tab === 'wire' && (
          <section className="panel-block">
            <div className="panel-row">
              <span className="eyebrow">Opaque Wire Frames</span>
              {state.wireTap.length > 0 && (
                <button type="button" className="btn btn-sm" onClick={props.onClearWireTap}>
                  Clear
                </button>
              )}
            </div>
            {state.wireTap.length === 0 ? (
              <p className="caption">No frames observed yet.</p>
            ) : (
              <div className="wire-list">
                {state.wireTap.map((entry) => (
                  <div key={entry.id} className="wire-card">
                    <div className="wire-meta">
                      <span className={`wire-dir ${entry.direction}`}>{entry.direction.toUpperCase()}</span>
                      <span>{entry.frameType}</span>
                      <span className="muted-text">
                        {entry.bytes}B · {formatClock(entry.ts)}
                      </span>
                    </div>
                    <div className="wire-summary">{entry.summary}</div>
                    <pre className="wire-pre">{entry.preview}</pre>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}
      </div>
    </aside>
  );
}
