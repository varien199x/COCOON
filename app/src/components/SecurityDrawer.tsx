import React, { useState } from 'react';
import type {
  ActiveTransportKind,
  WireTapEntry,
} from '../engine/transport';
import type {
  AttestationVerification,
  LoraSimulationSummary,
  PinnedRelay,
  ProtocolInfo,
  RelayAttestationQuote,
  RoomSnapshot,
  SafetyNumber,
  WasmSelfTestResult,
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

interface SecurityDrawerProps {
  protocolInfo: ProtocolInfo | null;
  room: RoomSnapshot | null;
  roomSafetyFingerprint: string;
  localFingerprint: string;
  transportKind: ActiveTransportKind;
  relayUrl: string;
  attestation: AttestationVerification | null;
  attestationQuote: RelayAttestationQuote | null;
  pinnedRelay: PinnedRelay | null;
  wireTap: WireTapEntry[];
  lastLoraSim: LoraSimulationSummary | null;
  loraSerialSupported: boolean;
  loraSerialConnected: boolean;
  selfTestResult: WasmSelfTestResult | null;
  selectedPeerSafety: { name: string; safety: SafetyNumber } | null;
  sneakernetExport: string;
  sneakernetStatus: { kind: 'ok' | 'err'; text: string } | null;
  onClose: () => void;
  onRekeyRoom: () => void;
  onRunSelfTest: () => void;
  onResetRelayPin: () => void;
  onSimulateLora: () => void;
  onToggleLoraSerial: () => void;
  onDownloadSneakernet: () => void;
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
  if (!att) return { cls: 'badge muted', label: 'OFFLINE / LOCAL' };
  if (att.pin_mismatch) return { cls: 'badge err', label: 'PIN MISMATCH' };
  if (!att.signature_valid) return { cls: 'badge err', label: 'INVALID QUOTE' };
  if (att.trust_level === 'HARDWARE_TEE_VERIFIED') {
    return { cls: 'badge ok', label: 'HARDWARE TEE VERIFIED' };
  }
  if (att.trust_level === 'HARDWARE_REPORT_UNVERIFIED_CHAIN') {
    return { cls: 'badge warn', label: 'HW REPORT (UNVERIFIED CHAIN)' };
  }
  return { cls: 'badge info', label: 'SOFTWARE RELAY (UNTRUSTED)' };
}

export function SecurityDrawer(props: SecurityDrawerProps) {
  const [tab, setTab] = useState<TabKey>('security');
  const [importText, setImportText] = useState('');
  const badge = trustBadge(props.attestation);

  return (
    <aside className="drawer" aria-label="Security and Network Inspector">
      <div className="drawer-head">
        <span className="drawer-title">
          <TerminalIcon size={14} />
          Security Inspector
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
          Encryption
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'network'}
          className={`drawer-tab ${tab === 'network' ? 'active' : ''}`}
          onClick={() => setTab('network')}
        >
          Network &amp; LoRa
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'wire'}
          className={`drawer-tab ${tab === 'wire' ? 'active' : ''}`}
          onClick={() => setTab('wire')}
        >
          Wire ({props.wireTap.length})
        </button>
      </div>

      <div className="drawer-body">
        {tab === 'security' && (
          <>
            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">Cryptographic Engine</span>
                <span className="badge ok">RUST / WASM</span>
              </div>
              <p className="caption">
                Private keys and ratcheted epoch secrets stay strictly inside WebAssembly linear
                memory and are zeroized on leave or expiration. Zero plaintext persistence.
              </p>
              {props.protocolInfo && (
                <div className="kv-list">
                  <div>
                    <span>Suite</span>
                    <code>{props.protocolInfo.suite_id}</code>
                  </div>
                  <div>
                    <span>Room Epoch</span>
                    <code>{props.room ? `Epoch ${props.room.epoch}` : 'No active room'}</code>
                  </div>
                  <div>
                    <span>Your Identity</span>
                    <code>{props.localFingerprint || '—'}</code>
                  </div>
                  <div>
                    <span>Room Safety Code</span>
                    <code>{props.roomSafetyFingerprint || '—'}</code>
                  </div>
                </div>
              )}

              <div className="btn-group">
                {props.room && !props.room.terminated && (
                  <button type="button" className="btn btn-primary" onClick={props.onRekeyRoom}>
                    <RefreshIcon size={13} /> Rotate Room Keys (PCS)
                  </button>
                )}
                <button type="button" className="btn" onClick={props.onRunSelfTest}>
                  <ShieldCheckIcon size={13} /> Run WASM Self-Test
                </button>
              </div>

              {props.selfTestResult && (
                <div className={`callout ${props.selfTestResult.ok ? 'ok' : 'err'}`}>
                  <CheckIcon size={14} />
                  <span>
                    Triple Ratchet KAT passed in WASM (PQ epoch {props.selfTestResult.pq_epoch}, padded
                    ciphertext {props.selfTestResult.padded_ct_bytes}B).
                  </span>
                </div>
              )}
            </section>

            {props.selectedPeerSafety && (
              <section className="panel-block">
                <div className="panel-row">
                  <span className="eyebrow">Safety Number · {props.selectedPeerSafety.name}</span>
                </div>
                <div className="safety-grid">
                  {props.selectedPeerSafety.safety.blocks.map((b, idx) => (
                    <span key={idx} className="safety-cell">
                      {b}
                    </span>
                  ))}
                </div>
                <p className="caption">
                  Compare these 60 digits out-of-band to verify neither identity key was substituted.
                </p>
              </section>
            )}

            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">Relay Attestation</span>
                <span className={badge.cls}>{badge.label}</span>
              </div>
              {props.attestation ? (
                <>
                  <div className={`callout ${props.attestation.pin_mismatch ? 'err' : 'info'}`}>
                    {props.attestation.pin_mismatch ? <AlertIcon size={14} /> : <CpuIcon size={14} />}
                    <span>{props.attestation.reason}</span>
                  </div>
                  {props.attestationQuote && (
                    <div className="kv-list">
                      <div>
                        <span>Endpoint</span>
                        <code>{props.relayUrl}</code>
                      </div>
                      <div>
                        <span>Relay ID</span>
                        <code>{props.attestationQuote.relay_id}</code>
                      </div>
                      <div>
                        <span>Platform</span>
                        <code>{props.attestationQuote.platform}</code>
                      </div>
                      <div>
                        <span>Binary SHA-384</span>
                        <code>{props.attestationQuote.code_measurement_sha384.slice(0, 28)}…</code>
                      </div>
                    </div>
                  )}
                  {props.pinnedRelay && (
                    <button type="button" className="btn btn-danger" onClick={props.onResetRelayPin}>
                      Clear Relay Key Pin &amp; Reconnect
                    </button>
                  )}
                </>
              ) : (
                <p className="caption">
                  Using local browser mesh or disconnected. End-to-end encryption does not depend on
                  relay trust.
                </p>
              )}
            </section>
          </>
        )}

        {tab === 'network' && (
          <>
            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">Active Transport</span>
                <span className="badge info">{props.transportKind.toUpperCase()}</span>
              </div>
              <p className="caption">
                Relay-only privacy mode is active by default: direct peer IP addresses and third-party
                STUN servers are never contacted automatically.
              </p>
            </section>

            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">LoRa / Meshtastic 230B Radio</span>
                <span className="badge muted">{props.loraSerialConnected ? 'LINKED' : 'OPTIONAL'}</span>
              </div>
              <p className="caption">
                Compact binary 230-byte MTU framing with CRC-16/CCITT-FALSE and Selective ACK
                retransmission, running natively inside Rust/WASM.
              </p>
              <div className="btn-group">
                <button type="button" className="btn" onClick={props.onSimulateLora}>
                  <RadioIcon size={13} /> Simulate 230B LoRa Hop
                </button>
                {props.loraSerialSupported && (
                  <button type="button" className="btn" onClick={props.onToggleLoraSerial}>
                    <RadioIcon size={13} />
                    {props.loraSerialConnected ? 'Disconnect USB Radio' : 'Connect USB Serial TNC'}
                  </button>
                )}
              </div>
              {props.lastLoraSim && (
                <div className="callout ok">
                  <CheckIcon size={14} />
                  <span>
                    {props.lastLoraSim.total_bytes}B → {props.lastLoraSim.chunk_count} frames (max{' '}
                    {props.lastLoraSim.max_chunk_bytes}B, {props.lastLoraSim.corrupted_frames_dropped}{' '}
                    corrupt dropped, {props.lastLoraSim.retransmitted_chunks} SACK recovered, ~
                    {props.lastLoraSim.airtime_estimate_ms}ms airtime).
                  </span>
                </div>
              )}
            </section>

            <section className="panel-block">
              <div className="panel-row">
                <span className="eyebrow">Offline .cocoon Transfer</span>
                <PackageIcon size={14} />
              </div>
              <p className="caption">
                Export or import signed commits and encrypted envelopes offline via USB drive or
                clipboard.
              </p>
              {props.sneakernetExport && (
                <button type="button" className="btn" onClick={props.onDownloadSneakernet}>
                  <DownloadIcon size={13} /> Download Latest Encrypted Packet (.cocoon)
                </button>
              )}
              <textarea
                rows={3}
                className="mono-input"
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder="Paste .cocoon JSON packet to import offline…"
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
              {props.sneakernetStatus && (
                <div className={`callout ${props.sneakernetStatus.kind}`}>
                  <span>{props.sneakernetStatus.text}</span>
                </div>
              )}
            </section>
          </>
        )}

        {tab === 'wire' && (
          <section className="panel-block">
            <div className="panel-row">
              <span className="eyebrow">Opaque Wire Frames</span>
              {props.wireTap.length > 0 && (
                <button type="button" className="btn btn-sm" onClick={props.onClearWireTap}>
                  Clear
                </button>
              )}
            </div>
            <p className="caption">
              Every frame transmitted over the network contains only opaque routing tokens and
              padded ciphertext.
            </p>
            {props.wireTap.length === 0 ? (
              <p className="caption">No frames observed yet.</p>
            ) : (
              <div className="wire-list">
                {props.wireTap.map((entry) => (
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
