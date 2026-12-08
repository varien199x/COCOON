import React, { useState } from 'react';
import { formatCanonicalAad, type WireEnvelope } from '../crypto/envelope';
import { SUITE_ID, type SafetyNumber } from '../crypto/pqc';
import type { RatchetSnapshot } from '../crypto/ratchet';
import type { AttestationVerificationResult } from '../crypto/tee';
import type { LoraSimulationResult } from '../mesh/lora';
import type { MeshRouterStats, TransportKind } from '../mesh/router';
import type { WebRtcPeerState } from '../mesh/webrtc';
import type { WireTapEvent } from '../transport/ws';
import {
  CheckIcon,
  CloseIcon,
  CpuIcon,
  QrCodeIcon,
  RefreshIcon,
  Reticle,
  ShieldCheckIcon,
  TerminalIcon,
} from './Icons';
import { MeshRouteVisualizer } from './MeshRouteVisualizer';

interface InspectorDrawerProps {
  localUserId: string;
  peerUserId: string | null;
  activeTransport: TransportKind;
  webrtcState: WebRtcPeerState;
  relayConnected: boolean;
  loraSerialConnected: boolean;
  loraSerialSupported: boolean;
  lastLoraSim: LoraSimulationResult | null;
  meshStats: MeshRouterStats;
  hopCount: number;
  ratchetSnapshot: RatchetSnapshot | null;
  safetyNumber: SafetyNumber | null;
  isSafetyVerified: boolean;
  attestation: AttestationVerificationResult | null;
  wireEvents: WireTapEvent[];
  onClose: () => void;
  onDialWebRtc: () => void;
  onSimulateLora: () => void;
  onToggleLoraSerial: () => void;
  onRekeyEpoch: () => void;
  onToggleSafetyVerified: () => void;
  onOpenSafetyQr: () => void;
  onOpenTeeModal: () => void;
  onClearWire: () => void;
}

type InspectorTab = 'route' | 'crypto' | 'wire';

function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function compactWirePayload(payload: unknown): string {
  const clone = JSON.parse(
    JSON.stringify(payload, (key, val) => {
      if (typeof val === 'string' && val.length > 68 && key !== 'from' && key !== 'to') {
        return `${val.slice(0, 32)}...[${val.length} chars]`;
      }
      return val;
    }),
  );
  return JSON.stringify(clone, null, 2);
}

export function InspectorDrawer({
  localUserId,
  peerUserId,
  activeTransport,
  webrtcState,
  relayConnected,
  loraSerialConnected,
  loraSerialSupported,
  lastLoraSim,
  meshStats,
  hopCount,
  ratchetSnapshot,
  safetyNumber,
  isSafetyVerified,
  attestation,
  wireEvents,
  onClose,
  onDialWebRtc,
  onSimulateLora,
  onToggleLoraSerial,
  onRekeyEpoch,
  onToggleSafetyVerified,
  onOpenSafetyQr,
  onOpenTeeModal,
  onClearWire,
}: InspectorDrawerProps) {
  const [tab, setTab] = useState<InspectorTab>('route');

  return (
    <aside className="inspector-drawer" aria-label="Cryptographic & Mesh Inspector">
      <div className="wire-header">
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
          <TerminalIcon size={13} />
          INSPECTOR
        </span>
        <button className="btn btn-icon" onClick={onClose} title="Close Inspector">
          <CloseIcon size={14} />
        </button>
      </div>

      <div className="inspector-tabs" role="tablist">
        <button
          role="tab"
          aria-selected={tab === 'route'}
          className={`inspector-tab ${tab === 'route' ? 'active' : ''}`}
          onClick={() => setTab('route')}
        >
          Route &amp; LoRa
        </button>
        <button
          role="tab"
          aria-selected={tab === 'crypto'}
          className={`inspector-tab ${tab === 'crypto' ? 'active' : ''}`}
          onClick={() => setTab('crypto')}
        >
          PQC &amp; Safety
        </button>
        <button
          role="tab"
          aria-selected={tab === 'wire'}
          className={`inspector-tab ${tab === 'wire' ? 'active' : ''}`}
          onClick={() => setTab('wire')}
        >
          Wire ({wireEvents.length})
        </button>
      </div>

      <div className="inspector-body">
        {tab === 'route' && (
          <>
            <MeshRouteVisualizer
              localUserId={localUserId}
              peerUserId={peerUserId}
              activeTransport={activeTransport}
              webrtcState={webrtcState}
              relayConnected={relayConnected}
              loraSerialConnected={loraSerialConnected}
              loraSerialSupported={loraSerialSupported}
              lastLoraSim={lastLoraSim}
              meshStats={meshStats}
              hopCount={hopCount}
              onDialWebRtc={onDialWebRtc}
              onSimulateLora={onSimulateLora}
              onToggleLoraSerial={onToggleLoraSerial}
            />

            <div className="inspector-section">
              <div className="inspector-section-head">
                <span>TEE ATTESTATION</span>
                <span
                  className={`badge ${
                    attestation?.valid
                      ? attestation.mode === 'HARDWARE_TEE'
                        ? 'verified'
                        : 'azure'
                      : 'unverified'
                  }`}
                >
                  {attestation?.valid
                    ? attestation.mode === 'HARDWARE_TEE'
                      ? 'TEE ATTESTED'
                      : 'LOCAL DEV QUOTE'
                    : attestation?.pinMismatch
                      ? 'PIN MISMATCH'
                      : 'UNATTESTED'}
                </span>
              </div>
              {attestation?.quote ? (
                <div className="mono-kv">
                  <div>
                    <span>RELAY ID</span>
                    <code>{attestation.quote.relayId}</code>
                  </div>
                  <div>
                    <span>PCR0</span>
                    <code>{attestation.quote.pcr0Sha384.slice(0, 24)}...</code>
                  </div>
                  <div>
                    <span>CODE SHA-384</span>
                    <code>{attestation.quote.codeMeasurementSha384.slice(0, 24)}...</code>
                  </div>
                </div>
              ) : (
                <div className="muted">Connect to relay to verify ML-DSA-87 attestation quote.</div>
              )}
              <button className="btn" onClick={onOpenTeeModal}>
                <CpuIcon size={13} /> Open Attestation Inspector
              </button>
            </div>
          </>
        )}

        {tab === 'crypto' && (
          <>
            <div className="inspector-section">
              <div className="inspector-section-head">
                <span>CNSA 2.0 SESSION TELEMETRY</span>
                <span className="badge azure">{ratchetSnapshot ? `EPOCH ${ratchetSnapshot.epoch}` : 'IDLE'}</span>
              </div>
              <div className="mono-sm" style={{ color: 'var(--azure-hi)' }}>
                {SUITE_ID}
              </div>
              <div className="kv-grid">
                <div className="kv-cell">
                  <span>TX SEQ</span>
                  <strong>{ratchetSnapshot ? ratchetSnapshot.sendSeq : '—'}</strong>
                </div>
                <div className="kv-cell">
                  <span>RX NEXT</span>
                  <strong>{ratchetSnapshot ? ratchetSnapshot.recvNextSeq : '—'}</strong>
                </div>
                <div className="kv-cell">
                  <span>SKIP BUF</span>
                  <strong>{ratchetSnapshot ? ratchetSnapshot.skippedBuffered : '—'}</strong>
                </div>
              </div>
              <div className="cta-pad">
                <button
                  className="btn chip on reticle-host"
                  style={{ width: '100%' }}
                  disabled={!peerUserId}
                  onClick={onRekeyEpoch}
                >
                  <Reticle />
                  <RefreshIcon size={13} />
                  {ratchetSnapshot ? `Rekey to Epoch ${ratchetSnapshot.epoch + 1}` : 'Initiate Hybrid Handshake'}
                </button>
              </div>
            </div>

            <div className="inspector-section">
              <div className="inspector-section-head">
                <span>SAFETY NUMBER (SHA-384)</span>
                {safetyNumber && (
                  <span className={`badge ${isSafetyVerified ? 'verified' : 'unverified'}`}>
                    {isSafetyVerified ? 'VERIFIED' : 'UNVERIFIED'}
                  </span>
                )}
              </div>
              {safetyNumber ? (
                <>
                  <div className="safety-grid">
                    {safetyNumber.blocks.map((block, i) => (
                      <span key={i} className="safety-block">
                        {block}
                      </span>
                    ))}
                  </div>
                  <div className="btn-row">
                    <button
                      className={`btn ${isSafetyVerified ? 'btn-mint' : ''}`}
                      onClick={onToggleSafetyVerified}
                    >
                      {isSafetyVerified ? <CheckIcon size={13} /> : <ShieldCheckIcon size={13} />}
                      {isSafetyVerified ? 'Verified' : 'Mark Verified'}
                    </button>
                    <button className="btn" onClick={onOpenSafetyQr}>
                      <QrCodeIcon size={13} /> QR
                    </button>
                  </div>
                </>
              ) : (
                <div className="muted">Select a direct contact to compare 12x5-digit ML-DSA-87 Safety Numbers.</div>
              )}
            </div>
          </>
        )}

        {tab === 'wire' && (
          <div className="wire-list">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="muted" style={{ fontSize: 11 }}>
                Live opaque frames (zero plaintext)
              </span>
              {wireEvents.length > 0 && (
                <button className="btn" style={{ padding: '3px 8px', fontSize: 11 }} onClick={onClearWire}>
                  Clear
                </button>
              )}
            </div>
            {wireEvents.length === 0 ? (
              <div className="muted" style={{ padding: '12px 0' }}>
                No wire frames captured yet.
              </div>
            ) : (
              wireEvents.map((ev) => {
                let aadLine: string | null = null;
                if (ev.type === 'msg') {
                  const p = ev.payload as { envelope?: WireEnvelope };
                  if (p?.envelope) {
                    try {
                      aadLine = formatCanonicalAad(p.envelope);
                    } catch {
                      aadLine = null;
                    }
                  }
                }
                return (
                  <div key={ev.id} className="wire-item">
                    <div className="wire-item-head">
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <span className={`wire-dir ${ev.direction}`}>{ev.direction}</span>
                        <span className="wire-transport">{(ev.transport ?? 'relay').toUpperCase()}</span>
                      </span>
                      <span style={{ color: 'var(--dim)' }}>
                        {ev.bytes}B · {formatTime(ev.ts)}
                      </span>
                    </div>
                    <div className="wire-summary">{ev.summary}</div>
                    {aadLine && <div className="wire-aad">AAD: {aadLine}</div>}
                    <pre className="wire-pre">{compactWirePayload(ev.payload)}</pre>
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
