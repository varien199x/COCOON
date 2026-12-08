import React from 'react';
import type { TransportKind, MeshRouterStats } from '../mesh/router';
import type { WebRtcPeerState } from '../mesh/webrtc';
import type { LoraSimulationResult } from '../mesh/lora';
import { RadioIcon, RefreshIcon } from './Icons';

interface MeshRouteVisualizerProps {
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
  onDialWebRtc: () => void;
  onSimulateLora: () => void;
  onToggleLoraSerial: () => void;
}

function transportLabel(t: TransportKind): string {
  switch (t) {
    case 'webrtc-p2p':
      return 'P2P WEBRTC';
    case 'mesh-gossip':
      return 'MESH 2-HOP';
    case 'lora-230b':
      return 'LORA 230B';
    case 'sneakernet':
      return 'SNEAKERNET';
    default:
      return 'RELAY TEE';
  }
}

export function MeshRouteVisualizer({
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
  onDialWebRtc,
  onSimulateLora,
  onToggleLoraSerial,
}: MeshRouteVisualizerProps) {
  const isDirect = activeTransport === 'webrtc-p2p';
  const isLora = activeTransport === 'lora-230b';
  const isMesh = activeTransport === 'mesh-gossip';

  const strokeColor = isDirect
    ? '#22d3a6'
    : isLora
      ? '#f5a623'
      : isMesh
        ? '#38bdf8'
        : '#7fd0f7';

  const midLabel = isDirect
    ? 'ICE/STUN P2P'
    : isLora
      ? 'LORA 230B MTU'
      : isMesh
        ? `MESH ${Math.max(2, hopCount)}-HOP`
        : 'TEE RELAY';

  return (
    <div className="inspector-section">
      <div className="inspector-section-head">
        <span>MESH ROUTE &amp; TRANSPORT</span>
        <span className={`transport-pill ${activeTransport}`}>{transportLabel(activeTransport)}</span>
      </div>

      <div className="route-svg-box">
        <svg viewBox="0 0 340 94" width="100%" height="94" role="img" aria-label="Active encrypted transport route">
          {/* Background coordinate grid */}
          <line x1="12" y1="47" x2="328" y2="47" stroke="rgba(190,210,235,0.14)" strokeDasharray="3 3" />

          {/* Active route path */}
          {isDirect ? (
            <line x1="76" y1="47" x2="264" y2="47" stroke={strokeColor} strokeWidth="2" />
          ) : (
            <>
              <line x1="76" y1="47" x2="132" y2="47" stroke={strokeColor} strokeWidth="1.75" />
              <line x1="208" y1="47" x2="264" y2="47" stroke={strokeColor} strokeWidth="1.75" />
            </>
          )}

          {/* Local node */}
          <rect x="8" y="25" width="68" height="44" fill="rgba(10,14,20,0.92)" stroke="#38bdf8" strokeWidth="1.2" />
          <text x="42" y="43" textAnchor="middle" fill="#eef4fb" fontFamily="SUSE Mono, monospace" fontSize="9.5">
            YOU
          </text>
          <text x="42" y="57" textAnchor="middle" fill="#7fd0f7" fontFamily="SUSE Mono, monospace" fontSize="8">
            {localUserId.slice(0, 9)}
          </text>

          {/* Mid-hop node or Direct badge */}
          {isDirect ? (
            <>
              <rect x="122" y="33" width="96" height="28" fill="rgba(34,211,166,0.12)" stroke="#22d3a6" strokeWidth="1" />
              <text x="170" y="50" textAnchor="middle" fill="#7ff0cf" fontFamily="SUSE Mono, monospace" fontSize="9">
                DIRECT 0-HOP
              </text>
            </>
          ) : (
            <>
              <rect x="132" y="25" width="76" height="44" fill="rgba(10,14,20,0.92)" stroke={strokeColor} strokeWidth="1.2" />
              <text x="170" y="43" textAnchor="middle" fill="#eef4fb" fontFamily="SUSE Mono, monospace" fontSize="8.5">
                {midLabel}
              </text>
              <text x="170" y="57" textAnchor="middle" fill="#9cb0c7" fontFamily="SUSE Mono, monospace" fontSize="8">
                {isLora ? 'CRC-16' : 'OPAQUE CT'}
              </text>
            </>
          )}

          {/* Peer node */}
          <rect
            x="264"
            y="25"
            width="68"
            height="44"
            fill="rgba(10,14,20,0.92)"
            stroke={peerUserId ? '#22d3a6' : 'rgba(190,210,235,0.22)'}
            strokeWidth="1.2"
          />
          <text x="298" y="43" textAnchor="middle" fill="#eef4fb" fontFamily="SUSE Mono, monospace" fontSize="9.5">
            PEER
          </text>
          <text x="298" y="57" textAnchor="middle" fill="#9cb0c7" fontFamily="SUSE Mono, monospace" fontSize="8">
            {peerUserId ? peerUserId.slice(0, 9) : 'UNSET'}
          </text>

          {/* Bottom telemetry line */}
          <text x="170" y="86" textAnchor="middle" fill="#8094ab" fontFamily="SUSE Mono, monospace" fontSize="8">
            NO VPN · XChaCha20-Poly1305 E2EE · SEEN {meshStats.seenPackets} · FWD {meshStats.forwardedCount} · LOOPS {meshStats.droppedLoops}
          </text>
        </svg>
      </div>

      <div className="kv-grid">
        <div className="kv-cell">
          <span>WEBRTC P2P</span>
          <strong>{webrtcState.toUpperCase()}</strong>
        </div>
        <div className="kv-cell">
          <span>RELAY FALLBACK</span>
          <strong>{relayConnected ? 'READY' : 'OFFLINE'}</strong>
        </div>
        <div className="kv-cell">
          <span>LORA SERIAL</span>
          <strong>{loraSerialConnected ? 'LINKED' : loraSerialSupported ? 'IDLE' : 'SIM ONLY'}</strong>
        </div>
      </div>

      <div className="btn-row">
        <button
          className="btn"
          onClick={onDialWebRtc}
          disabled={!peerUserId || !relayConnected}
          title="Negotiate direct browser-to-browser WebRTC DataChannel via STUN (no VPN)"
        >
          <RefreshIcon size={13} />
          {webrtcState === 'connected' ? 'P2P Active' : 'Dial P2P'}
        </button>
        <button
          className="btn"
          onClick={onSimulateLora}
          title="Chunk a live encrypted payload into <=230B CRC-16 LoRa frames and reassemble out-of-order"
        >
          <RadioIcon size={13} />
          Sim LoRa 230B
        </button>
      </div>

      {loraSerialSupported && (
        <button className="btn" onClick={onToggleLoraSerial}>
          <RadioIcon size={13} />
          {loraSerialConnected ? 'Disconnect USB LoRa TNC' : 'Connect USB LoRa / Meshtastic Serial'}
        </button>
      )}

      {lastLoraSim && (
        <div className="notice ok mono-sm">
          LoRa 230B Hop OK: {lastLoraSim.totalBytes}B &rarr; {lastLoraSim.chunkCount} frames (max{' '}
          {lastLoraSim.maxChunkBytes}B, {lastLoraSim.crcChecksPassed} CRC-16 OK,{' '}
          {lastLoraSim.corruptedFramesDropped} corrupt dropped, ~{lastLoraSim.airtimeEstimateMs}ms airtime)
        </div>
      )}
    </div>
  );
}
