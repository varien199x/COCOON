import React from 'react';
import type { SignedIdentityBundle, SafetyNumber } from '../crypto/pqc';
import type { AttestationVerificationResult, PinnedRelayRecord } from '../crypto/tee';
import type { CustodyMode, StoredLocalVault } from '../crypto/vault';
import {
  AlertIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  CpuIcon,
  DownloadIcon,
  KeyIcon,
  PackageIcon,
  QrCodeIcon,
  Reticle,
  SearchIcon,
  ShareLinkIcon,
  ShieldCheckIcon,
  UploadIcon,
} from './Icons';

export type ActiveModal =
  | null
  | 'tee-inspector'
  | 'share-invite'
  | 'add-contact'
  | 'safety-qr'
  | 'custody'
  | 'sneakernet';

interface ModalsProps {
  modal: ActiveModal;
  onClose: () => void;
  // TEE Inspector
  attestation: AttestationVerificationResult | null;
  pinnedRelay: PinnedRelayRecord | null;
  wsUrl: string;
  onResetRelayPin: () => void;
  // Share Invite
  myBundle: SignedIdentityBundle;
  inviteUrl: string;
  inviteDeepUri: string;
  qrDataUrl: string;
  copiedFlag: string | null;
  onCopy: (label: string, value: string) => void;
  onOpenPairedTab: () => void;
  // Add Contact
  addPeerIdInput: string;
  onChangeAddPeerId: (val: string) => void;
  addInviteText: string;
  onChangeAddInviteText: (val: string) => void;
  addError: string | null;
  relayConnected: boolean;
  onLookupRelayPeer: () => void;
  onImportInviteText: () => void;
  // Safety QR
  safetyNumber: SafetyNumber | null;
  peerUserId: string | null;
  // Custody & Vault
  custodyMode: CustodyMode;
  storedLocalVault: StoredLocalVault | null;
  webAuthnSupported: boolean;
  vaultPassphrase: string;
  onChangeVaultPassphrase: (v: string) => void;
  vaultImportText: string;
  onChangeVaultImportText: (v: string) => void;
  vaultStatus: { kind: 'ok' | 'err'; msg: string } | null;
  vaultBusy: boolean;
  onSaveLocalPassphraseVault: () => void;
  onSaveLocalPasskeyVault: () => void;
  onClearLocalVault: () => void;
  onExportVaultFile: () => void;
  onImportVaultFile: () => void;
  onVaultFileSelect: (ev: React.ChangeEvent<HTMLInputElement>) => void;
  // Sneakernet Drop
  sneakernetExportText: string;
  sneakernetImportText: string;
  onChangeSneakernetImportText: (v: string) => void;
  sneakernetStatus: { kind: 'ok' | 'err'; msg: string } | null;
  onDownloadSneakernetDrop: () => void;
  onImportSneakernetDrop: () => void;
  onSneakernetFileSelect: (ev: React.ChangeEvent<HTMLInputElement>) => void;
}

export function Modals(props: ModalsProps) {
  const { modal, onClose } = props;
  if (!modal) return null;

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true">
      <div className="modal-card reticle-host" onClick={(e) => e.stopPropagation()}>
        <Reticle />

        {modal === 'tee-inspector' && (
          <>
            <div className="modal-head">
              <h3 style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <CpuIcon size={16} /> Relay TEE Attestation Inspector
              </h3>
              <button className="btn btn-icon" onClick={onClose}>
                <CloseIcon size={15} />
              </button>
            </div>

            {props.attestation?.pinMismatch && (
              <div className="notice err">
                <AlertIcon size={15} />
                <div>
                  <strong>PINNED RELAY KEY / MEASUREMENT CHANGED!</strong>
                  <div>{props.attestation.reason}</div>
                </div>
              </div>
            )}

            {props.attestation?.valid && props.attestation.quote ? (
              <>
                <div className={`notice ${props.attestation.mode === 'HARDWARE_TEE' ? 'ok' : ''}`}>
                  <ShieldCheckIcon size={15} />
                  <div>
                    <strong>
                      {props.attestation.mode === 'HARDWARE_TEE'
                        ? 'HARDWARE TEE ATTESTED (SEV-SNP / TDX)'
                        : 'LOCAL DEV ATTESTATION QUOTE (HONEST SOFTWARE-MEASURED)'}
                    </strong>
                    <div className="muted" style={{ marginTop: 2 }}>
                      ML-DSA-87 signature verified against live 32B WebSocket challenge nonce.
                    </div>
                  </div>
                </div>

                <div className="mono-kv detailed">
                  <div>
                    <span>RELAY URL</span>
                    <code>{props.wsUrl}</code>
                  </div>
                  <div>
                    <span>ATTESTATION MODE</span>
                    <code>{props.attestation.quote.attestation_mode}</code>
                  </div>
                  <div>
                    <span>PLATFORM</span>
                    <code>{props.attestation.quote.platform}</code>
                  </div>
                  <div>
                    <span>RELAY ID (ML-DSA-87)</span>
                    <code>{props.attestation.quote.relayId}</code>
                  </div>
                  <div>
                    <span>CODE SHA-384</span>
                    <code>{props.attestation.quote.codeMeasurementSha384}</code>
                  </div>
                  <div>
                    <span>PCR0 REGISTER</span>
                    <code>{props.attestation.quote.pcr0Sha384}</code>
                  </div>
                  <div>
                    <span>MRTD REGISTER</span>
                    <code>{props.attestation.quote.mrtdSha384}</code>
                  </div>
                  <div>
                    <span>EPHEMERAL ML-KEM-1024</span>
                    <code>{props.attestation.kemDigestHex?.slice(0, 48)}...</code>
                  </div>
                </div>
              </>
            ) : (
              <div className="notice warn">
                <AlertIcon size={15} />
                <span>{props.attestation?.reason ?? 'Not yet attested. Connect to a COCOON v3 relay.'}</span>
              </div>
            )}

            {props.pinnedRelay && (
              <div className="btn-row">
                <button className="btn btn-danger" onClick={props.onResetRelayPin}>
                  Reset Pinned Relay Key &amp; Reconnect
                </button>
              </div>
            )}
          </>
        )}

        {modal === 'share-invite' && (
          <>
            <div className="modal-head">
              <h3 style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <ShareLinkIcon size={16} /> Share Signed Invite Link
              </h3>
              <button className="btn btn-icon" onClick={onClose}>
                <CloseIcon size={15} />
              </button>
            </div>
            <p className="muted" style={{ margin: 0 }}>
              Anyone opening this link automatically verifies your <strong>ML-DSA-87</strong> bundle and starts an{' '}
              <strong>X25519 + ML-KEM-1024</strong> encrypted chat in one click — zero VPN required.
            </p>
            <div className="qr-frame">
              {props.qrDataUrl ? <img src={props.qrDataUrl} alt="COCOON Invite QR Code" /> : <div className="muted">Generating QR...</div>}
              <span className="mono-sm" style={{ color: 'var(--azure-hi)' }}>
                @{props.myBundle.userId} · ML-DSA-87 Signed
              </span>
            </div>
            <div className="btn-row">
              <button
                className="btn chip on reticle-host"
                onClick={() => props.onCopy('invite-url', props.inviteUrl)}
              >
                <Reticle />
                {props.copiedFlag === 'invite-url' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
                {props.copiedFlag === 'invite-url' ? 'Copied Invite URL!' : 'Copy 1-Click Invite URL'}
              </button>
              <button className="btn" onClick={() => props.onCopy('invite-uri', props.inviteDeepUri)}>
                {props.copiedFlag === 'invite-uri' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
                Copy cocoon:// URI
              </button>
            </div>
            <button
              className="btn"
              onClick={props.onOpenPairedTab}
              title="Opens a second browser tab pre-loaded with your signed invite link"
            >
              <ShareLinkIcon size={14} />
              Open Paired 2nd Tab (1-Click Local Test)
            </button>
            <button
              className="btn"
              onClick={() => props.onCopy('bundle-json', JSON.stringify(props.myBundle))}
            >
              {props.copiedFlag === 'bundle-json' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
              Copy Raw Signed Bundle JSON (Offline)
            </button>
          </>
        )}

        {modal === 'add-contact' && (
          <>
            <div className="modal-head">
              <h3>Add Contact</h3>
              <button className="btn btn-icon" onClick={onClose}>
                <CloseIcon size={15} />
              </button>
            </div>

            <div className="field">
              <label htmlFor="add-invite-input">Paste Invite Link (#invite=... / cocoon:// / JSON)</label>
              <textarea
                id="add-invite-input"
                rows={3}
                className="mono"
                value={props.addInviteText}
                onChange={(e) => props.onChangeAddInviteText(e.target.value)}
                placeholder="Paste http://.../#invite=... or cocoon://invite/... or signed bundle JSON"
              />
              <button
                className="btn chip on reticle-host"
                style={{ marginTop: 4 }}
                onClick={props.onImportInviteText}
                disabled={!props.addInviteText.trim()}
              >
                <Reticle />
                <ShieldCheckIcon size={14} /> Verify ML-DSA-87 Invite &amp; Connect
              </button>
            </div>

            <div className="divider-label">OR LOOKUP ON RELAY</div>

            <div className="field">
              <label htmlFor="add-relay-id">Peer Handle on Relay</label>
              <div className="input-row">
                <input
                  id="add-relay-id"
                  type="text"
                  className="mono"
                  value={props.addPeerIdInput}
                  onChange={(e) => props.onChangeAddPeerId(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') props.onLookupRelayPeer();
                  }}
                  placeholder="bob"
                />
                <button
                  className="btn"
                  onClick={props.onLookupRelayPeer}
                  disabled={!props.relayConnected || !props.addPeerIdInput.trim()}
                >
                  <SearchIcon size={14} /> Lookup
                </button>
              </div>
            </div>

            {props.addError && (
              <div className="notice err">
                <AlertIcon size={14} />
                <span>{props.addError}</span>
              </div>
            )}
          </>
        )}

        {modal === 'safety-qr' && props.safetyNumber && (
          <>
            <div className="modal-head">
              <h3 style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <QrCodeIcon size={16} /> Safety Number · {props.peerUserId}
              </h3>
              <button className="btn btn-icon" onClick={onClose}>
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="qr-frame">
              {props.qrDataUrl && <img src={props.qrDataUrl} alt="Safety Number QR" />}
              <div className="safety-grid" style={{ width: '100%' }}>
                {props.safetyNumber.blocks.map((b, i) => (
                  <span key={i} className="safety-block">
                    {b}
                  </span>
                ))}
              </div>
            </div>
            <p className="muted" style={{ margin: 0 }}>
              Compare these 60 digits or scan the QR out-of-band to guarantee zero MITM substitution on both{' '}
              <code>ML-DSA-87</code> identity keys.
            </p>
          </>
        )}

        {modal === 'custody' && (
          <>
            <div className="modal-head">
              <h3 style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <KeyIcon size={16} /> Key Custody &amp; Encrypted Vault
              </h3>
              <button className="btn btn-icon" onClick={onClose}>
                <CloseIcon size={15} />
              </button>
            </div>

            <div className="notice ok">
              <ShieldCheckIcon size={15} />
              <div>
                <strong>Active Mode: {props.custodyMode.toUpperCase()}</strong>
                <div className="muted">
                  Zero raw private keys in <code>localStorage</code>. Default is RAM-only ephemeral custody.
                </div>
              </div>
            </div>

            <div className="field">
              <label htmlFor="vault-pass-input">Vault Passphrase (PBKDF2-SHA-384 200k + AES-256-GCM)</label>
              <input
                id="vault-pass-input"
                type="password"
                value={props.vaultPassphrase}
                onChange={(e) => props.onChangeVaultPassphrase(e.target.value)}
                placeholder="Minimum 8 characters..."
              />
            </div>

            <div className="btn-row">
              <button
                className="btn chip on"
                disabled={props.vaultBusy || props.vaultPassphrase.length < 8}
                onClick={props.onSaveLocalPassphraseVault}
              >
                Save Encrypted to IndexedDB
              </button>
              <button
                className="btn"
                disabled={props.vaultBusy || !props.webAuthnSupported}
                onClick={props.onSaveLocalPasskeyVault}
                title={
                  props.webAuthnSupported
                    ? 'Bind IndexedDB vault encryption key to a hardware Passkey via WebAuthn PRF'
                    : 'WebAuthn Passkey PRF unavailable in this browser'
                }
              >
                Lock with Passkey PRF
              </button>
            </div>

            <div className="btn-row">
              <button
                className="btn"
                disabled={props.vaultBusy || props.vaultPassphrase.length < 8}
                onClick={props.onExportVaultFile}
              >
                <DownloadIcon size={13} /> Export .vault.json
              </button>
              {props.storedLocalVault && (
                <button className="btn btn-danger" disabled={props.vaultBusy} onClick={props.onClearLocalVault}>
                  Wipe IndexedDB Store
                </button>
              )}
            </div>

            <div className="divider-label">IMPORT BACKUP VAULT</div>
            <div className="field">
              <input type="file" accept=".json,application/json" onChange={props.onVaultFileSelect} />
              <textarea
                rows={2}
                className="mono"
                value={props.vaultImportText}
                onChange={(e) => props.onChangeVaultImportText(e.target.value)}
                placeholder="Or paste .cocoon-v2.vault.json contents..."
              />
              <button
                className="btn"
                disabled={props.vaultBusy || !props.vaultImportText.trim() || !props.vaultPassphrase}
                onClick={props.onImportVaultFile}
              >
                <UploadIcon size={13} /> Unlock &amp; Restore into RAM
              </button>
            </div>

            {props.vaultStatus && (
              <div className={`notice ${props.vaultStatus.kind === 'ok' ? 'ok' : 'err'}`}>
                <span>{props.vaultStatus.msg}</span>
              </div>
            )}
          </>
        )}

        {modal === 'sneakernet' && (
          <>
            <div className="modal-head">
              <h3 style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                <PackageIcon size={16} /> Offline Sneakernet Drop (.cocoon)
              </h3>
              <button className="btn btn-icon" onClick={onClose}>
                <CloseIcon size={15} />
              </button>
            </div>
            <p className="muted" style={{ margin: 0 }}>
              Exchange signed handshakes or encrypted envelopes completely offline via USB drive, AirDrop, or clipboard — zero server required.
            </p>
            {props.sneakernetExportText && (
              <div className="field">
                <label>Latest Outbound Encrypted Packet</label>
                <textarea rows={4} className="mono" readOnly value={props.sneakernetExportText} />
                <div className="btn-row">
                  <button
                    className="btn"
                    onClick={() => props.onCopy('sneakernet', props.sneakernetExportText)}
                  >
                    {props.copiedFlag === 'sneakernet' ? <CheckIcon size={13} /> : <CopyIcon size={13} />}
                    Copy Packet
                  </button>
                  <button className="btn" onClick={props.onDownloadSneakernetDrop}>
                    <DownloadIcon size={13} /> Download .cocoon
                  </button>
                </div>
              </div>
            )}

            <div className="divider-label">IMPORT RECEIVED .COCOON PACKET</div>
            <div className="field">
              <input type="file" accept=".cocoon,.json,application/json" onChange={props.onSneakernetFileSelect} />
              <textarea
                rows={4}
                className="mono"
                value={props.sneakernetImportText}
                onChange={(e) => props.onChangeSneakernetImportText(e.target.value)}
                placeholder="Paste .cocoon drop JSON (invite, signed handshake, or encrypted envelope)..."
              />
              <button
                className="btn chip on reticle-host"
                disabled={!props.sneakernetImportText.trim()}
                onClick={props.onImportSneakernetDrop}
              >
                <Reticle />
                <UploadIcon size={13} /> Decrypt / Import Offline Packet
              </button>
            </div>

            {props.sneakernetStatus && (
              <div className={`notice ${props.sneakernetStatus.kind === 'ok' ? 'ok' : 'err'}`}>
                <span>{props.sneakernetStatus.msg}</span>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
