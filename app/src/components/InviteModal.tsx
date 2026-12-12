import React, { useEffect, useState } from 'react';
import type { ReachabilityInfo } from '../engine/transport';
import { AlertIcon, CheckIcon, CloseIcon, CopyIcon, ShareLinkIcon } from './Icons';

interface InviteModalProps {
  roomName: string;
  inviteUrl: string;
  inviteToken: string;
  singleUse: boolean;
  countdown: string;
  reachability: ReachabilityInfo;
  onMintSingleUse: () => void;
  onClose: () => void;
}

export function InviteModal({
  roomName,
  inviteUrl,
  inviteToken,
  singleUse,
  countdown,
  reachability,
  onMintSingleUse,
  onClose,
}: InviteModalProps) {
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [copied, setCopied] = useState<'url' | 'code' | null>(null);

  // Lazy-load `qrcode` only when the user actually opens the Invite modal
  useEffect(() => {
    let cancelled = false;
    if (!inviteUrl) return;
    import('qrcode')
      .then((mod) =>
        mod.default.toDataURL(inviteUrl, {
          width: 210,
          margin: 2,
          color: { dark: '#080B10', light: '#FFFFFF' },
        }),
      )
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl('');
      });
    return () => {
      cancelled = true;
    };
  }, [inviteUrl]);

  const copyText = async (which: 'url' | 'code', val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopied(which);
      window.setTimeout(() => setCopied((c) => (c === which ? null : c)), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  const isLocalWarning = reachability.kind !== 'network';

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Share room invitation"
      onClick={onClose}
    >
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="panel-row">
          <h3>Invite to {roomName}</h3>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close invite">
            <CloseIcon size={15} />
          </button>
        </div>

        <div className={`callout ${isLocalWarning ? 'warn' : 'info'}`}>
          {isLocalWarning && <AlertIcon size={15} />}
          <span>{reachability.inviteNotice}</span>
        </div>

        <div className="qr-box">
          {qrDataUrl ? (
            <img src={qrDataUrl} alt="Room invitation QR code" />
          ) : (
            <span className="muted-text">Preparing QR code…</span>
          )}
          <span className="badge info">
            {singleUse ? 'SINGLE-USE' : 'ROOM INVITE'} · EXPIRES IN {countdown}
          </span>
        </div>

        <div className="btn-group">
          <button
            type="button"
            className="btn btn-primary flex-1"
            onClick={() => void copyText('url', inviteUrl)}
          >
            {copied === 'url' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
            {copied === 'url' ? 'Link copied' : 'Copy invite link'}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => void copyText('code', inviteToken)}
          >
            {copied === 'code' ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
            Copy code
          </button>
        </div>

        <div className="btn-group">
          <button type="button" className="btn flex-1" onClick={onMintSingleUse}>
            Create single-use link
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => window.open(inviteUrl, '_blank', 'noopener,noreferrer')}
          >
            <ShareLinkIcon size={14} /> Open 2nd tab
          </button>
        </div>
      </div>
    </div>
  );
}
