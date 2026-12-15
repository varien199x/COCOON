import React, { useEffect, useState } from 'react';
import type { ReachabilityInfo } from '../engine/transport';
import {
  AlertIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  ShareLinkIcon,
  ShieldCheckIcon,
} from './Icons';

interface InviteModalProps {
  roomName: string;
  inviteUrl: string;
  inviteToken: string;
  singleUse: boolean;
  remainingUses: number;
  countdown: string;
  reachability: ReachabilityInfo;
  onMintSingleUse: () => void;
  onMintMultiUse: () => void;
  onClose: () => void;
}

export function InviteModal({
  roomName,
  inviteUrl,
  inviteToken,
  singleUse,
  remainingUses,
  countdown,
  reachability,
  onMintSingleUse,
  onMintMultiUse,
  onClose,
}: InviteModalProps) {
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [copied, setCopied] = useState<'url' | 'code' | null>(null);

  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  // Lazy-load `qrcode` only when the user actually opens the Invite modal
  useEffect(() => {
    let cancelled = false;
    if (!inviteUrl) return;
    import('qrcode')
      .then((mod) =>
        mod.default.toDataURL(inviteUrl, {
          width: 210,
          margin: 2,
          color: { dark: '#080b10', light: '#ffffff' },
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
    <div className="scrim" onClick={onClose}>
      <section
        className="dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="invite-dlg-title"
        onClick={(e) => e.stopPropagation()}
      >
        <header>
          <h2 className="h2" id="invite-dlg-title">
            Invite to {roomName}
          </h2>
          <button
            type="button"
            className="btn btn--icon btn--quiet"
            onClick={onClose}
            aria-label="Close"
          >
            <CloseIcon />
          </button>
        </header>

        <p className={`callout${isLocalWarning ? ' callout--warn' : ''}`}>
          {isLocalWarning ? <AlertIcon /> : <ShieldCheckIcon />}
          <span>{reachability.inviteNotice}</span>
        </p>

        <div className="qr">
          {qrDataUrl ? (
            <img src={qrDataUrl} alt="QR code for the room invite" />
          ) : (
            <span className="sm quiet">Preparing QR code…</span>
          )}
          <p className="data muted">
            {singleUse
              ? 'Single-use host-bound invite (1 person)'
              : `Multi-use host-bound invite (up to ${remainingUses})`} · expires in {countdown}
          </p>
        </div>

        <footer className="pair">
          <button
            type="button"
            className="btn btn--primary btn--lg span"
            onClick={() => void copyText('url', inviteUrl)}
          >
            {copied === 'url' ? <CheckIcon /> : <CopyIcon />}
            {copied === 'url' ? 'Link copied' : 'Copy invite link'}
          </button>
          <button
            type="button"
            className="btn btn--lg"
            onClick={() => void copyText('code', inviteToken)}
          >
            {copied === 'code' ? <CheckIcon /> : <CopyIcon />}
            {copied === 'code' ? 'Code copied' : 'Copy code'}
          </button>
          <button
            type="button"
            className="btn btn--lg"
            onClick={() => window.open(inviteUrl, '_blank', 'noopener,noreferrer')}
          >
            <ShareLinkIcon /> Open 2nd tab
          </button>
          <button
            type="button"
            className="btn btn--lg"
            onClick={onMintSingleUse}
          >
            New single-use link
          </button>
          <button
            type="button"
            className="btn btn--lg"
            onClick={onMintMultiUse}
          >
            Group link (up to 8)
          </button>
        </footer>
      </section>
    </div>
  );
}
