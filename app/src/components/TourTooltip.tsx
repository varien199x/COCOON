import React, { useEffect } from 'react';

export const TOUR_STORAGE_KEY = 'cocoon_tour_v4';

export type TourStep = 1 | 2 | 3;

export const TOUR_COPY: Record<TourStep, { title: string; body: string }> = {
  1: {
    title: '1 of 3 · Create',
    body: 'Make a private room. No account needed.',
  },
  2: {
    title: '2 of 3 · Invite',
    body: 'Share this link with the people you want to talk to.',
  },
  3: {
    title: '3 of 3 · Leave',
    body: 'Your room expires. Save an encrypted copy if you want to keep the conversation.',
  },
};

export function readTourCompleted(): boolean {
  try {
    return typeof localStorage !== 'undefined' && localStorage.getItem(TOUR_STORAGE_KEY) === 'done';
  } catch {
    return false;
  }
}

export function writeTourCompleted(done: boolean): void {
  try {
    if (typeof localStorage === 'undefined') return;
    if (done) localStorage.setItem(TOUR_STORAGE_KEY, 'done');
    else localStorage.removeItem(TOUR_STORAGE_KEY);
  } catch {
    // ignore storage errors in restricted/private browsers
  }
}

interface TourTooltipProps {
  step: TourStep;
  align?: 'left' | 'right' | 'inline';
  onDismiss: () => void;
  onNext?: () => void;
}

/**
 * Minimal anchored contextual tooltip (no full-screen overlay, non-blocking,
 * Escape-dismissible, screen-reader announced, zero dependencies).
 */
export function TourTooltip({ step, align = 'left', onDismiss, onNext }: TourTooltipProps) {
  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') onDismiss();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onDismiss]);

  const copy = TOUR_COPY[step];
  const cls =
    align === 'inline'
      ? 'tour-tip tour-inline'
      : align === 'right'
        ? 'tour-tip tour-right'
        : 'tour-tip tour-left';
  return (
    <div className={cls} role="status" aria-live="polite">
      <div className="tour-head">
        <span>{copy.title}</span>
        <button
          type="button"
          className="link-btn"
          onClick={onDismiss}
          aria-label="Dismiss quick tour"
        >
          Dismiss
        </button>
      </div>
      <p className="tour-body">{copy.body}</p>
      <div className="tour-foot">
        {onNext ? (
          <button type="button" className="btn btn-sm btn-primary" onClick={onNext}>
            Got it
          </button>
        ) : (
          <button type="button" className="btn btn-sm btn-primary" onClick={onDismiss}>
            Done
          </button>
        )}
      </div>
    </div>
  );
}
