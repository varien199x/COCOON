import React, { Suspense, lazy, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { LockIcon } from './components/Icons';
import { LandingView } from './components/LandingView';
import {
  readTourCompleted,
  writeTourCompleted,
  type TourStep,
} from './components/TourTooltip';
import { RoomSessionController } from './engine/session';
import type { SafetyNumber } from './engine/wasm';

const RoomView = lazy(() =>
  import('./components/RoomView').then((m) => ({ default: m.RoomView })),
);
const InviteModal = lazy(() =>
  import('./components/InviteModal').then((m) => ({ default: m.InviteModal })),
);
const SecurityDrawer = lazy(() =>
  import('./components/SecurityDrawer').then((m) => ({ default: m.SecurityDrawer })),
);
const ArchiveModal = lazy(() =>
  import('./components/ArchiveModal').then((m) => ({ default: m.ArchiveModal })),
);

export default function App() {
  const controllerRef = useRef<RoomSessionController | null>(null);
  if (!controllerRef.current) {
    controllerRef.current = new RoomSessionController();
  }
  const controller = controllerRef.current;
  const state = useSyncExternalStore(controller.subscribe, controller.getState);

  const [inviteOpen, setInviteOpen] = useState(false);
  const [archiveMode, setArchiveMode] = useState<'export' | 'view' | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [selectedPeerSafety, setSelectedPeerSafety] = useState<{
    name: string;
    safety: SafetyNumber;
  } | null>(null);
  const [tourStep, setTourStep] = useState<TourStep | null>(() =>
    readTourCompleted() ? null : 1,
  );

  useEffect(() => {
    controller.init();
    const onUnload = () => controller.destroy();
    window.addEventListener('beforeunload', onUnload);
    return () => {
      window.removeEventListener('beforeunload', onUnload);
      controller.destroy();
    };
  }, [controller]);

  useEffect(() => {
    if (state.phase === 'active' && tourStep === 1) {
      setTourStep(state.room?.is_host ? 2 : 3);
    }
  }, [state.phase, state.room?.is_host, tourStep]);

  const dismissTour = () => {
    setTourStep(null);
    writeTourCompleted(true);
  };

  const replayTour = () => {
    writeTourCompleted(false);
    if (state.phase === 'idle') setTourStep(1);
    else setTourStep(state.room?.is_host ? 2 : 3);
  };

  if (state.phase === 'locked') {
    return (
      <main className="landing-shell">
        <section className="landing-card" aria-label="Session locked">
          <div className="brand-header">
            <h1 className="hero-title">
              <LockIcon size={20} /> Session locked
            </h1>
            <p className="brand-tagline">
              {state.lockReason ?? 'Transports disconnected and local keys cleared from memory.'}
            </p>
          </div>
          <div className="stack">
            <button
              type="button"
              className="btn btn-primary btn-lg btn-block"
              onClick={() => controller.leaveRoom(false)}
            >
              Return to COCOON
            </button>
          </div>
        </section>
      </main>
    );
  }

  if (state.phase === 'idle') {
    return (
      <>
        <LandingView
          state={state}
          showCreateTour={tourStep === 1}
          onDismissTour={dismissTour}
          onReplayTour={replayTour}
          onOpenArchiveViewer={() => setArchiveMode('view')}
          onCreateRoom={(opts) => controller.createRoom(opts)}
          onJoinRoom={(raw, name) => controller.joinRoom(raw, name)}
          onChangePrivacyMode={(mode) => controller.setPrivacyMode(mode)}
          onChangeRelayUrl={(url) => controller.setRelayUrl(url)}
        />
        {archiveMode === 'view' && (
          <Suspense fallback={null}>
            <ArchiveModal
              mode="view"
              onStartNewRoomFromArchive={(archive, indices) =>
                controller.startNewRoomFromArchive(archive, indices)
              }
              onClose={() => setArchiveMode(null)}
            />
          </Suspense>
        )}
      </>
    );
  }

  const countdownSec = state.room
    ? Math.max(0, Math.floor((state.room.expires_at_ms - Date.now()) / 1000))
    : 0;
  const countdownText =
    countdownSec >= 3600
      ? `${Math.floor(countdownSec / 3600)}h ${Math.floor((countdownSec % 3600) / 60)}m`
      : `${Math.floor(countdownSec / 60)}m`;

  return (
    <div className="room-shell">
      <div className="workspace-body">
        <Suspense fallback={<section className="chat-column"><div className="message-stream" /></section>}>
          <RoomView
            state={state}
            tourStep={tourStep}
            advancedOpen={advancedOpen}
            onDismissTour={dismissTour}
            onAdvanceTour={() => setTourStep(3)}
            onReplayTour={replayTour}
            onOpenInvite={() => {
              setInviteOpen(true);
              if (tourStep === 2) setTourStep(3);
            }}
            onSaveArchive={() => setArchiveMode('export')}
            onToggleAdvanced={() => setAdvancedOpen((v) => !v)}
            onSendMessage={(text, att) => controller.sendMessage(text, att)}
            onOfferFile={(file) => controller.offerFile(file)}
            onAcceptFile={(id) => {
              void controller.acceptFileOffer(id);
            }}
            onDeclineFile={(id) => controller.declineFileOffer(id)}
            onCancelFile={(id) => controller.cancelFileTransfer(id)}
            onSaveTransfer={(id) => controller.saveCompletedTransfer(id)}
            onLockSession={() => {
              setInviteOpen(false);
              setAdvancedOpen(false);
              setArchiveMode(null);
              setSelectedPeerSafety(null);
              controller.lockSession();
            }}
            onRenameSelf={(name) => controller.renameSelf(name)}
            onApprovePending={(item) => controller.approvePending(item)}
            onDenyPending={(id) => controller.denyPending(id)}
            onRemoveMember={(member) => controller.removeMember(member)}
            onVerifyMember={(member) => {
              const safety = controller.safetyNumberWith(member.member_id);
              if (safety) {
                setSelectedPeerSafety({ name: member.display_name, safety });
                setAdvancedOpen(true);
              }
            }}
            onLeave={(terminateIfHost) => {
              setInviteOpen(false);
              setAdvancedOpen(false);
              setSelectedPeerSafety(null);
              controller.leaveRoom(terminateIfHost);
            }}
            onTrackObjectUrl={(url) => controller.trackObjectUrl(url)}
            onRevokeObjectUrl={(url) => controller.revokeObjectUrl(url)}
          />
        </Suspense>

        {advancedOpen && (
          <Suspense fallback={<aside className="drawer"><div className="drawer-body">Loading inspector…</div></aside>}>
            <SecurityDrawer
              state={state}
              selectedPeerSafety={selectedPeerSafety}
              onClose={() => setAdvancedOpen(false)}
              onRekeyRoom={() => controller.rekeyRoom()}
              onResetRelayPin={() => controller.resetRelayPin()}
              onChangePrivacyMode={(mode) => controller.setPrivacyMode(mode)}
              onImportSneakernet={(raw) => controller.importSneakernet(raw)}
              onClearWireTap={() => controller.clearWireTap()}
            />
          </Suspense>
        )}
      </div>

      {inviteOpen && state.room && (
        <Suspense fallback={null}>
          <InviteModal
            roomName={state.room.room_name}
            inviteUrl={controller.getInviteUrl()}
            inviteToken={state.activeInviteToken}
            singleUse={state.activeInviteSingleUse}
            countdown={countdownText}
            reachability={state.reachability}
            onMintSingleUse={() => controller.mintInvite(true)}
            onClose={() => setInviteOpen(false)}
          />
        </Suspense>
      )}

      {archiveMode === 'export' && state.room && (
        <Suspense fallback={null}>
          <ArchiveModal
            mode="export"
            roomName={state.room.room_name}
            participants={state.room.members.map((m) => m.display_name)}
            messages={state.messages}
            onClose={() => setArchiveMode(null)}
          />
        </Suspense>
      )}
    </div>
  );
}
