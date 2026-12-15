import React, { Suspense, lazy, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { CocoonArchMark } from './components/Icons';
import { LandingView } from './components/LandingView';
import {
  readTourCompleted,
  writeTourCompleted,
  type TourStep,
} from './components/TourTooltip';
import { RoomSessionController } from './engine/session';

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

type InternalTourState = TourStep | 'waiting-for-room' | null;
type SidePanel = 'none' | 'people' | 'advanced';

export default function App() {
  const controllerRef = useRef<RoomSessionController | null>(null);
  if (!controllerRef.current) {
    controllerRef.current = new RoomSessionController();
  }
  const controller = controllerRef.current;
  const state = useSyncExternalStore(controller.subscribe, controller.getState);

  const [inviteOpen, setInviteOpen] = useState(false);
  const [archiveMode, setArchiveMode] = useState<'export' | 'view' | null>(null);
  const [sidePanel, setSidePanel] = useState<SidePanel>('none');
  const [tourState, setTourState] = useState<InternalTourState>(() =>
    readTourCompleted() ? null : 1,
  );

  useEffect(() => {
    controller.init();
    const onUnload = () => controller.destroy();
    // Defend against browser Back/Forward Cache (bfcache) on static hosts (e.g., GitHub Pages)
    const onPageHide = () => {
      if (controller.getState().phase === 'active' || controller.getState().phase === 'joining') {
        controller.lockSession('Session locked after leaving the page.');
      } else {
        controller.destroy();
      }
    };
    const onPageShow = (ev: PageTransitionEvent) => {
      if (ev.persisted) {
        controller.lockSession('Session locked: browser restored a cached page.');
      }
    };
    window.addEventListener('beforeunload', onUnload);
    window.addEventListener('pagehide', onPageHide);
    window.addEventListener('pageshow', onPageShow);
    return () => {
      window.removeEventListener('beforeunload', onUnload);
      window.removeEventListener('pagehide', onPageHide);
      window.removeEventListener('pageshow', onPageShow);
      controller.destroy();
    };
  }, [controller]);

  useEffect(() => {
    if (state.phase === 'active' && (tourState === 1 || tourState === 'waiting-for-room')) {
      setTourState(state.room?.is_host ? 2 : 3);
    }
  }, [state.phase, state.room?.is_host, tourState]);

  const dismissTour = () => {
    setTourState(null);
    writeTourCompleted(true);
  };

  const replayTour = () => {
    writeTourCompleted(false);
    if (state.phase === 'idle') setTourState(1);
    else setTourState(state.room?.is_host ? 2 : 3);
  };

  if (state.phase === 'locked') {
    return (
      <div className="app">
        <header className="top">
          <a
            className="brand"
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              controller.leaveRoom(false);
            }}
          >
            <CocoonArchMark />
            <span className="wordmark">Cocoon</span>
          </a>
          <span className="sm quiet">{state.reachability.label}</span>
        </header>
        <hr className="rule" />
        <main className="landing" aria-label="Session locked">
          <div className="stack">
            <h1 className="title">Session locked</h1>
            <p className="lead">
              {state.lockReason ??
                "Keys and messages were cleared from this computer's memory."}
            </p>
          </div>
          <div>
            <button
              type="button"
              className="btn btn--primary btn--lg"
              onClick={() => controller.leaveRoom(false)}
            >
              Return to COCOON
            </button>
          </div>
        </main>
      </div>
    );
  }

  if (state.phase === 'idle') {
    return (
      <div className="app">
        <LandingView
          state={state}
          showCreateTour={tourState === 1}
          onDismissTour={dismissTour}
          onAdvanceTour={() => setTourState('waiting-for-room')}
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
      </div>
    );
  }

  const countdownSec = state.room
    ? Math.max(0, Math.floor((state.room.expires_at_ms - Date.now()) / 1000))
    : 0;
  const countdownText =
    countdownSec >= 3600
      ? `${Math.floor(countdownSec / 3600)}h ${Math.floor((countdownSec % 3600) / 60)}m`
      : `${Math.floor(countdownSec / 60)}m`;

  const activeTourStep: TourStep | null =
    tourState === 2 || tourState === 3 ? tourState : null;

  const advancedDrawer =
    sidePanel === 'advanced' ? (
      <Suspense
        fallback={
          <aside className="side">
            <div className="side-body">
              <p className="hint">Loading inspector…</p>
            </div>
          </aside>
        }
      >
        <SecurityDrawer
          state={state}
          onClose={() => setSidePanel('none')}
          onRekeyRoom={() => controller.rekeyRoom()}
          onResetRelayPin={() => controller.resetRelayPin()}
          onChangePrivacyMode={(mode) => controller.setPrivacyMode(mode)}
          onImportSneakernet={(raw) => controller.importSneakernet(raw)}
          onClearWireTap={() => controller.clearWireTap()}
        />
      </Suspense>
    ) : null;

  return (
    <div className="app">
      <Suspense
        fallback={
          <div className="room">
            <main className="feed" />
          </div>
        }
      >
        <RoomView
          state={state}
          tourStep={activeTourStep}
          peopleOpen={sidePanel === 'people'}
          advancedOpen={sidePanel === 'advanced'}
          advancedDrawer={advancedDrawer}
          onDismissTour={dismissTour}
          onAdvanceTour={() => setTourState(3)}
          onReplayTour={replayTour}
          onOpenInvite={() => {
            setInviteOpen(true);
            if (tourState === 2) setTourState(3);
          }}
          onSaveArchive={() => setArchiveMode('export')}
          onTogglePeople={() =>
            setSidePanel((cur) => (cur === 'people' ? 'none' : 'people'))
          }
          onToggleAdvanced={() =>
            setSidePanel((cur) => (cur === 'advanced' ? 'none' : 'advanced'))
          }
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
            setSidePanel('none');
            setArchiveMode(null);
            controller.lockSession();
          }}
          onRenameSelf={(name) => controller.renameSelf(name)}
          onApprovePending={(item) => controller.approvePending(item)}
          onDenyPending={(id) => controller.denyPending(id)}
          onRemoveMember={(member) => controller.removeMember(member)}
          onGetSafetyNumber={(memberId) => controller.safetyNumberWith(memberId)}
          onLeave={(terminateIfHost) => {
            setInviteOpen(false);
            setSidePanel('none');
            controller.leaveRoom(terminateIfHost);
          }}
          onTrackObjectUrl={(url) => controller.trackObjectUrl(url)}
          onRevokeObjectUrl={(url) => controller.revokeObjectUrl(url)}
        />
      </Suspense>

      {inviteOpen && state.room && (
        <Suspense fallback={null}>
          <InviteModal
            roomName={state.room.room_name}
            inviteUrl={controller.getInviteUrl()}
            inviteToken={state.activeInviteToken}
            singleUse={state.activeInviteSingleUse}
            remainingUses={state.activeInviteRemainingUses}
            countdown={countdownText}
            reachability={state.reachability}
            onMintSingleUse={() => controller.mintInvite(true, 1)}
            onMintMultiUse={() => controller.mintInvite(false, 8)}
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
