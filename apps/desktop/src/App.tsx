import { createEffect, createMemo, createSignal, onCleanup, onMount, Show } from "solid-js";
import { ChatList } from "./components/ChatList";
import { ContextPanel } from "./components/ContextPanel";
import { LockScreen } from "./components/LockScreen";
import { MobileBottomNav, type MobileTab } from "./components/MobileBottomNav";
import { ModuleRail } from "./components/ModuleRail";
import { WorkspacePane } from "./components/WorkspacePane";
import {
  endE2eeCall,
  getAppStatus,
  listMessages,
  lockVault,
  searchMessages,
  sendEncryptedMessage,
  sendSanitizedFile,
  setPrivacyMode as setBackendPrivacyMode,
  startE2eeCall,
  unlockVault,
  verifyUpdateCandidate,
} from "./services/tauriApi";
import type {
  AppStatus,
  CallMode,
  CallStatus,
  ChannelPreview,
  NavModule,
  PrivacyMode,
  UiMessage,
  UpdateCheckResult,
} from "./types/layout";

const INITIAL_CHANNELS: ChannelPreview[] = [
  {
    id: "vault-notes",
    title: "Syncore Notes",
    subtitle: "Self-MLS şifreli kişisel pano",
    module: "notes",
    unreadCount: 0,
    verifiedPq: true,
  },
  {
    id: "direct-alpha",
    title: "Kuantum Kanal #01",
    subtitle: "PQXDH + 3-Hop Mixnet hazır",
    module: "direct",
    unreadCount: 0,
    verifiedPq: true,
  },
  {
    id: "lora-emergency",
    title: "Afet Telsizi (LoRa 200B)",
    subtitle: "Şebekesiz BLE/UART köprü hazır",
    module: "lora",
    unreadCount: 0,
    verifiedPq: true,
  },
];

const PRIVACY_ORDER: PrivacyMode[] = ["standard-3hop", "max-anon", "offline-mesh"];

export function App() {
  const [locked, setLocked] = createSignal(true);
  const [unlockBusy, setUnlockBusy] = createSignal(false);
  const [lockError, setLockError] = createSignal<string | null>(null);
  const [activeModule, setActiveModule] = createSignal<NavModule>("all");
  const [privacyMode, setPrivacyMode] = createSignal<PrivacyMode>("standard-3hop");
  const [searchQuery, setSearchQuery] = createSignal("");
  const [selectedId, setSelectedId] = createSignal(INITIAL_CHANNELS[1].id);
  const [contextOpen, setContextOpen] = createSignal(true);
  const [mobileTab, setMobileTab] = createSignal<MobileTab>("chats");
  const [mobileChatOpen, setMobileChatOpen] = createSignal(false);
  const [status, setStatus] = createSignal<AppStatus | undefined>(undefined);
  const [messages, setMessages] = createSignal<UiMessage[]>([]);
  const [activeCall, setActiveCall] = createSignal<CallStatus | null>(null);
  const [updateResult, setUpdateResult] = createSignal<UpdateCheckResult | null>(null);

  const refreshStatus = async () => {
    try {
      const next = await getAppStatus();
      setStatus(next);
      setActiveCall(next.active_call);
    } catch {
      // Browser preview mode without Tauri runtime.
    }
  };

  const refreshMessages = async () => {
    if (locked()) return;
    const q = searchQuery().trim();
    try {
      const rows = q.length > 0 ? await searchMessages(q) : await listMessages(selectedId());
      setMessages(rows);
    } catch {
      setMessages([]);
    }
  };

  createEffect(() => {
    const _chan = selectedId();
    const _q = searchQuery();
    const _isLocked = locked();
    void _chan;
    void _q;
    void _isLocked;
    void refreshMessages();
  });

  const visibleChannels = createMemo(() => {
    const query = searchQuery().trim().toLowerCase();
    return INITIAL_CHANNELS.filter((item) => {
      const moduleOk = activeModule() === "all" || item.module === activeModule();
      const searchOk =
        query.length === 0 ||
        item.title.toLowerCase().includes(query) ||
        item.subtitle.toLowerCase().includes(query);
      return moduleOk && searchOk;
    });
  });

  const selectedChannel = createMemo(() =>
    INITIAL_CHANNELS.find((item) => item.id === selectedId())
  );

  const handleSelectChannel = (id: string) => {
    setSelectedId(id);
    setMobileChatOpen(true);
  };

  const handleSelectMobileTab = (tab: MobileTab) => {
    setMobileTab(tab);
    if (tab === "chats") {
      setActiveModule("all");
      setMobileChatOpen(false);
    } else if (tab === "lora") {
      setActiveModule("lora");
      setSelectedId("lora-emergency");
      setMobileChatOpen(true);
    } else if (tab === "notes") {
      setActiveModule("notes");
      setSelectedId("vault-notes");
      setMobileChatOpen(true);
    }
  };

  const handleUnlock = async (pin: string) => {
    setUnlockBusy(true);
    setLockError(null);
    try {
      const report = await unlockVault(pin);
      if (report.panic_destroyed) {
        setLockError("Kasa sıfırlandı.");
        setLocked(true);
      } else if (report.unlocked) {
        setLocked(false);
        await refreshStatus();
        await refreshMessages();
      }
    } catch {
      setLockError("Geçersiz PIN.");
    } finally {
      setUnlockBusy(false);
    }
  };

  const handleLock = async () => {
    try {
      await lockVault();
    } catch {
      // Ignore outside Tauri runtime.
    }
    setLocked(true);
    setMessages([]);
    setActiveCall(null);
    await refreshStatus();
  };

  const cyclePrivacyMode = async () => {
    const index = PRIVACY_ORDER.indexOf(privacyMode());
    const next = PRIVACY_ORDER[(index + 1) % PRIVACY_ORDER.length];
    setPrivacyMode(next);
    try {
      await setBackendPrivacyMode(next);
      await refreshStatus();
    } catch {
      // Ignore outside Tauri runtime.
    }
  };

  const handleSendMessage = async (body: string) => {
    try {
      await sendEncryptedMessage(selectedId(), body);
      await refreshMessages();
      await refreshStatus();
    } catch {
      // Ignore outside Tauri runtime.
    }
  };

  const handleSendFile = async (file: File) => {
    try {
      const bytes = Array.from(new Uint8Array(await file.arrayBuffer()));
      await sendSanitizedFile(selectedId(), file.name, bytes);
      await refreshMessages();
    } catch {
      // Ignore outside Tauri runtime.
    }
  };

  const handleStartCall = async (mode: CallMode) => {
    try {
      const call = await startE2eeCall(selectedId(), mode);
      setActiveCall(call);
    } catch {
      // Ignore outside Tauri runtime.
    }
  };

  const handleEndCall = async () => {
    try {
      await endE2eeCall();
      setActiveCall(null);
    } catch {
      // Ignore outside Tauri runtime.
    }
  };

  const handleVerifyUpdate = async (signed: boolean) => {
    try {
      const res = await verifyUpdateCandidate(2, "0.2.0", signed);
      setUpdateResult(res);
    } catch {
      // Ignore outside Tauri runtime.
    }
  };

  onMount(() => {
    void refreshStatus();
    const handleKeydown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        document.getElementById("syncore-search")?.focus();
      }
    };
    window.addEventListener("keydown", handleKeydown);
    onCleanup(() => window.removeEventListener("keydown", handleKeydown));
  });

  const showMobileList = () => mobileTab() === "chats" && !mobileChatOpen();
  const showMobileWorkspace = () => mobileTab() !== "settings" && mobileChatOpen();
  const showMobileSettings = () => mobileTab() === "settings";

  return (
    <Show
      when={!locked()}
      fallback={
        <LockScreen
          errorMessage={lockError()}
          busy={unlockBusy()}
          onUnlock={(pin) => void handleUnlock(pin)}
        />
      }
    >
      <div class="flex h-screen w-screen flex-col overflow-hidden bg-[#000000] text-[#ECFDF5] md:flex-row">
        <div class="flex min-h-0 flex-1 overflow-hidden">
          <ModuleRail
            activeModule={activeModule()}
            privacyMode={privacyMode()}
            onSelectModule={setActiveModule}
            onCyclePrivacyMode={() => void cyclePrivacyMode()}
            onLockVault={() => void handleLock()}
          />
          <ChatList
            channels={visibleChannels()}
            selectedId={selectedId()}
            searchQuery={searchQuery()}
            mobileVisible={showMobileList()}
            onSearchChange={setSearchQuery}
            onSelectChannel={handleSelectChannel}
          />
          <WorkspacePane
            channel={selectedChannel()}
            messages={messages()}
            privacyMode={privacyMode()}
            mlsEpoch={status()?.mls_epoch ?? 0}
            activeCall={activeCall()}
            contextOpen={contextOpen()}
            mobileVisible={showMobileWorkspace()}
            onMobileBack={() => setMobileChatOpen(false)}
            onToggleContext={() => setContextOpen((open) => !open)}
            onSendMessage={(body) => void handleSendMessage(body)}
            onSendFile={(file) => void handleSendFile(file)}
            onStartCall={(mode) => void handleStartCall(mode)}
            onEndCall={() => void handleEndCall()}
          />
          <Show when={contextOpen() || showMobileSettings()}>
            <ContextPanel
              channel={selectedChannel()}
              status={status()}
              updateResult={updateResult()}
              mobileFullScreen={showMobileSettings()}
              privacyMode={privacyMode()}
              onCyclePrivacyMode={() => void cyclePrivacyMode()}
              onLockVault={() => void handleLock()}
              onVerifyUpdate={(signed) => void handleVerifyUpdate(signed)}
            />
          </Show>
        </div>

        <MobileBottomNav activeTab={mobileTab()} onSelectTab={handleSelectMobileTab} />
      </div>
    </Show>
  );
}
