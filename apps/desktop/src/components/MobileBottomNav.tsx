import type { Component } from "solid-js";
import { For } from "solid-js";

export type MobileTab = "chats" | "lora" | "notes" | "settings";

interface MobileBottomNavProps {
  activeTab: MobileTab;
  onSelectTab: (tab: MobileTab) => void;
}

const TABS: { id: MobileTab; label: string; badge: string }[] = [
  { id: "chats", label: "Sohbetler", badge: "S" },
  { id: "lora", label: "Afet Telsizi", badge: "L" },
  { id: "notes", label: "Notlar", badge: "N" },
  { id: "settings", label: "Ayarlar", badge: "A" },
];

export const MobileBottomNav: Component<MobileBottomNavProps> = (props) => {
  return (
    <nav
      aria-label="Mobil Alt Gezinme"
      class="flex shrink-0 items-center justify-around border-t border-emerald-500/15 bg-[#0A0A0C] px-2 pt-1.5 pb-[max(0.5rem,env(safe-area-inset-bottom))] md:hidden"
    >
      <For each={TABS}>
        {(tab) => {
          const active = () => props.activeTab === tab.id;
          return (
            <button
              type="button"
              onClick={() => props.onSelectTab(tab.id)}
              class={`flex min-h-11 min-w-16 flex-col items-center justify-center rounded-xl px-2 py-1 text-[11px] font-medium transition-colors ${
                active()
                  ? "bg-emerald-500/15 text-[#10B981]"
                  : "text-[#86A397] active:bg-emerald-500/10"
              }`}
            >
              <span
                class={`mb-0.5 flex h-6 w-6 items-center justify-center rounded-lg font-mono text-[11px] font-bold ${
                  active() ? "bg-[#10B981] text-[#000000]" : "bg-[#000000] text-[#86A397]"
                }`}
              >
                {tab.badge}
              </span>
              <span>{tab.label}</span>
            </button>
          );
        }}
      </For>
    </nav>
  );
};
