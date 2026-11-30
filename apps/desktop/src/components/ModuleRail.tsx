import type { Component } from "solid-js";
import { For } from "solid-js";
import type { NavModule, PrivacyMode } from "../types/layout";

interface ModuleRailProps {
  activeModule: NavModule;
  privacyMode: PrivacyMode;
  onSelectModule: (module: NavModule) => void;
  onCyclePrivacyMode: () => void;
  onLockVault: () => void;
}

const MODULES: { id: NavModule; label: string; short: string }[] = [
  { id: "all", label: "Tümü", short: "T" },
  { id: "direct", label: "Kişisel", short: "K" },
  { id: "groups", label: "Gruplar", short: "G" },
  { id: "lora", label: "Afet LoRa", short: "L" },
  { id: "notes", label: "Notlar", short: "N" },
];

const PRIVACY_BADGE: Record<PrivacyMode, { color: string; title: string }> = {
  "standard-3hop": { color: "bg-[#10B981]", title: "Standart 3-Hop Mixnet" },
  "max-anon": { color: "bg-violet-400", title: "Maksimum Anonimlik (Poisson + Cover)" },
  "offline-mesh": { color: "bg-amber-400", title: "Çevrimdışı Afet / LoRa Mesh" },
};

export const ModuleRail: Component<ModuleRailProps> = (props) => {
  return (
    <aside
      aria-label="Modül Rayı"
      class="hidden h-full w-16 shrink-0 flex-col items-center justify-between border-r border-emerald-500/15 bg-[#000000] py-4 md:flex"
    >
      <div class="flex flex-col items-center gap-4">
        <div
          title="Syncore"
          class="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/10 shadow-[0_0_18px_rgba(16,185,129,0.22)]"
        >
          <svg viewBox="0 0 32 32" class="h-6 w-6" fill="none" aria-hidden="true">
            <circle cx="16" cy="16" r="11" stroke="#10B981" stroke-width="2.5" />
            <circle cx="16" cy="16" r="4.5" fill="#34D399" />
            <path
              d="M16 2.5V7M16 25V29.5M2.5 16H7M25 16H29.5"
              stroke="#10B981"
              stroke-width="2"
              stroke-linecap="round"
            />
          </svg>
        </div>

        <nav class="flex flex-col items-center gap-2 pt-2">
          <For each={MODULES}>
            {(item) => {
              const active = () => props.activeModule === item.id;
              return (
                <button
                  type="button"
                  title={item.label}
                  onClick={() => props.onSelectModule(item.id)}
                  class={`flex h-10 w-10 items-center justify-center rounded-xl text-xs font-semibold transition-colors ${
                    active()
                      ? "bg-[#10B981] text-[#000000] shadow-[0_0_14px_rgba(16,185,129,0.35)]"
                      : "bg-[#0A0A0C] text-[#86A397] hover:border hover:border-emerald-500/30 hover:text-[#ECFDF5]"
                  }`}
                >
                  {item.short}
                </button>
              );
            }}
          </For>
        </nav>
      </div>

      <div class="flex flex-col items-center gap-2.5">
        <button
          type="button"
          onClick={() => props.onCyclePrivacyMode()}
          title={`Gizlilik Modu: ${PRIVACY_BADGE[props.privacyMode].title}`}
          class="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/20 bg-[#0A0A0C] hover:border-emerald-500/50"
        >
          <span class={`h-2.5 w-2.5 rounded-full ${PRIVACY_BADGE[props.privacyMode].color}`} />
        </button>

        <button
          type="button"
          onClick={() => props.onLockVault()}
          title="Kasayı Kilitle (Zeroize)"
          class="flex h-9 w-10 items-center justify-center rounded-xl border border-emerald-500/15 bg-[#0A0A0C] font-mono text-[10px] text-[#86A397] hover:border-red-400/50 hover:text-red-400"
        >
          KLT
        </button>
      </div>
    </aside>
  );
};
