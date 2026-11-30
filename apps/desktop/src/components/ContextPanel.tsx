import type { Component } from "solid-js";
import { Show } from "solid-js";
import type { AppStatus, ChannelPreview, UpdateCheckResult } from "../types/layout";

interface ContextPanelProps {
  channel: ChannelPreview | undefined;
  status: AppStatus | undefined;
  updateResult: UpdateCheckResult | null;
  mobileFullScreen: boolean;
  privacyMode: string;
  onCyclePrivacyMode: () => void;
  onLockVault: () => void;
  onVerifyUpdate: (signed: boolean) => void;
}

export const ContextPanel: Component<ContextPanelProps> = (props) => {
  return (
    <aside
      aria-label="Açılır Bağlam Paneli"
      class={`${
        props.mobileFullScreen ? "flex w-full" : "hidden md:flex md:w-80"
      } h-full shrink-0 flex-col border-l border-emerald-500/15 bg-[#0A0A0C] p-4`}
    >
      <div class="border-b border-emerald-500/10 pb-3">
        <p class="font-mono text-[11px] uppercase tracking-wider text-[#10B981]">
          Bağlam &amp; Güvenlik Kalkanı
        </p>
        <h3 class="mt-1 text-sm font-semibold text-[#ECFDF5]">
          {props.channel?.title ?? "Genel Sistem Durumu"}
        </h3>
      </div>

      <div class="mt-4 space-y-3 overflow-y-auto text-xs">
        <div class="rounded-xl border border-emerald-500/15 bg-[#000000] p-3">
          <p class="text-[#86A397]">Çekirdek &amp; Kasa Durumu</p>
          <p class="mt-1 font-mono text-[#34D399]">
            {props.status ? `${props.status.app_name} v${props.status.version}` : "Syncore"}
          </p>
          <p class="mt-0.5 font-mono text-[11px] text-[#86A397]">
            Kasa: {props.status?.vault_state ?? "locked"} · MLS Epoch #
            {props.status?.mls_epoch ?? 0}
          </p>
        </div>

        <div class="rounded-xl border border-emerald-500/15 bg-[#000000] p-3">
          <p class="text-[#86A397]">Ağ Zarfı &amp; Sunucu Politikası</p>
          <p class="mt-1 font-mono text-[#ECFDF5]">
            Sphinx: {props.status?.sphinx_packet_size ?? 16384} B sabit
          </p>
          <p class="mt-0.5 font-mono text-[#10B981]">
            RAM-Only Zero-PII: {props.status?.ram_only_nodes ?? true ? "AKTİF" : "PASİF"}
          </p>
        </div>

        <div class="rounded-xl border border-emerald-500/15 bg-[#000000] p-3">
          <p class="text-[#86A397]">ML-DSA-65 İmzalı Güncelleyici</p>
          <div class="mt-2 flex gap-2">
            <button
              type="button"
              onClick={() => props.onVerifyUpdate(true)}
              class="flex-1 rounded-lg bg-[#10B981]/20 py-1.5 font-mono text-[11px] text-[#34D399] hover:bg-[#10B981]/30"
            >
              2/3 İmzalı Test
            </button>
            <button
              type="button"
              onClick={() => props.onVerifyUpdate(false)}
              class="flex-1 rounded-lg bg-red-500/15 py-1.5 font-mono text-[11px] text-red-400 hover:bg-red-500/25"
            >
              İmzasız Test
            </button>
          </div>
          <Show when={props.updateResult}>
            {(res) => (
              <p
                class={`mt-2 font-mono text-[11px] ${
                  res().accepted ? "text-[#10B981]" : "text-red-400"
                }`}
              >
                {res().accepted ? "KABUL" : "RED"}: {res().detail}
              </p>
            )}
          </Show>
        </div>
        <div class="rounded-xl border border-emerald-500/15 bg-[#000000] p-3 md:hidden">
          <p class="text-[#86A397]">Mobil Gizlilik &amp; Kasa</p>
          <div class="mt-2 flex gap-2">
            <button
              type="button"
              onClick={() => props.onCyclePrivacyMode()}
              class="min-h-11 flex-1 rounded-lg border border-emerald-500/25 bg-[#0A0A0C] px-2 font-mono text-[11px] text-[#34D399]"
            >
              Mod: {props.privacyMode}
            </button>
            <button
              type="button"
              onClick={() => props.onLockVault()}
              class="min-h-11 rounded-lg bg-red-500/15 px-3 font-mono text-[11px] text-red-400"
            >
              Kasayı Kilitle
            </button>
          </div>
        </div>
      </div>
    </aside>
  );
};
