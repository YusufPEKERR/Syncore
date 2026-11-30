import type { Component } from "solid-js";
import { For } from "solid-js";
import type { ChannelPreview } from "../types/layout";

interface ChatListProps {
  channels: ChannelPreview[];
  selectedId: string;
  searchQuery: string;
  mobileVisible: boolean;
  onSearchChange: (value: string) => void;
  onSelectChannel: (id: string) => void;
}

export const ChatList: Component<ChatListProps> = (props) => {
  return (
    <section
      aria-label="Sohbet Listesi"
      class={`${
        props.mobileVisible ? "flex" : "hidden"
      } h-full w-full shrink-0 flex-col border-r border-emerald-500/15 bg-[#0A0A0C] md:flex md:w-80`}
    >
      <div class="border-b border-emerald-500/10 p-3">
        <div class="mb-2 flex items-center justify-between">
          <h1 class="text-sm font-semibold tracking-wide text-[#ECFDF5]">SYNCORE</h1>
          <span class="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-[#34D399]">
            PQ-E2EE
          </span>
        </div>
        <input
          id="syncore-search"
          type="text"
          value={props.searchQuery}
          onInput={(event) => props.onSearchChange(event.currentTarget.value)}
          placeholder="Yerel FTS5 ara... (Ctrl+K)"
          class="w-full rounded-lg border border-emerald-500/15 bg-[#000000] px-3 py-2 text-xs text-[#ECFDF5] placeholder-[#86A397] outline-none focus:border-[#10B981]"
        />
      </div>

      <div class="flex-1 overflow-y-auto p-2">
        <For each={props.channels}>
          {(channel) => {
            const selected = () => props.selectedId === channel.id;
            return (
              <button
                type="button"
                onClick={() => props.onSelectChannel(channel.id)}
                class={`mb-1 flex w-full items-center justify-between rounded-xl px-3 py-2.5 text-left transition-colors ${
                  selected()
                    ? "border border-emerald-500/35 bg-emerald-500/12"
                    : "border border-transparent hover:bg-emerald-500/5"
                }`}
              >
                <div class="min-w-0 pr-2">
                  <div class="flex items-center gap-1.5">
                    <span class="truncate text-sm font-medium text-[#ECFDF5]">{channel.title}</span>
                    {channel.verifiedPq && (
                      <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-[#10B981]" title="PQXDH Doğrulandı" />
                    )}
                  </div>
                  <p class="truncate text-xs text-[#86A397]">{channel.subtitle}</p>
                </div>

                {channel.unreadCount > 0 && (
                  <span class="flex h-5 min-w-5 items-center justify-center rounded-full bg-[#10B981] px-1.5 text-[11px] font-bold text-[#000000]">
                    {channel.unreadCount}
                  </span>
                )}
              </button>
            );
          }}
        </For>
      </div>
    </section>
  );
};
