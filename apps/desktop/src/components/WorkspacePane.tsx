import type { Component } from "solid-js";
import { createSignal, For, Show } from "solid-js";
import type { CallMode, CallStatus, ChannelPreview, PrivacyMode, UiMessage } from "../types/layout";

interface WorkspacePaneProps {
  channel: ChannelPreview | undefined;
  messages: UiMessage[];
  privacyMode: PrivacyMode;
  mlsEpoch: number;
  activeCall: CallStatus | null;
  contextOpen: boolean;
  mobileVisible: boolean;
  onMobileBack: () => void;
  onToggleContext: () => void;
  onSendMessage: (body: string) => void;
  onSendFile: (file: File) => void;
  onStartCall: (mode: CallMode) => void;
  onEndCall: () => void;
}

export const WorkspacePane: Component<WorkspacePaneProps> = (props) => {
  const [draft, setDraft] = createSignal("");
  let fileInputRef: HTMLInputElement | undefined;

  const submitMessage = (event: SubmitEvent) => {
    event.preventDefault();
    const text = draft().trim();
    if (!text) return;
    props.onSendMessage(text);
    setDraft("");
  };

  const handleFileChange = (event: Event) => {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (file) {
      props.onSendFile(file);
      input.value = "";
    }
  };

  return (
    <main
      aria-label="Ana Çalışma Alanı"
      class={`${
        props.mobileVisible ? "flex" : "hidden"
      } h-full min-w-0 flex-1 flex-col bg-[#000000] md:flex`}
    >
      <header class="flex h-15 shrink-0 items-center justify-between border-b border-emerald-500/15 bg-[#0A0A0C]/85 px-3 backdrop-blur-md md:px-5">
        <div class="flex min-w-0 items-center gap-2">
          <button
            type="button"
            onClick={() => props.onMobileBack()}
            aria-label="Sohbet listesine dön"
            class="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/20 bg-[#000000] text-sm text-[#10B981] md:hidden"
          >
            ←
          </button>
          <div class="min-w-0">
            <h2 class="truncate text-sm font-semibold text-[#ECFDF5]">
              {props.channel?.title ?? "Kanal Seçilmedi"}
            </h2>
            <p class="truncate font-mono text-[11px] text-[#10B981]">
              PQXDH + MLS Epoch #{props.mlsEpoch} · 16 KB Sphinx · {props.privacyMode}
            </p>
          </div>
        </div>

        <div class="flex items-center gap-2">
          <Show
            when={props.activeCall?.active}
            fallback={
              <>
                <button
                  type="button"
                  onClick={() => props.onStartCall("voice")}
                  class="rounded-lg border border-emerald-500/25 bg-[#000000] px-2.5 py-1.5 text-xs text-[#ECFDF5] hover:border-[#10B981]"
                >
                  Ses
                </button>
                <button
                  type="button"
                  onClick={() => props.onStartCall("video")}
                  class="rounded-lg border border-emerald-500/25 bg-[#000000] px-2.5 py-1.5 text-xs text-[#ECFDF5] hover:border-[#10B981]"
                >
                  Video
                </button>
                <button
                  type="button"
                  onClick={() => props.onStartCall("screen")}
                  class="rounded-lg border border-emerald-500/25 bg-[#000000] px-2.5 py-1.5 text-xs text-[#ECFDF5] hover:border-[#10B981]"
                >
                  Ekran
                </button>
              </>
            }
          >
            <button
              type="button"
              onClick={() => props.onEndCall()}
              class="rounded-lg bg-red-500/20 px-3 py-1.5 text-xs font-semibold text-red-400 hover:bg-red-500/30"
            >
              Aramayı Bitir ({props.activeCall?.mode})
            </button>
          </Show>

          <button
            type="button"
            onClick={() => props.onToggleContext()}
            class="rounded-lg border border-emerald-500/25 bg-[#000000] px-3 py-1.5 text-xs font-medium text-[#ECFDF5] hover:border-[#10B981] hover:text-[#34D399]"
          >
            {props.contextOpen ? "Bağlamı Gizle" : "Güvenlik Paneli"}
          </button>
        </div>
      </header>

      <Show when={props.activeCall?.active}>
        <div class="flex items-center justify-between border-b border-emerald-500/20 bg-emerald-500/10 px-5 py-2 font-mono text-[11px] text-[#34D399]">
          <span>
            SFrame E2EE {props.activeCall?.mode.toUpperCase()} Aktif · Epoch #
            {props.activeCall?.sframe_epoch} · Relay-Only ICE
          </span>
          <span>{props.activeCall?.verified_sframe_bytes} B RTP doğrulandı</span>
        </div>
      </Show>

      <div class="flex-1 space-y-2.5 overflow-y-auto p-5">
        <Show
          when={props.messages.length > 0}
          fallback={
            <div class="flex h-full items-center justify-center">
              <div class="max-w-sm rounded-2xl border border-emerald-500/15 bg-[#0A0A0C] p-6 text-center">
                <p class="font-mono text-[11px] uppercase tracking-widest text-[#10B981]">
                  Uçtan Uca Şifreli Kanal
                </p>
                <p class="mt-2 text-xs leading-relaxed text-[#86A397]">
                  Gönderilen her mesaj OpenMLS ile şifrelenir ve yalnızca yerel Dual-Vault
                  SQLite FTS5 kasasında tutulur.
                </p>
              </div>
            </div>
          }
        >
          <For each={props.messages}>
            {(msg) => (
              <div class="flex justify-end">
                <div class="max-w-lg rounded-2xl rounded-br-sm bg-gradient-to-br from-[#059669] to-[#047857] px-4 py-2.5 text-sm text-[#ECFDF5] shadow-md">
                  <p class="break-words">{msg.body}</p>
                  <p class="mt-1 text-right font-mono text-[10px] text-emerald-100/75">
                    E2EE · {msg.id}
                  </p>
                </div>
              </div>
            )}
          </For>
        </Show>
      </div>

      <footer class="border-t border-emerald-500/15 bg-[#0A0A0C] px-4 py-3">
        <form
          onSubmit={submitMessage}
          class="flex items-center gap-2 rounded-xl border border-emerald-500/20 bg-[#000000] px-3 py-2"
        >
          <input
            ref={fileInputRef}
            type="file"
            class="hidden"
            onChange={handleFileChange}
          />
          <button
            type="button"
            onClick={() => fileInputRef?.click()}
            title="Zero-EXIF + 4 MiB Şifreli Dosya Gönder"
            class="rounded-lg border border-emerald-500/20 bg-[#0A0A0C] px-2.5 py-1.5 text-xs text-[#86A397] hover:border-[#10B981] hover:text-[#ECFDF5]"
          >
            + Dosya
          </button>

          <input
            type="text"
            value={draft()}
            onInput={(e) => setDraft(e.currentTarget.value)}
            placeholder="Şifreli mesaj yazın..."
            class="flex-1 bg-transparent text-xs text-[#ECFDF5] placeholder-[#86A397] outline-none"
          />

          <button
            type="submit"
            class="rounded-lg bg-[#10B981] px-3.5 py-1.5 text-xs font-semibold text-[#000000] hover:bg-[#34D399]"
          >
            Gönder
          </button>
        </form>
      </footer>
    </main>
  );
};
