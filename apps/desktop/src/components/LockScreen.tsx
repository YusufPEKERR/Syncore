import type { Component } from "solid-js";
import { createSignal } from "solid-js";

interface LockScreenProps {
  errorMessage: string | null;
  busy: boolean;
  onUnlock: (pin: string) => void;
}

export const LockScreen: Component<LockScreenProps> = (props) => {
  const [pin, setPin] = createSignal("");

  const handleSubmit = (event: SubmitEvent) => {
    event.preventDefault();
    const trimmed = pin().trim();
    if (!trimmed || props.busy) return;
    props.onUnlock(trimmed);
    setPin("");
  };

  return (
    <div class="flex h-screen w-screen items-center justify-center bg-[#000000] p-6 text-[#ECFDF5]">
      <form
        onSubmit={handleSubmit}
        class="w-full max-w-sm rounded-2xl border border-emerald-500/20 bg-[#0A0A0C] p-7 shadow-[0_0_40px_rgba(16,185,129,0.12)]"
      >
        <div class="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl border border-emerald-500/40 bg-emerald-500/10">
          <svg viewBox="0 0 32 32" class="h-8 w-8" fill="none" aria-hidden="true">
            <circle cx="16" cy="16" r="11" stroke="#10B981" stroke-width="2.5" />
            <circle cx="16" cy="16" r="4.5" fill="#34D399" />
          </svg>
        </div>

        <h1 class="mt-4 text-center text-lg font-semibold tracking-wide">SYNCORE</h1>
        <p class="mt-1 text-center font-mono text-[11px] text-[#86A397]">
          Argon2id + Dual-Vault Donanım Kilidi
        </p>

        <input
          type="password"
          autocomplete="off"
          value={pin()}
          onInput={(e) => setPin(e.currentTarget.value)}
          placeholder="PIN giriniz..."
          class="mt-6 w-full rounded-xl border border-emerald-500/20 bg-[#000000] px-4 py-3 text-center font-mono text-sm tracking-[0.25em] text-[#ECFDF5] placeholder-[#86A397] outline-none focus:border-[#10B981]"
        />

        {props.errorMessage && (
          <p class="mt-3 text-center text-xs text-red-400">{props.errorMessage}</p>
        )}

        <button
          type="submit"
          disabled={props.busy}
          class="mt-4 w-full rounded-xl bg-[#10B981] py-2.5 text-xs font-semibold text-[#000000] transition-colors hover:bg-[#34D399] disabled:opacity-50"
        >
          {props.busy ? "Doğrulanıyor..." : "Kasayı Aç"}
        </button>
      </form>
    </div>
  );
};
