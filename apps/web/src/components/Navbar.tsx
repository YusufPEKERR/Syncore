import { createSignal, Show, type Component } from "solid-js";
import { SYNCORE_RELEASE } from "../data/content";
import { DownloadIcon } from "./PlatformIcons";

const NAV_LINKS = [
  { href: "#mimari", label: "Güvenlik" },
  { href: "#protokol", label: "Protokol" },
  { href: "#indir", label: "İndirmeler" },
  { href: "#kurumsal", label: "Kurumsal" },
] as const;

export const Navbar: Component = () => {
  const [menuOpen, setMenuOpen] = createSignal(false);

  return (
    <header class="sticky top-0 z-50 border-b border-emerald-500/15 bg-[#000000]/85 backdrop-blur-xl">
      <div class="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
        <a href="#top" class="flex items-center gap-3">
          <img src="/syncore-mark.svg" alt="Syncore" class="h-8 w-8 rounded-lg" />
          <div class="flex items-baseline gap-2.5">
            <span class="text-sm font-semibold tracking-[0.2em] text-[#ECFDF5]">SYNCORE</span>
            <span class="hidden rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-[#34D399] sm:inline-block">
              v{SYNCORE_RELEASE.version}
            </span>
          </div>
        </a>

        <nav class="hidden items-center gap-7 md:flex" aria-label="Ana gezinme">
          {NAV_LINKS.map((item) => (
            <a
              href={item.href}
              class="text-xs font-medium text-[#86A397] transition-colors hover:text-[#ECFDF5]"
            >
              {item.label}
            </a>
          ))}
        </nav>

        <div class="flex items-center gap-2">
          <a
            href="#indir"
            class="inline-flex items-center gap-1.5 rounded-xl bg-[#10B981] px-4 py-2 text-xs font-semibold text-[#000000] transition-colors hover:bg-[#34D399]"
          >
            <DownloadIcon class="h-3.5 w-3.5" />
            Syncore&apos;u İndir
          </a>

          <button
            type="button"
            onClick={() => setMenuOpen((open) => !open)}
            class="inline-flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/20 bg-[#0A0A0C] text-[#ECFDF5] md:hidden"
            aria-label="Menüyü aç veya kapat"
          >
            <svg viewBox="0 0 24 24" class="h-4 w-4" fill="none" stroke="currentColor" stroke-width="2">
              <Show
                when={menuOpen()}
                fallback={
                  <>
                    <path d="M4 7h16" />
                    <path d="M4 12h16" />
                    <path d="M4 17h16" />
                  </>
                }
              >
                <path d="M6 6l12 12" />
                <path d="M18 6l-12 12" />
              </Show>
            </svg>
          </button>
        </div>
      </div>

      <Show when={menuOpen()}>
        <nav class="border-t border-emerald-500/15 bg-[#0A0A0C] px-4 py-3 md:hidden">
          <div class="flex flex-col gap-2">
            {NAV_LINKS.map((item) => (
              <a
                href={item.href}
                onClick={() => setMenuOpen(false)}
                class="rounded-lg px-3 py-2 text-xs font-medium text-[#ECFDF5] hover:bg-emerald-500/10"
              >
                {item.label}
              </a>
            ))}
          </div>
        </nav>
      </Show>
    </header>
  );
};
