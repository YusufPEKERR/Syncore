import { For, type Component } from "solid-js";
import { SECURITY_PILLARS } from "../data/content";

export const ArchitectureGrid: Component = () => {
  return (
    <section id="mimari" class="border-b border-emerald-500/15 py-20 sm:py-24">
      <div class="mx-auto max-w-6xl px-4 sm:px-6">
        <div class="max-w-2xl">
          <p class="font-mono text-xs uppercase tracking-[0.2em] text-[#10B981]">
            Güvenlik ve Gizlilik Mimarisi
          </p>
          <h2 class="mt-2 text-2xl font-bold tracking-tight text-[#ECFDF5] sm:text-3xl">
            Varsayılan olarak gizli, en kötü senaryo için tasarlandı
          </h2>
          <p class="mt-3 text-sm leading-relaxed text-[#86A397]">
            Syncore güveni sunucu vaatlerine değil, matematiksel kriptografiye ve doğrulanabilir
            Saf Rust koduna dayandırır.
          </p>
        </div>

        <div class="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <For each={SECURITY_PILLARS}>
            {(pillar) => (
              <article class="flex flex-col justify-between rounded-2xl border border-emerald-500/15 bg-[#0A0A0C] p-6 transition-colors hover:border-emerald-500/40">
                <div>
                  <span class="inline-block rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1 font-mono text-[10px] font-medium tracking-wider text-[#34D399]">
                    {pillar.badge}
                  </span>
                  <h3 class="mt-4 text-base font-semibold text-[#ECFDF5]">{pillar.title}</h3>
                  <p class="mt-2.5 text-xs leading-relaxed text-[#86A397]">{pillar.summary}</p>
                </div>

                <div class="mt-5 border-t border-emerald-500/10 pt-3 font-mono text-[11px] text-[#34D399]/90">
                  {pillar.spec}
                </div>
              </article>
            )}
          </For>
        </div>
      </div>
    </section>
  );
};
