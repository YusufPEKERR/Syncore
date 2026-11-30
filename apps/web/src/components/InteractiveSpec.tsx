import { createSignal, For, type Component } from "solid-js";
import { INTERACTIVE_SPECS, type SpecTabItem } from "../data/content";

export const InteractiveSpec: Component = () => {
  const [selectedId, setSelectedId] = createSignal<SpecTabItem["id"]>("sphinx");

  const activeSpec = () =>
    INTERACTIVE_SPECS.find((item) => item.id === selectedId()) ?? INTERACTIVE_SPECS[0];

  return (
    <section id="protokol" class="border-b border-emerald-500/15 bg-[#0A0A0C]/40 py-20 sm:py-24">
      <div class="mx-auto max-w-6xl px-4 sm:px-6">
        <div class="flex flex-col justify-between gap-6 md:flex-row md:items-end">
          <div class="max-w-2xl">
            <p class="font-mono text-xs uppercase tracking-[0.2em] text-[#10B981]">
              Teknik Protokol Mimarisi
            </p>
            <h2 class="mt-2 text-2xl font-bold tracking-tight text-[#ECFDF5] sm:text-3xl">
              Her katmanda şeffaf ve matematiksel güvence
            </h2>
          </div>

          <div class="flex flex-wrap gap-2" role="tablist" aria-label="Protokol katmanları">
            <For each={INTERACTIVE_SPECS}>
              {(tab) => (
                <button
                  type="button"
                  role="tab"
                  aria-selected={selectedId() === tab.id}
                  onClick={() => setSelectedId(tab.id)}
                  class={`rounded-xl px-3.5 py-2 text-xs font-medium transition-colors ${
                    selectedId() === tab.id
                      ? "bg-[#10B981] font-semibold text-[#000000]"
                      : "border border-emerald-500/20 bg-[#0A0A0C] text-[#86A397] hover:border-emerald-500/40 hover:text-[#ECFDF5]"
                  }`}
                >
                  {tab.label}
                </button>
              )}
            </For>
          </div>
        </div>

        <div class="mt-8 grid gap-6 rounded-2xl border border-emerald-500/20 bg-[#0A0A0C] p-6 lg:grid-cols-2 lg:p-8">
          <div class="flex flex-col justify-between">
            <div>
              <h3 class="text-lg font-semibold text-[#ECFDF5] sm:text-xl">
                {activeSpec().headline}
              </h3>
              <p class="mt-3 text-sm leading-relaxed text-[#86A397]">
                {activeSpec().description}
              </p>
            </div>

            <dl class="mt-6 grid grid-cols-2 gap-3">
              <For each={activeSpec().metrics}>
                {(metric) => (
                  <div class="rounded-xl border border-emerald-500/15 bg-[#000000] p-3">
                    <dt class="font-mono text-[10px] uppercase tracking-wider text-[#86A397]">
                      {metric.label}
                    </dt>
                    <dd class="mt-1 font-mono text-xs font-semibold text-[#34D399]">
                      {metric.value}
                    </dd>
                  </div>
                )}
              </For>
            </dl>
          </div>

          <div class="flex flex-col justify-between rounded-xl border border-emerald-500/20 bg-[#000000] p-5">
            <div class="flex items-center justify-between border-b border-emerald-500/15 pb-3">
              <span class="font-mono text-[11px] text-[#34D399]">{activeSpec().diagramTitle}</span>
              <span class="font-mono text-[10px] text-[#86A397]">{activeSpec().diagramTag}</span>
            </div>
            <pre class="mt-4 overflow-x-auto font-mono text-xs leading-6 text-[#ECFDF5]">
              <code>{activeSpec().diagram}</code>
            </pre>
            <div class="mt-4 border-t border-emerald-500/10 pt-3 font-mono text-[10px] text-[#86A397]">
              Tüm oturum ve kasa anahtarları kullanım sonunda bellekten otomatik olarak sıfırlanır.
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
