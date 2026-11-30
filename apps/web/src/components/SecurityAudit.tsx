import { For, type Component } from "solid-js";
import {
  ENTERPRISE_FEATURES,
  ENTERPRISE_METRICS,
  getDownloadUrl,
  SYNCORE_RELEASE,
} from "../data/content";

export const SecurityAudit: Component = () => {
  return (
    <section id="kurumsal" class="border-b border-emerald-500/15 bg-[#0A0A0C]/40 py-20 sm:py-24">
      <div class="mx-auto max-w-6xl px-4 sm:px-6">
        <div class="grid gap-10 lg:grid-cols-[1fr_1.1fr] lg:items-start">
          <div>
            <p class="font-mono text-xs uppercase tracking-[0.2em] text-[#10B981]">
              Kurumsal Güvenlik & Altyapı
            </p>
            <h2 class="mt-2 text-2xl font-bold tracking-tight text-[#ECFDF5] sm:text-3xl">
              Yüksek riskli ekipler ve kritik kurumlar için hazır
            </h2>
            <p class="mt-3 text-sm leading-relaxed text-[#86A397]">
              Syncore, merkezi MDM dağıtımından şirket içi (On-Premise) RAM-Only yönlendirici
              kümelerine kadar sıfır-bilgi güvenlik ilkelerinden ödün vermeden ölçeklenir.
            </p>

            <div class="mt-6 space-y-3">
              <For each={ENTERPRISE_FEATURES}>
                {(feature) => (
                  <div class="rounded-xl border border-emerald-500/15 bg-[#0A0A0C] p-4">
                    <h3 class="text-sm font-semibold text-[#ECFDF5]">{feature.title}</h3>
                    <p class="mt-1 text-xs leading-relaxed text-[#86A397]">{feature.detail}</p>
                  </div>
                )}
              </For>
            </div>
          </div>

          <div class="space-y-4">
            <div class="grid gap-4 sm:grid-cols-2">
              <For each={ENTERPRISE_METRICS}>
                {(item) => (
                  <div class="rounded-2xl border border-emerald-500/15 bg-[#0A0A0C] p-5">
                    <div class="font-mono text-2xl font-bold text-[#10B981]">{item.value}</div>
                    <div class="mt-1 text-sm font-semibold text-[#ECFDF5]">{item.label}</div>
                    <p class="mt-2 text-xs leading-relaxed text-[#86A397]">{item.detail}</p>
                  </div>
                )}
              </For>
            </div>

            <div class="rounded-2xl border border-emerald-500/20 bg-[#000000] p-6">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <span class="font-mono text-xs font-semibold text-[#34D399]">
                  Doğrulanabilir Sürüm & Tedarik Zinciri
                </span>
                <span class="rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[10px] text-[#34D399]">
                  {SYNCORE_RELEASE.quorum}
                </span>
              </div>
              <p class="mt-2.5 text-xs leading-relaxed text-[#86A397]">
                Tüm resmi Windows (.exe), macOS (.pkg), Android (.apk) ve iOS (.ipa) paketlerinin
                SHA-256 özetleri ve kuantum-dayanıklı TUF manifesti kamuya açık olarak yayınlanır.
              </p>
              <div class="mt-4 flex flex-wrap gap-3">
                <a
                  href={getDownloadUrl(SYNCORE_RELEASE.checksumsFile)}
                  download={SYNCORE_RELEASE.checksumsFile}
                  class="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 font-mono text-xs font-medium text-[#34D399] transition-colors hover:bg-[#10B981] hover:text-[#000000]"
                >
                  SHA256SUMS.txt İndir
                </a>
                <a
                  href={getDownloadUrl(SYNCORE_RELEASE.tufManifestFile)}
                  download={SYNCORE_RELEASE.tufManifestFile}
                  class="rounded-xl border border-emerald-500/20 bg-[#0A0A0C] px-4 py-2 font-mono text-xs text-[#ECFDF5] transition-colors hover:border-[#10B981]"
                >
                  TUF Manifest (.json)
                </a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
