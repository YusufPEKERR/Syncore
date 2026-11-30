import { createSignal, For, onMount, type Component } from "solid-js";
import { getDownloadUrl, PLATFORM_DOWNLOADS, type PlatformId } from "../data/content";
import { DownloadIcon, PlatformIcon } from "./PlatformIcons";

type PreviewMode = "standard-3hop" | "max-anon" | "offline-mesh";

const PREVIEW_MODES: { id: PreviewMode; label: string; route: string; latency: string }[] = [
  {
    id: "standard-3hop",
    label: "Standart 3-Hop",
    route: "QUIC · Mix-1 → Mix-2 → Mix-3 · 16 KB Sphinx",
    latency: "Düşük Gecikme · Günlük Kurumsal İletişim",
  },
  {
    id: "max-anon",
    label: "Maksimum Anonimlik",
    route: "uTLS/Reality TCP 443 · Poisson Örtü Trafiği",
    latency: "Sabit Akış · DPI & Trafik Analizine Karşı Kör",
  },
  {
    id: "offline-mesh",
    label: "Afet Telsizi",
    route: "Şebekesiz LoRa 200B (UART/BLE) + RaptorQ QR",
    latency: "0 İnternet · Uçtan Uca AEAD Kurtarma Ağı",
  },
];

function detectVisitorOs(): PlatformId {
  if (typeof navigator === "undefined") return "windows";
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes("android")) return "android";
  if (ua.includes("iphone") || ua.includes("ipad") || ua.includes("ipod")) return "ios";
  if (ua.includes("mac os") || ua.includes("macintosh")) return "macos";
  return "windows";
}

export const Hero: Component = () => {
  const [mode, setMode] = createSignal<PreviewMode>("standard-3hop");
  const [visitorOs, setVisitorOs] = createSignal<PlatformId>("windows");

  onMount(() => {
    setVisitorOs(detectVisitorOs());
  });

  const activeInfo = () => PREVIEW_MODES.find((item) => item.id === mode()) ?? PREVIEW_MODES[0];
  const recommended = () =>
    PLATFORM_DOWNLOADS.find((item) => item.id === visitorOs()) ?? PLATFORM_DOWNLOADS[0];

  return (
    <section id="top" class="relative overflow-hidden border-b border-emerald-500/15">
      <div class="bg-obsidian-grid emerald-radial pointer-events-none absolute inset-0" />

      <div class="relative mx-auto max-w-6xl px-4 pb-20 pt-16 sm:px-6 lg:pb-28 lg:pt-24">
        <div class="mx-auto max-w-3xl text-center">
          <div class="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-[#0A0A0C]/90 px-3.5 py-1.5 font-mono text-[11px] text-[#34D399]">
            <span class="h-2 w-2 rounded-full bg-[#10B981]" />
            Kuantum-Dayanıklı · Sıfır-Bilgi · Windows · macOS · Android · iOS
          </div>

          <h1 class="mt-6 text-3xl font-bold tracking-tight text-[#ECFDF5] sm:text-5xl lg:text-[56px] lg:leading-[1.06]">
            Kurumsal ve Kritik Görevler İçin{" "}
            <span class="text-[#10B981]">Sıfır-Bilgi</span> İletişim
          </h1>

          <p class="mx-auto mt-5 max-w-2xl text-sm leading-relaxed text-[#86A397] sm:text-base">
            Telefon numarası yok. Sunucu diski yok. Metaveri izi yok. Syncore, kuantum sonrası
            kriptografi, RAM-Only 3-Hop Mixnet, Dual-Vault donanım kasası ve şebekesiz LoRa afet
            telsizini tüm cihazlarınızda tek güvenli uygulamada birleştirir.
          </p>

          <div class="mt-8 flex flex-col items-center justify-center gap-3 sm:flex-row">
            <a
              href={
                recommended().id === "windows"
                  ? getDownloadUrl(recommended().filename)
                  : "#indir"
              }
              download={recommended().id === "windows" ? recommended().filename : undefined}
              class="inline-flex w-full items-center justify-center gap-2.5 rounded-xl bg-[#10B981] px-6 py-3.5 text-sm font-semibold text-[#000000] shadow-[0_0_32px_rgba(16,185,129,0.28)] transition-colors hover:bg-[#34D399] sm:w-auto"
            >
              <PlatformIcon platform={recommended().id} class="h-4 w-4" />
              <span>{recommended().ctaLabel}</span>
              <DownloadIcon class="h-4 w-4" />
            </a>

            <a
              href="#indir"
              class="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-emerald-500/25 bg-[#0A0A0C] px-6 py-3.5 text-sm font-medium text-[#ECFDF5] transition-colors hover:border-[#10B981]/60 sm:w-auto"
            >
              Tüm Platformlar (.exe · .pkg · .apk · .ipa)
            </a>
          </div>

          <p class="mt-4 font-mono text-[11px] text-[#86A397]">
            Sürüm {recommended().version} · {recommended().osRequirement} · {recommended().fileSize} ·
            2/3 ML-DSA-65 TUF İmzalı
          </p>
        </div>

        {/* Interactive Syncore Client Preview */}
        <div class="mx-auto mt-14 max-w-5xl rounded-2xl border border-emerald-500/20 bg-[#0A0A0C] p-3 shadow-[0_24px_80px_rgba(0,0,0,0.85)] sm:p-4">
          <div class="flex flex-wrap items-center justify-between gap-2 border-b border-emerald-500/15 pb-3">
            <div class="flex items-center gap-2">
              <span class="h-2.5 w-2.5 rounded-full bg-emerald-500/80" />
              <span class="font-mono text-[11px] text-[#86A397]">
                Syncore İstemci · Uçtan Uca Kuantum-Dayanıklı Oturum
              </span>
            </div>

            <div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Gizlilik modu önizleme">
              <For each={PREVIEW_MODES}>
                {(item) => (
                  <button
                    type="button"
                    onClick={() => setMode(item.id)}
                    class={`rounded-lg px-2.5 py-1 font-mono text-[11px] transition-colors ${
                      mode() === item.id
                        ? "bg-[#10B981] font-semibold text-[#000000]"
                        : "border border-emerald-500/20 bg-[#000000] text-[#86A397] hover:text-[#ECFDF5]"
                    }`}
                  >
                    {item.label}
                  </button>
                )}
              </For>
            </div>
          </div>

          <div class="mt-3 grid gap-3 md:grid-cols-[205px_1fr_220px]">
            <div class="rounded-xl border border-emerald-500/15 bg-[#000000] p-3">
              <div class="mb-2 flex items-center justify-between">
                <span class="font-mono text-[10px] uppercase tracking-wider text-[#86A397]">
                  Kanallar
                </span>
                <span class="rounded bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-[#34D399]">
                  Ctrl+K
                </span>
              </div>
              <div class="space-y-1.5 text-left">
                <div class="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2">
                  <div class="text-xs font-medium text-[#ECFDF5]">Operasyon Merkezi</div>
                  <div class="font-mono text-[10px] text-[#34D399]">OpenMLS · 12 Üye</div>
                </div>
                <div class="rounded-lg border border-emerald-500/10 bg-[#0A0A0C] p-2">
                  <div class="text-xs font-medium text-[#ECFDF5]">Afet Telsizi (LoRa)</div>
                  <div class="font-mono text-[10px] text-[#86A397]">200B BLE / UART</div>
                </div>
                <div class="rounded-lg border border-emerald-500/10 bg-[#0A0A0C] p-2">
                  <div class="text-xs font-medium text-[#ECFDF5]">Kişisel Kasa Notları</div>
                  <div class="font-mono text-[10px] text-[#86A397]">Self-MLS Eşitli</div>
                </div>
              </div>
            </div>

            <div class="flex flex-col justify-between rounded-xl border border-emerald-500/15 bg-[#000000] p-3.5">
              <div>
                <div class="flex items-center justify-between border-b border-emerald-500/10 pb-2.5">
                  <div>
                    <div class="text-xs font-semibold text-[#ECFDF5]">Operasyon Merkezi</div>
                    <div class="font-mono text-[10px] text-[#34D399]">{activeInfo().route}</div>
                  </div>
                  <span class="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-[#34D399]">
                    E2EE · SFrame
                  </span>
                </div>

                <div class="mt-3 space-y-2.5 font-sans text-xs">
                  <div class="max-w-[85%] rounded-xl border border-emerald-500/15 bg-[#0A0A0C] px-3 py-2 text-[#ECFDF5]">
                    <div>Saha raporu ve görseller paylaşıldı. EXIF ve konum verileri otomatik silindi.</div>
                    <div class="mt-1 font-mono text-[10px] text-[#86A397]">
                      [rapor-q4.pdf · 4 MiB şifreli parça · Zero-EXIF: OK]
                    </div>
                  </div>
                  <div class="ml-auto max-w-[85%] rounded-xl border border-emerald-500/30 bg-emerald-500/15 px-3 py-2 text-[#ECFDF5]">
                    <div>Alındı. Bölgesel kesinti durumunda LoRa 200B kanalından devam ediyoruz.</div>
                    <div class="mt-1 text-right font-mono text-[10px] text-[#34D399]">
                      16,384 B Sphinx · Doğrulandı ✓
                    </div>
                  </div>
                </div>
              </div>

              <div class="mt-4 flex items-center justify-between rounded-lg border border-emerald-500/15 bg-[#0A0A0C] px-3 py-2 font-mono text-[10px] text-[#86A397]">
                <span>{activeInfo().latency}</span>
                <span class="text-[#10B981]">Bellek Kilitli</span>
              </div>
            </div>

            <div class="rounded-xl border border-emerald-500/15 bg-[#000000] p-3 font-mono text-[11px]">
              <div class="text-[10px] uppercase tracking-wider text-[#86A397]">Güvenlik Özeti</div>
              <dl class="mt-2.5 space-y-2">
                <div class="flex justify-between gap-2 border-b border-emerald-500/10 pb-1.5">
                  <dt class="text-[#86A397]">Kasa</dt>
                  <dd class="text-[#34D399]">Dual-Vault Aktif</dd>
                </div>
                <div class="flex justify-between gap-2 border-b border-emerald-500/10 pb-1.5">
                  <dt class="text-[#86A397]">Paket</dt>
                  <dd class="text-[#ECFDF5]">16,384 B Sabit</dd>
                </div>
                <div class="flex justify-between gap-2 border-b border-emerald-500/10 pb-1.5">
                  <dt class="text-[#86A397]">Altyapı</dt>
                  <dd class="text-[#ECFDF5]">RAM-Only</dd>
                </div>
                <div class="flex justify-between gap-2">
                  <dt class="text-[#86A397]">İmza</dt>
                  <dd class="text-[#34D399]">2/3 ML-DSA-65</dd>
                </div>
              </dl>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
