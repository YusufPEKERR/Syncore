import { createSignal, For, onMount, Show, type Component } from "solid-js";
import {
  DOWNLOAD_BASE_URL,
  getDownloadUrl,
  PLATFORM_DOWNLOADS,
  SYNCORE_RELEASE,
  type PlatformId,
} from "../data/content";
import { DownloadIcon, PlatformIcon } from "./PlatformIcons";

function detectInitialPlatform(): PlatformId {
  if (typeof navigator === "undefined") return "windows";
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes("android")) return "android";
  if (ua.includes("iphone") || ua.includes("ipad") || ua.includes("ipod")) return "ios";
  if (ua.includes("mac os") || ua.includes("macintosh")) return "macos";
  return "windows";
}

function triggerDirectDownload(url: string, filename: string): void {
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
}

async function checkBinaryExists(filename: string): Promise<boolean> {
  if (/^https?:\/\//i.test(DOWNLOAD_BASE_URL)) return true;
  try {
    const res = await fetch(getDownloadUrl(filename), { method: "HEAD" });
    const contentType = res.headers.get("content-type") ?? "";
    return res.ok && !contentType.includes("text/html");
  } catch {
    return false;
  }
}

export const DownloadSection: Component = () => {
  const [selected, setSelected] = createSignal<PlatformId>("windows");
  const [available, setAvailable] = createSignal<Record<string, boolean>>({
    "Syncore-0.1.0-x64-setup.exe": true,
    "Syncore-0.1.0-x64-enterprise.msi": true,
    "SHA256SUMS.txt": true,
    "syncore-0.1.0.tuf.json": true,
  });
  const [copiedField, setCopiedField] = createSignal<string | null>(null);
  const [downloadNotice, setDownloadNotice] = createSignal<string | null>(null);

  onMount(() => {
    setSelected(detectInitialPlatform());
    void (async () => {
      const files = Array.from(
        new Set(
          PLATFORM_DOWNLOADS.flatMap((item) => [item.filename, item.secondaryFilename])
        )
      );
      const entries = await Promise.all(
        files.map(async (file) => [file, await checkBinaryExists(file)] as const)
      );
      setAvailable(Object.fromEntries(entries));
    })();
  });

  const activePlatform = () =>
    PLATFORM_DOWNLOADS.find((item) => item.id === selected()) ?? PLATFORM_DOWNLOADS[0];

  const isFileReady = (filename: string) => Boolean(available()[filename]);

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(key);
      window.setTimeout(() => setCopiedField(null), 2000);
    } catch {
      setCopiedField(null);
    }
  };

  const handlePackageDownload = async (event: MouseEvent, filename: string) => {
    const url = getDownloadUrl(filename);
    if (/^https?:\/\//i.test(DOWNLOAD_BASE_URL)) {
      setDownloadNotice(null);
      return;
    }

    event.preventDefault();
    setDownloadNotice(null);

    const ready = await checkBinaryExists(filename);
    if (ready) {
      triggerDirectDownload(url, filename);
      return;
    }

    setDownloadNotice(
      `${filename} paketi bu makinedeki yerel sürümde henüz üretilmedi (macOS .pkg / iOS .ipa için macOS + Xcode; Android .apk için JDK 17 + Android SDK/NDK gerekir). Paket üretilip apps/web/public/downloads/ içine eklendiğinde bu düğme doğrudan indirir.`
    );
  };

  return (
    <section id="indir" class="border-b border-emerald-500/15 py-20 sm:py-24">
      <div class="mx-auto max-w-6xl px-4 sm:px-6">
        <div class="mx-auto max-w-2xl text-center">
          <p class="font-mono text-xs uppercase tracking-[0.2em] text-[#10B981]">
            Resmi İndirme Merkezi · v{SYNCORE_RELEASE.version}
          </p>
          <h2 class="mt-2 text-2xl font-bold tracking-tight text-[#ECFDF5] sm:text-3xl">
            Platformunuzu seçin, doğrudan kurun
          </h2>
          <p class="mt-3 text-sm text-[#86A397]">
            Windows için imzalı Setup (.exe) ve kurumsal MSI (.msi), macOS için evrensel paket
            (.pkg), Android için doğrudan APK (.apk) ve iOS için kurumsal IPA (.ipa).
          </p>
        </div>

        {/* 4 Platform Selector Cards */}
        <div class="mt-10 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <For each={PLATFORM_DOWNLOADS}>
            {(item) => {
              const ready = () => isFileReady(item.filename);
              return (
                <button
                  type="button"
                  onClick={() => {
                    setSelected(item.id);
                    setDownloadNotice(null);
                  }}
                  class={`group rounded-2xl border p-4 text-left transition-all ${
                    selected() === item.id
                      ? "border-[#10B981] bg-emerald-500/10 shadow-[0_0_28px_rgba(16,185,129,0.16)]"
                      : "border-emerald-500/15 bg-[#0A0A0C] hover:border-emerald-500/40"
                  }`}
                >
                  <div class="flex items-center justify-between gap-2">
                    <div
                      class={`flex h-9 w-9 items-center justify-center rounded-xl border ${
                        selected() === item.id
                          ? "border-emerald-500/50 bg-[#10B981] text-[#000000]"
                          : "border-emerald-500/20 bg-[#000000] text-[#34D399]"
                      }`}
                    >
                      <PlatformIcon platform={item.id} class="h-4.5 w-4.5" />
                    </div>
                    <span
                      class={`rounded-md border px-2 py-0.5 font-mono text-[10px] ${
                        ready()
                          ? "border-emerald-500/35 bg-emerald-500/15 text-[#34D399]"
                          : "border-zinc-700 bg-[#000000] text-[#86A397]"
                      }`}
                    >
                      {ready() ? `${item.extension} Hazır` : item.extension}
                    </span>
                  </div>

                  <div class="mt-3 text-sm font-semibold text-[#ECFDF5]">{item.name}</div>
                  <div class="mt-0.5 font-mono text-[11px] text-[#86A397]">
                    {item.shortLabel} · {item.fileSize}
                  </div>
                </button>
              );
            }}
          </For>
        </div>

        {/* Primary Download Detail Card */}
        <div class="mt-6 rounded-2xl border border-emerald-500/20 bg-[#0A0A0C] p-6 lg:p-8">
          <div class="grid gap-8 lg:grid-cols-[1.15fr_1fr]">
            <div>
              <div class="flex flex-wrap items-center gap-2.5">
                <span class="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-[#34D399]">
                  <PlatformIcon platform={activePlatform().id} class="h-5 w-5" />
                </span>
                <div>
                  <div class="flex flex-wrap items-center gap-2">
                    <h3 class="text-xl font-bold text-[#ECFDF5]">
                      Syncore — {activePlatform().name}
                    </h3>
                    <span
                      class={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] ${
                        isFileReady(activePlatform().filename)
                          ? "border-emerald-500/40 bg-emerald-500/15 text-[#34D399]"
                          : "border-amber-400/30 bg-amber-400/10 text-amber-200"
                      }`}
                    >
                      {isFileReady(activePlatform().filename)
                        ? "İNDİRMEYE HAZIR"
                        : "DERLEME BEKLİYOR"}
                    </span>
                  </div>
                  <p class="mt-0.5 font-mono text-xs text-[#86A397]">
                    {activePlatform().filename} · {activePlatform().arch} ·{" "}
                    {activePlatform().fileSize}
                  </p>
                </div>
              </div>

              <div class="mt-6 flex flex-col gap-3 sm:flex-row">
                <a
                  href={getDownloadUrl(activePlatform().filename)}
                  download={activePlatform().filename}
                  onClick={(event) => void handlePackageDownload(event, activePlatform().filename)}
                  class={`inline-flex items-center justify-center gap-2 rounded-xl px-6 py-3.5 text-sm font-semibold transition-colors ${
                    isFileReady(activePlatform().filename)
                      ? "bg-[#10B981] text-[#000000] shadow-[0_0_28px_rgba(16,185,129,0.22)] hover:bg-[#34D399]"
                      : "border border-emerald-500/30 bg-emerald-500/10 text-[#34D399] hover:border-[#10B981]"
                  }`}
                >
                  <DownloadIcon class="h-4 w-4" />
                  {activePlatform().ctaLabel}
                </a>

                <a
                  href={getDownloadUrl(activePlatform().secondaryFilename)}
                  download={activePlatform().secondaryFilename}
                  onClick={(event) =>
                    void handlePackageDownload(event, activePlatform().secondaryFilename)
                  }
                  class="inline-flex items-center justify-center gap-2 rounded-xl border border-emerald-500/25 bg-[#000000] px-5 py-3.5 text-xs font-medium text-[#ECFDF5] transition-colors hover:border-[#10B981]"
                >
                  {activePlatform().secondaryLabel}
                </a>
              </div>

              <Show when={downloadNotice()}>
                <div
                  role="status"
                  class="mt-4 rounded-xl border border-amber-400/30 bg-amber-400/10 px-4 py-3 text-xs leading-relaxed text-amber-200"
                >
                  {downloadNotice()}
                </div>
              </Show>

              <ul class="mt-6 space-y-2.5">
                <For each={activePlatform().highlights}>
                  {(point) => (
                    <li class="flex items-start gap-2.5 text-xs leading-relaxed text-[#ECFDF5]/90">
                      <span class="mt-0.5 text-[#10B981]">✓</span>
                      <span>{point}</span>
                    </li>
                  )}
                </For>
              </ul>
            </div>

            {/* Cryptographic Verification Panel */}
            <div class="flex flex-col justify-between rounded-xl border border-emerald-500/20 bg-[#000000] p-5">
              <div>
                <div class="flex items-center justify-between border-b border-emerald-500/15 pb-3">
                  <span class="font-mono text-[11px] font-medium text-[#34D399]">
                    Paket Bütünlük & İmza Doğrulama
                  </span>
                  <span class="font-mono text-[10px] text-[#86A397]">
                    {activePlatform().releaseDate}
                  </span>
                </div>

                <dl class="mt-4 grid grid-cols-2 gap-3 font-mono text-[11px]">
                  <div class="rounded-lg border border-emerald-500/10 bg-[#0A0A0C] p-2.5">
                    <dt class="text-[10px] text-[#86A397]">Sistem Gereksinimi</dt>
                    <dd class="mt-1 text-[#ECFDF5]">{activePlatform().osRequirement}</dd>
                  </div>
                  <div class="rounded-lg border border-emerald-500/10 bg-[#0A0A0C] p-2.5">
                    <dt class="text-[10px] text-[#86A397]">İmza Politikası</dt>
                    <dd class="mt-1 text-[#34D399]">{SYNCORE_RELEASE.quorum}</dd>
                  </div>
                </dl>

                <div class="mt-4">
                  <div class="flex items-center justify-between">
                    <span class="font-mono text-[10px] uppercase tracking-wider text-[#86A397]">
                      SHA-256 Parmak İzi
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopy("sha256", activePlatform().sha256)}
                      class="font-mono text-[10px] text-[#34D399] hover:underline"
                    >
                      {copiedField() === "sha256" ? "Kopyalandı ✓" : "Kopyala"}
                    </button>
                  </div>
                  <div class="mt-1.5 break-all rounded-lg border border-emerald-500/15 bg-[#0A0A0C] p-2.5 font-mono text-[11px] text-[#ECFDF5]">
                    {activePlatform().sha256}
                  </div>
                </div>

                <div class="mt-4">
                  <div class="flex items-center justify-between">
                    <span class="font-mono text-[10px] uppercase tracking-wider text-[#86A397]">
                      {activePlatform().verifyCmdLabel}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopy("cmd", activePlatform().verifyCmd)}
                      class="font-mono text-[10px] text-[#34D399] hover:underline"
                    >
                      {copiedField() === "cmd" ? "Kopyalandı ✓" : "Kopyala"}
                    </button>
                  </div>
                  <pre class="mt-1.5 overflow-x-auto rounded-lg border border-emerald-500/15 bg-[#0A0A0C] p-2.5 font-mono text-[11px] text-[#34D399]">
                    <code>{activePlatform().verifyCmd}</code>
                  </pre>
                </div>
              </div>

              <div class="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-emerald-500/15 pt-4 font-mono text-[11px]">
                <a
                  href={getDownloadUrl(SYNCORE_RELEASE.checksumsFile)}
                  download={SYNCORE_RELEASE.checksumsFile}
                  class="text-[#34D399] hover:underline"
                >
                  ↓ {SYNCORE_RELEASE.checksumsFile}
                </a>
                <a
                  href={getDownloadUrl(SYNCORE_RELEASE.tufManifestFile)}
                  download={SYNCORE_RELEASE.tufManifestFile}
                  class="text-[#86A397] hover:text-[#ECFDF5] hover:underline"
                >
                  ↓ {SYNCORE_RELEASE.tufManifestFile}
                </a>
              </div>
            </div>
          </div>

          {/* All-Platforms Direct Download Matrix */}
          <div class="mt-8 border-t border-emerald-500/15 pt-6">
            <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
              <span class="font-mono text-[11px] uppercase tracking-wider text-[#86A397]">
                Tüm Resmi Sürüm Paketleri (v{SYNCORE_RELEASE.version})
              </span>
              <span class="font-mono text-[11px] text-[#86A397]">
                {SYNCORE_RELEASE.channel} · {SYNCORE_RELEASE.releaseDate}
              </span>
            </div>

            <div class="overflow-x-auto rounded-xl border border-emerald-500/15 bg-[#000000]">
              <table class="w-full min-w-[640px] text-left text-xs">
                <thead class="border-b border-emerald-500/15 font-mono text-[10px] uppercase tracking-wider text-[#86A397]">
                  <tr>
                    <th class="px-4 py-3">Platform</th>
                    <th class="px-4 py-3">Kurulum Dosyası</th>
                    <th class="px-4 py-3">Mimari</th>
                    <th class="px-4 py-3">Boyut / Durum</th>
                    <th class="px-4 py-3 text-right">Doğrudan İndir</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-emerald-500/10">
                  <For each={PLATFORM_DOWNLOADS}>
                    {(item) => {
                      const ready = () => isFileReady(item.filename);
                      return (
                        <tr class="transition-colors hover:bg-emerald-500/5">
                          <td class="px-4 py-3 font-medium text-[#ECFDF5]">
                            <span class="inline-flex items-center gap-2">
                              <PlatformIcon platform={item.id} class="h-4 w-4 text-[#34D399]" />
                              {item.name}
                            </span>
                          </td>
                          <td class="px-4 py-3 font-mono text-[11px] text-[#ECFDF5]/90">
                            {item.filename}
                          </td>
                          <td class="px-4 py-3 text-[#86A397]">{item.arch}</td>
                          <td class="px-4 py-3 font-mono text-[11px]">
                            <span class={ready() ? "text-[#34D399]" : "text-[#86A397]"}>
                              {ready() ? `${item.fileSize} · Hazır` : `${item.fileSize} Gerekir`}
                            </span>
                          </td>
                          <td class="px-4 py-3 text-right">
                            <a
                              href={getDownloadUrl(item.filename)}
                              download={item.filename}
                              onClick={(event) => void handlePackageDownload(event, item.filename)}
                              class={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono text-[11px] font-medium transition-colors ${
                                ready()
                                  ? "border-emerald-500/40 bg-[#10B981] text-[#000000] hover:bg-[#34D399]"
                                  : "border-emerald-500/20 bg-[#0A0A0C] text-[#86A397] hover:border-emerald-500/40 hover:text-[#ECFDF5]"
                              }`}
                            >
                              <DownloadIcon class="h-3.5 w-3.5" />
                              {item.extension} İndir
                            </a>
                          </td>
                        </tr>
                      );
                    }}
                  </For>
                  <tr class="transition-colors hover:bg-emerald-500/5">
                    <td class="px-4 py-3 font-medium text-[#ECFDF5]">
                      <span class="inline-flex items-center gap-2">
                        <PlatformIcon platform="windows" class="h-4 w-4 text-[#34D399]" />
                        Windows Kurumsal
                      </span>
                    </td>
                    <td class="px-4 py-3 font-mono text-[11px] text-[#ECFDF5]/90">
                      Syncore-0.1.0-x64-enterprise.msi
                    </td>
                    <td class="px-4 py-3 text-[#86A397]">64-bit (GPO / Intune)</td>
                    <td class="px-4 py-3 font-mono text-[11px] text-[#34D399]">3.86 MB · Hazır</td>
                    <td class="px-4 py-3 text-right">
                      <a
                        href={getDownloadUrl("Syncore-0.1.0-x64-enterprise.msi")}
                        download="Syncore-0.1.0-x64-enterprise.msi"
                        onClick={(event) =>
                          void handlePackageDownload(event, "Syncore-0.1.0-x64-enterprise.msi")
                        }
                        class="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-[#10B981] px-3 py-1.5 font-mono text-[11px] font-medium text-[#000000] transition-colors hover:bg-[#34D399]"
                      >
                        <DownloadIcon class="h-3.5 w-3.5" />
                        .msi İndir
                      </a>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
