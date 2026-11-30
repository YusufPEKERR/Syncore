import type { Component } from "solid-js";
import { getDownloadUrl, PLATFORM_DOWNLOADS, SYNCORE_RELEASE } from "../data/content";

export const Footer: Component = () => {
  return (
    <footer class="bg-[#000000] py-14">
      <div class="mx-auto max-w-6xl px-4 sm:px-6">
        <div class="grid gap-10 border-b border-emerald-500/15 pb-10 sm:grid-cols-2 lg:grid-cols-4">
          <div class="lg:col-span-2">
            <div class="flex items-center gap-3">
              <img src="/syncore-mark.svg" alt="Syncore" class="h-8 w-8 rounded-lg" />
              <span class="text-sm font-semibold tracking-[0.2em] text-[#ECFDF5]">SYNCORE</span>
            </div>
            <p class="mt-3 max-w-md text-xs leading-relaxed text-[#86A397]">
              Kuantum-dayanıklı, sıfır-bilgi ve afete dirençli kurumsal iletişim ekosistemi.
              Telefon numarası, e-posta ve sunucu disk kaydı olmadan çalışır.
            </p>
          </div>

          <div>
            <div class="font-mono text-[11px] uppercase tracking-wider text-[#ECFDF5]">
              İndirmeler
            </div>
            <ul class="mt-3 space-y-2 text-xs text-[#86A397]">
              {PLATFORM_DOWNLOADS.map((item) => (
                <li>
                  <a href="#indir" class="hover:text-[#34D399]">
                    {item.name} ({item.extension})
                  </a>
                </li>
              ))}
            </ul>
          </div>

          <div>
            <div class="font-mono text-[11px] uppercase tracking-wider text-[#ECFDF5]">
              Doğrulama & Güvenlik
            </div>
            <ul class="mt-3 space-y-2 text-xs text-[#86A397]">
              <li>
                <a href="#mimari" class="hover:text-[#34D399]">
                  Güvenlik Mimarisi
                </a>
              </li>
              <li>
                <a href="#protokol" class="hover:text-[#34D399]">
                  Protokol Özellikleri
                </a>
              </li>
              <li>
                <a
                  href={getDownloadUrl(SYNCORE_RELEASE.checksumsFile)}
                  download={SYNCORE_RELEASE.checksumsFile}
                  class="hover:text-[#34D399]"
                >
                  SHA256SUMS.txt
                </a>
              </li>
              <li>
                <a
                  href={getDownloadUrl(SYNCORE_RELEASE.tufManifestFile)}
                  download={SYNCORE_RELEASE.tufManifestFile}
                  class="hover:text-[#34D399]"
                >
                  TUF Manifest (.json)
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div class="mt-6 flex flex-col items-start justify-between gap-3 font-mono text-[11px] text-[#86A397] sm:flex-row sm:items-center">
          <div>
            © 2026 Syncore · {SYNCORE_RELEASE.protocol} · {SYNCORE_RELEASE.packetBytes}
          </div>
          <div>Sürüm v{SYNCORE_RELEASE.version} · 2/3 Ed25519 + ML-DSA-65 TUF</div>
        </div>
      </div>
    </footer>
  );
};
