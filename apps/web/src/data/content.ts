export type PlatformId = "windows" | "macos" | "android" | "ios";

export interface PillarItem {
  id: string;
  badge: string;
  title: string;
  summary: string;
  spec: string;
}

export interface PlatformDownload {
  id: PlatformId;
  name: string;
  shortLabel: string;
  formatBadge: string;
  extension: ".exe" | ".pkg" | ".apk" | ".ipa";
  version: string;
  releaseDate: string;
  arch: string;
  osRequirement: string;
  filename: string;
  signatureFilename: string;
  fileSize: string;
  ctaLabel: string;
  secondaryLabel: string;
  secondaryFilename: string;
  sha256: string;
  verifyCmdLabel: string;
  verifyCmd: string;
  highlights: string[];
}

export interface SpecTabItem {
  id: "sphinx" | "vault" | "disaster" | "topology";
  label: string;
  headline: string;
  description: string;
  metrics: { label: string; value: string }[];
  diagramTitle: string;
  diagramTag: string;
  diagram: string;
}

export interface EnterpriseMetric {
  value: string;
  label: string;
  detail: string;
}

export interface EnterpriseFeature {
  title: string;
  detail: string;
}

export const DOWNLOAD_BASE_URL =
  (import.meta.env.VITE_DOWNLOAD_BASE_URL as string | undefined)?.replace(/\/$/, "") ||
  "https://github.com/YusufPEKERR/Syncore/releases/download/v0.1.0";

export const SYNCORE_RELEASE = {
  version: "0.1.0",
  releaseDate: "30 Kasım 2026",
  channel: "Kararlı Sürüm",
  protocol: "Syncore Protocol v1",
  packetBytes: "16,384 B",
  quorum: "2/3 Ed25519 + ML-DSA-65",
  checksumsFile: "SHA256SUMS.txt",
  tufManifestFile: "syncore-0.1.0.tuf.json",
} as const;

export function getDownloadUrl(filename: string): string {
  return `${DOWNLOAD_BASE_URL}/${filename}`;
}

export const PLATFORM_DOWNLOADS: PlatformDownload[] = [
  {
    id: "windows",
    name: "Windows",
    shortLabel: "Setup (.exe)",
    formatBadge: "SETUP · .EXE",
    extension: ".exe",
    version: "0.1.0",
    releaseDate: "30 Kasım 2026",
    arch: "64-bit (x86_64)",
    osRequirement: "Windows 10 / 11 (64-bit)",
    filename: "Syncore-0.1.0-x64-setup.exe",
    signatureFilename: "SHA256SUMS.txt",
    fileSize: "2.76 MB",
    ctaLabel: "Windows Setup İndir (.exe)",
    secondaryLabel: "Kurumsal MSI Paketi İndir (.msi · 3.86 MB)",
    secondaryFilename: "Syncore-0.1.0-x64-enterprise.msi",
    sha256: "e796dcd14bc4a9a0e17a6bff54cd8595106aee8fc204db07c3c1d9be117c3c89",
    verifyCmdLabel: "PowerShell SHA-256 Doğrulama",
    verifyCmd: "Get-FileHash .\\Syncore-0.1.0-x64-setup.exe -Algorithm SHA256",
    highlights: [
      "Tek tıkla kurulan imzalı Windows Setup (.exe) ve GPO uyumlu MSI dağıtımı",
      "VirtualLock bellek koruması ve Windows donanım destekli kasa kilidi",
      "USB-UART LoRa afet telsizi köprüsü ve Zero-EXIF medya temizleyici dahili",
      "Harici kütüphane veya çalışma zamanı gerektirmeyen %100 Saf Rust çekirdek",
    ],
  },
  {
    id: "macos",
    name: "macOS",
    shortLabel: "Yükleyici (.pkg)",
    formatBadge: "UNIVERSAL · .PKG",
    extension: ".pkg",
    version: "0.1.0",
    releaseDate: "30 Kasım 2026",
    arch: "Apple Silicon (M1–M4) & Intel",
    osRequirement: "macOS 13 Ventura ve üzeri",
    filename: "Syncore-0.1.0-universal.pkg",
    signatureFilename: "syncore-0.1.0.tuf.json",
    fileSize: "7.21 MB",
    ctaLabel: "macOS Yükleyici İndir (.pkg)",
    secondaryLabel: "TUF Sürüm Manifesti (.json)",
    secondaryFilename: "syncore-0.1.0.tuf.json",
    sha256: "d0a9af5ed14361ad1ce348e30023a38f1831c113f444b1039a44a25ed70e2a79",
    verifyCmdLabel: "Terminal SHA-256 Doğrulama",
    verifyCmd: "shasum -a 256 ~/Downloads/Syncore-0.1.0-universal.pkg",
    highlights: [
      "Apple Silicon ve Intel işlemciler için tek evrensel .pkg kurulum paketi",
      "Jamf / Kandji / Intune MDM ortamlarında sessiz kurulum uyumluluğu",
      "mlock bellek kilitleme ve donanım güvenlik anahtarı entegrasyonu",
      "Çoklu cihaz eşitleme (Self-MLS) ve SFrame E2EE ekran paylaşımı",
    ],
  },
  {
    id: "android",
    name: "Android",
    shortLabel: "Doğrudan (.apk)",
    formatBadge: "ARM64 · .APK",
    extension: ".apk",
    version: "0.1.0",
    releaseDate: "30 Kasım 2026",
    arch: "ARM64-v8a",
    osRequirement: "Android 7.0+ (API 24 ve üzeri)",
    filename: "Syncore-0.1.0-arm64-v8a.apk",
    signatureFilename: "syncore-0.1.0.tuf.json",
    fileSize: "9.36 MB",
    ctaLabel: "Android APK İndir (.apk)",
    secondaryLabel: "TUF Sürüm Manifesti (.json)",
    secondaryFilename: "syncore-0.1.0.tuf.json",
    sha256: "6bc984c91f3ddfeb62cae6e435441b0647114957f2c7e8814f21fe9fb305cf22",
    verifyCmdLabel: "SHA-256 Paket Doğrulama",
    verifyCmd: "sha256sum Syncore-0.1.0-arm64-v8a.apk",
    highlights: [
      "Mağaza bağımlılığı olmadan doğrudan kurulabilen imzalı APK paketi",
      "Android StrongBox anahtar koruması ve yedekleme engeli (allowBackup=false)",
      "BLE GATT üzerinden harici LoRa telsizine şebekesiz bağlantı",
      "Kamera ile RaptorQ animasyonlu Air-Gap QR veri aktarımı",
    ],
  },
  {
    id: "ios",
    name: "iOS",
    shortLabel: "Kurumsal (.ipa)",
    formatBadge: "ARM64 · .IPA",
    extension: ".ipa",
    version: "0.1.0",
    releaseDate: "30 Kasım 2026",
    arch: "ARM64 (iPhone & iPad)",
    osRequirement: "iOS / iPadOS 15.0 ve üzeri",
    filename: "Syncore-0.1.0-ios-arm64.ipa",
    signatureFilename: "syncore-0.1.0.tuf.json",
    fileSize: "3.64 MB",
    ctaLabel: "iOS IPA İndir (.ipa)",
    secondaryLabel: "TUF Sürüm Manifesti (.json)",
    secondaryFilename: "syncore-0.1.0.tuf.json",
    sha256: "f455e04724ff42802989006828eb09f48bdb18a851f90bd01cc82a659285e48b",
    verifyCmdLabel: "macOS / Linux SHA-256 Doğrulama",
    verifyCmd: "shasum -a 256 Syncore-0.1.0-ios-arm64.ipa",
    highlights: [
      "Kurumsal MDM, Apple Configurator ve doğrudan dağıtım için imzalı .ipa",
      "Secure Enclave + Face ID / Touch ID destekli Dual-Vault donanım kasası",
      "Tek elle kullanıma uygun duyarlı mobil arayüz ve alt gezinme çubuğu",
      "BLE LoRa afet telsizi, SFrame E2EE arama ve Air-Gap QR tam destek",
    ],
  },
];

export const SECURITY_PILLARS: PillarItem[] = [
  {
    id: "pqxdh",
    badge: "POST-QUANTUM",
    title: "PQXDH + ML-KEM-1024 + Double Ratchet",
    summary:
      "Klasik X25519 anahtar değişimini NIST FIPS 203 ML-KEM-1024 ve ML-DSA-65 hibrit imzalarıyla birleştirerek bugünün ve yarının kuantum tehditlerine karşı koruma sağlar.",
    spec: "HKDF-SHA3-512 · XChaCha20-Poly1305 · ZeroizeOnDrop",
  },
  {
    id: "mixnet",
    badge: "SIFIR METAVERİ",
    title: "3-Hop RAM-Only Sphinx Mixnet",
    summary:
      "Mesajlar, dosyalar ve sahte örtü trafiği sabit 16 KB Sphinx zarflarına sarılır. Sunucu altyapısı diske tek bayt yazmaz; tüm yönlendirme uçucu bellekte gerçekleşir.",
    spec: "16,384 B Sabit Paket · Poisson Cover Traffic · QUIC",
  },
  {
    id: "dual-vault",
    badge: "FİZİKSEL GÜVENLİK",
    title: "Dual-Vault, Sahte Kasa ve Panik PIN",
    summary:
      "Tek bir sabit boyutlu şifreli kasa içinde Gerçek Kasa ve makul inkâr edilebilir Sahte Kasa saklar. Acil durumda Panik PIN tüm anahtarları anında kriptografik olarak siler.",
    spec: "Argon2id · SQLCipher FTS5 · VirtualLock / mlock",
  },
  {
    id: "mls-rtc",
    badge: "GRUP & E2EE ARAMA",
    title: "OpenMLS Gruplar & SFrame Ses/Video",
    summary:
      "Yüksek ölçekli ekip grupları ve çoklu cihaz eşitlemesi OpenMLS ile yürütülür. Ses, video ve ekran paylaşımı SFrame AEAD + Relay-Only ICE ile IP adresini gizler.",
    spec: "OpenMLS 0.7 · SFrame AEAD · Zero-EXIF 4 MB Blobs",
  },
  {
    id: "disaster",
    badge: "KESİNTİSİZ İLETİŞİM",
    title: "Afet Telsizi (LoRa 200B) & Air-Gap QR",
    summary:
      "İnternet ve mobil şebekeler çöktüğünde 200 baytlık sıkıştırılmış E2EE LoRa çerçeveleri (USB-UART / BLE GATT) ve RaptorQ animasyonlu QR köprüsü iletişimi sürdürür.",
    spec: "Sub-GHz LoRa 200B · BLE GATT · RaptorQ Fountain QR",
  },
  {
    id: "censorship",
    badge: "SANSÜR DİRENCİ",
    title: "uTLS / Reality Kamuflajı & OpSec Radar",
    summary:
      "Derin paket incelemesine (DPI) karşı bağlantıları standart TCP 443 TLS trafiği gibi kamufle eder; ağ manipülasyonu algılandığında anında uyarı ve cihaz iptali sunar.",
    spec: "TCP 443 uTLS/Reality · TUF 2/3 PQ Güncelleyici",
  },
];

export const INTERACTIVE_SPECS: SpecTabItem[] = [
  {
    id: "sphinx",
    label: "16 KB Sphinx Zarfı",
    headline: "Trafik analizini kör eden sabit boyutlu soğan yönlendirme",
    description:
      "Tek kelimelik mesaj da, şifreli belge parçası da, arka plandaki Poisson örtü paketi de ağ üzerinde birebir 16,384 bayt görünür. Her düğüm yalnızca kendi katmanını açar.",
    metrics: [
      { label: "Zarf Boyutu", value: "16,384 bayt (sabit)" },
      { label: "Yönlendirme", value: "3-Hop Mixnet" },
      { label: "Aktarım", value: "QUIC + uTLS/Reality" },
      { label: "Sunucu Diski", value: "0 bayt (RAM-Only)" },
    ],
    diagramTitle: "Sphinx Paket Yapısı",
    diagramTag: "Sabit 16,384 Bayt",
    diagram: `SphinxEnvelope (16,384 B)
├── [0..32]      Ephemeral X25519 + ML-KEM Başlık
├── [32..256]    Hop-1 → Hop-2 → Hop-3 Şifreli Rota
├── [256..272]   Poly1305 Katman Doğrulama Etiketi
└── [272..16384] XChaCha20 Şifreli Yük + Rastgele Dolgu`,
  },
  {
    id: "vault",
    label: "Dual-Vault & Panik PIN",
    headline: "Tek şifreli kasa, üç ayrı güvenlik senaryosu",
    description:
      "Cihaz fiziksel incelemeye alınsa dahi kasa içinde gizli ikinci bir alan bulunduğu matematiksel olarak tespit edilemez. Bellek sayfaları işletim sistemi düzeyinde takas diskine karşı kilitlenir.",
    metrics: [
      { label: "Anahtar Türetme", value: "Argon2id + Donanım" },
      { label: "Gerçek / Sahte", value: "İzole SQLCipher FTS5" },
      { label: "Panik PIN", value: "Anında Kriptografik İmha" },
      { label: "Bellek Güvenliği", value: "VirtualLock / mlock" },
    ],
    diagramTitle: "Dual-Vault Açılış Akışı",
    diagramTag: "Makul İnkâr Edilebilirlik",
    diagram: `DualVault Erişim Politikası
├── [Birincil PIN] → Ana Çalışma Alanı & MLS Oturumu
├── [İkincil PIN]  → İzole Sahte (Decoy) Çalışma Alanı
└── [Panik PIN]    → Anahtar Zeroize & Anında İmha`,
  },
  {
    id: "disaster",
    label: "Afet Telsizi & QR",
    headline: "Altyapısız sahada uçtan uca şifreli kurtarma ağı",
    description:
      "Afet, elektrik kesintisi veya bölgesel şebeke karartmasında Syncore tek dokunuşla çevrimdışı moda geçer. Masaüstünde USB-UART, mobilde BLE GATT üzerinden LoRa telsizine bağlanır.",
    metrics: [
      { label: "LoRa Çerçevesi", value: "≤ 200 bayt (LZ4 + AEAD)" },
      { label: "Masaüstü Köprü", value: "USB-UART Serial" },
      { label: "Mobil Köprü", value: "BLE GATT (Android/iOS)" },
      { label: "Air-Gap Aktarım", value: "RaptorQ Animasyonlu QR" },
    ],
    diagramTitle: "LoRa 200B Çerçeve Mimarisi",
    diagramTag: "Şebekesiz E2EE",
    diagram: `LoRaFrame (max 200 B)
├── [0..4]    Protokol + TTL + Hop Sayacı
├── [4..28]   Nonce (XChaCha20-Poly1305)
├── [28..184] LZ4 Sıkıştırılmış Mesaj / SOS Konumu
└── [184..200] 128-bit AEAD Bütünlük Etiketi`,
  },
  {
    id: "topology",
    label: "RAM-Only Altyapı",
    headline: "Kör kuyruklar, 4 MB şifreli medya ve sıfır kayıt",
    description:
      "Syncore sunucu ağı telefon numarası, e-posta veya sosyal grafik tutmaz. Kurumlar kendi özel RAM-Only yönlendirici ve kenar düğümlerini dakikalar içinde devreye alabilir.",
    metrics: [
      { label: "Mix Yönlendirici", value: "3-Hop Soğan Ağı" },
      { label: "Mesaj Kutusu", value: "Kör QueueId (RAM)" },
      { label: "Medya Kenarı", value: "4 MiB Zero-EXIF Parça" },
      { label: "Kimlik Verisi", value: "Sıfır PII" },
    ],
    diagramTitle: "Uçtan Uca Ağ Topolojisi",
    diagramTag: "0 Disk · 0 PII",
    diagram: `İstemci ──(16 KB Sphinx)──▶ Mix-Router (H1 → H2 → H3)
                                    │
                       ┌────────────┴────────────┐
                       ▼                         ▼
               Mailbox (RAM-Only)        Blob-Edge (4 MB)
               Kör QueueId · 0 Disk      Zero-EXIF Şifreli`,
  },
];

export const ENTERPRISE_METRICS: EnterpriseMetric[] = [
  {
    value: "0 PII",
    label: "Sıfır Kişisel Veri",
    detail: "Telefon numarası, e-posta, IP kaydı veya sosyal grafik hiçbir aşamada toplanmaz.",
  },
  {
    value: "0 Bayt",
    label: "Sunucu Disk Yazımı",
    detail: "Tüm yönlendirici ve mesaj kutusu düğümleri yalnızca uçucu RAM üzerinde çalışır.",
  },
  {
    value: "2/3 PQ",
    label: "Kuorumlu İmza Güvencesi",
    detail: "Her sürüm paketi en az 2/3 Ed25519 + ML-DSA-65 TUF kök anahtarıyla imzalanır.",
  },
  {
    value: "4 Platform",
    label: "Tek Ekosistem",
    detail: "Windows (.exe), macOS (.pkg), Android (.apk) ve iOS (.ipa) tam uyumlu eşitleme.",
  },
];

export const ENTERPRISE_FEATURES: EnterpriseFeature[] = [
  {
    title: "Merkezi MDM & Toplu Dağıtım",
    detail:
      "Windows GPO/Intune (.exe / .msi), macOS Jamf/Kandji (.pkg), Android EMM (.apk) ve iOS Kurumsal (.ipa) dağıtım standartlarına tam uyumludur.",
  },
  {
    title: "Özel (On-Premise) RAM-Only Ağı",
    detail:
      "Finans, savunma, enerji ve medya kurumları kendi izole 3-Hop Mixnet ve Blob-Edge düğümlerini şirket içi altyapıda çalıştırabilir.",
  },
  {
    title: "Kriptografik Güncelleme Denetimi",
    detail:
      "İstemciler imzasız, süresi dolmuş veya sürüm düşürmeye çalışan (rollback) hiçbir paketi kabul etmez; tüm ikililer SHA-256 ve BLAKE3 ile doğrulanır.",
  },
  {
    title: "Afet ve Kriz İletişim Sürekliliği",
    detail:
      "Operasyon ekipleri internet kesintilerinde aynı uygulama üzerinden LoRa 200B telsizine ve Air-Gap QR aktarımına kesintisiz geçiş yapabilir.",
  },
];
