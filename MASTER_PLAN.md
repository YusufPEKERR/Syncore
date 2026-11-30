# MASTER_PLAN.md — SYNCORE (YALIN ALTIN ÇEKİRDEK — FAZ 0–8)

> **Proje:** Syncore — Sıfır-Bilgi, Kuantum-Sonrası, Afet Dayanıklı ve Sansüre Dirençli İletişim Ekosistemi  
> **Mimari Kilit:** %100 Saf Rust (Windows `x86_64-pc-windows-msvc`), Zero-PII / RAM-Only Sunucu, Tauri v2 + SolidJS  
> **Kural:** Her faz, `scripts/verify-all.ps1` (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`) %100 yeşil geçip `PROGRESS.md` üzerinde onaylanmadan bir sonraki faza geçilmez.

---

## 1. TEKNOLOJİ YIĞINI VE TASARIM SİSTEMİ

- **Çekirdek & Kriptografi:** Pure Rust, `ml-kem` (ML-KEM-1024 / FIPS 203), `ml-dsa` (ML-DSA-65 / FIPS 204), `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305` (XChaCha20-Poly1305), `blake3`, `argon2` (Argon2id), `openmls`, Shamir SSS, `zeroize`.
- **Ağ & Depolama:** `quinn` (QUIC), 3-Hop Mixnet (16 KB sabit boyutlu Sphinx zarfları), LoRa 200B mikro-çerçeve, `rkyv`, `rusqlite` (SQLCipher + FTS5).
- **Arayüz:** Tauri v2 + SolidJS + Tailwind CSS. **Emerald Green (`#10B981`) + Obsidian AMOLED (`#000000` / `#0A0A0C`)** tema, **3+1 Sütunlu Düzen** (Modül Rayı | Sohbet Listesi | Ana Çalışma Alanı | Açılır Bağlam Paneli).

---

## 2. UYGULAMA FAZLARI

### FAZ 0 — Workspace ve Doğrulama Hattı
- **Kapsam:** `syncore-protocol` Cargo workspace iskeleti, `apps/desktop` (Tauri v2 + SolidJS), `nodes/*` iskeletleri, `PROGRESS.md` ve `scripts/verify-all.ps1`.
- **Test Kapısı:** Workspace temiz derlenir, Emerald + Obsidian temel pencere açılır, `verify-all.ps1` %100 yeşil geçer.

### FAZ 1 — Kuantum-Sonrası Kriptografi Çekirdeği (`crates/crypto-pq`, `crates/wire-rkyv`)
- **Kapsam:** `MasterSeed` türetme, PQXDH (`X25519` + `ML-KEM-1024`), Double Ratchet, `ML-DSA-65` imzalama, Shamir SSS anahtar kurtarma, kriptografik inkâr edilebilirlik (*deniability*), 16 KB sabit boyutlu Sphinx paketleme ve `rkyv` protokol şemaları.
- **Test Kapısı:** PQXDH el sıkışması, 1.000 mesajlık ileri/geri gizlilik (FS/PCS) döngüsü ve Shamir `t-of-n` kurtarma doğrulanır.

### FAZ 2 — Dual-Vault Depolama ve Donanım Kilidi (`crates/storage-vault`)
- **Kapsam:** `Argon2id` anahtar türetme, **Dual-Vault** (`Slot 0` Gerçek Kasa, `Slot 1` Vitrin Kasa, Panik PIN ile anlık imha), şifreli SQLite FTS5 arama, TPM 2.0 / FIDO2 donanım kilidi soyutlaması ve `zeroize` bellek temizliği.
- **Test Kapısı:** Normal/Vitrin/Panik PIN ayrımı, Vitrin modunda gerçek verinin görünmediği ve Panik PIN'de anahtarların sıfırlandığı kanıtlanır.

### FAZ 3 — Zero-PII RAM-Only Sunucular ve 3-Hop Mixnet (`nodes/*`, `crates/transport-client`)
- **Kapsam:** Diskte kullanıcı verisi tutmayan `mix-router` (3-hop soğan yönlendirme), `mailbox-ram` (RAM içi kör `QueueId` kutuları), `blob-edge` (4 MB şifreli medya parçaları), `quinn` QUIC istemcisi ve kör kimlik doğrulama (`blind-auth`).
- **Test Kapısı:** Yerel 3-hop ağda IP/kimlik sızdırmadan mesaj teslimi ve sunucu yeniden başladığında RAM kutusunun sıfırlandığı doğrulanır.

### FAZ 4 — OpenMLS Grupları ve Çoklu Cihaz Senkronizasyonu (`crates/mls-sync`, `crates/media-sanitizer`)
- **Kapsam:** `openmls` ile 1.000+ kişilik E2EE gruplar, `Self-MLS` ile kullanıcının kendi cihazları arasında anlık senkronizasyon, `media-sanitizer` (Zero-EXIF medya temizleme) ve 4 MB parçalı şifreli dosya aktarımı.
- **Test Kapısı:** Grup üyesi ekleme/çıkarma sonrası ileri gizlilik, 2 cihazlı `Self-MLS` senkronizasyonu ve EXIF sıfırlama doğrulanır.

### FAZ 5 — E2EE Sesli/Görüntülü Arama ve Ekran Paylaşımı (`crates/rtc-media`)
- **Kapsam:** `webrtc-rs` + `SFrame` E2EE medya şifreleme, IP gizleyen TURN/Relay üzerinden 1-1 ve grup ses/video aramaları, ekran paylaşımı.
- **Test Kapısı:** SFrame şifreli medya paketlerinin Relay üzerinden aktığı ve anahtarsız ara düğümün içeriği çözemediği kanıtlanır.

### FAZ 6 — Masaüstü Arayüzü ve İmzalı Güncelleyici (`apps/desktop`, `crates/updater-core`)
- **Kapsam:** 3+1 sütunlu Emerald + Obsidian SolidJS arayüzünün tüm çekirdek komutlara bağlanması, `ML-DSA-65` imzalı güncelleme doğrulayıcısı (`updater-core`) ve Windows MSI/NSIS paketleme.
- **Test Kapısı:** Uçtan uca sohbet, arama, dosya transferi ve imzasız güncellemenin reddedildiği doğrulanır.

### FAZ 7 — Afet Telsizi, Gizlilik ve Üretkenlik Modülleri
| Crate / Modül | Saf Rust Kütüphane | Sorumluluk |
| :--- | :--- | :--- |
| `crates/lora-bridge` | `serialport` (USB-UART), `btleplug` (BLE), `rkyv`, `zstd` | 10–30 km menzilli harici LoRa modülleriyle (SX1262/Heltec/T-Beam) 200B şifreli mikro-çerçeve afet mesajlaşması ve SOS koordinatı |
| `crates/local-stt` | `candle-core`, `candle-transformers` (Whisper Q4) | %100 cihaz içi, internetsiz sesli mesaj dökümü |
| `crates/airgap-qr` | `raptorq`, `qrcode`, `rqrr` | Ağsız (Air-Gapped) animasyonlu QR anahtar/veri aktarımı |
| `crates/dpi-cloak` | `rustls`, `x25519-dalek` (uTLS / Reality) | TCP 443 üzerinden trafiği sıradan HTTPS gibi gösterip DPI aşma |
| `storage-vault` + `apps/*` | `Self-MLS`, Platform Tray/Icon API | **Syncore Notes** (şifreli kişisel notlar/pano) ve **Stealth Mode** (kamufle ikon/sahte bildirim) |
- **Test Kapısı:** `lora-bridge` loopback seri port üzerinde 1 KB şifreli mesajın 200B mikro-çerçevelere bölünüp %10 sırasız paket kaybıyla eksiksiz birleştirildiği; offline Whisper hattı, %20 kare kayıplı `raptorq` QR kurtarma, TCP 443 DPI tünel + aktif tarama reddi ve `Syncore Notes` senkronizasyonu doğrulanır.

### FAZ 8 — Üretim Sertleştirme ve Güvenlik Denetimi
| Crate / Betik | Saf Rust Kütüphane | Sorumluluk |
| :--- | :--- | :--- |
| `crates/ram-hardening` | `windows-sys` (`VirtualLock`), `zeroize` | Anahtarların `pagefile`/crash dump'a yazılmasını engelleme ve RAM maskeleme |
| `crates/cover-traffic` | `rand_distr` (Poisson), `wire-rkyv` | Sabit 16 KB sahte Sphinx paketleriyle trafik/zamanlama analizini bozma |
| `crates/opsec-radar` | `Self-MLS`, `dpi-cloak` telemetri | Canlı sansür tespiti ve tek tıkla kayıp cihaz iptali (`Remove + Commit`) |
| `crates/fuzz-suite` | `proptest`, `arbitrary` | Tüm protokol ayrıştırıcılarında sıfır-panik sürekli fuzzing paketi |
| `scripts/supply-chain-audit.ps1` | `cargo-deny`, `cargo-audit`, `cargo-cyclonedx` | RUSTSEC açık taraması, lisans kontrolü ve SBOM üretimi |
- **Test Kapısı:** `VirtualLock`/`zeroize` testi, sahte Sphinx ayırt edilemezliği, `Self-MLS` cihaz iptali, sıfır `panic!` fuzz koşusu, sıfır kritik uyarılı `supply-chain-audit.ps1` ve **Faz 0–8** tamamı için `scripts/verify-all.ps1` %100 yeşil.

### FAZ 9 — Mobil İstemci (Tauri v2 Android & iOS)
- **Kapsam:** Tüm crate'lerde (`ram-hardening`, `storage-vault`, `lora-bridge`, `opsec-radar`) Windows-özel kodların `#[cfg(target_os = "windows")]` arkasına izole edilip Android/Unix karşılıklarının eklenmesi; `apps/desktop` SolidJS + Tailwind CSS arayüzünün `< 768px` mobil genişlikte alt gezinme çubuğu (`Sohbetler`, `Afet Telsizi`, `Notlar`, `Ayarlar`) ve tek sütunlu dokunmatik görünüme geçmesi; Tauri v2 Android/iOS manifest izinleri (Kamera/QR, Mikrofon, Bluetooth/LoRa).
- **Test Kapısı:** Windows `scripts/verify-all.ps1` %100 yeşil kalır; Android (`aarch64-linux-android`) derleme hedefi doğrulanır.
