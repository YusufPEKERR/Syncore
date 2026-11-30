# SYNCORE — OTONOM GELİŞTİRME KURALLARI VE HİYERARŞİ

## 1. MUTLAK ÖNCELİK SIRASI
1. **Güvenlik ve Gizlilik:** Sıfır-PII, RAM-Only sunucu, bellek temizliği (`zeroize`), sabit boyutlu 16 KB paketler, kriptografik doğruluk.
2. **Mesajlaşma Çekirdeği:** PQXDH, Double Ratchet, OpenMLS, Dual-Vault, E2EE Ses/Video.
3. **Afet Telsizi:** Şebekesiz LoRa (`lora-bridge`) ve Air-Gapped QR (`airgap-qr`).

## 2. TEKNİK KİLİTLER (İHLAL EDİLEMEZ)
- **Hedef Platform:** Windows `x86_64-pc-windows-msvc`. Harici C/C++ derleyici, OpenSSL veya `pkg-config` gerektiren crate'ler YASAKTIR. %100 Saf Rust crate'ler kullan.
- **Yasak Kod Kalıpları:** Üretim kodunda `unwrap()`, `expect()` ve `panic!()` yasaktır (yalnızca `#[cfg(test)]` içinde izin verilir). Hatalar `thiserror` ile yönetilir.
- **Hassas Bellek:** Tüm özel anahtarlar, PIN'ler ve tohumlar `Zeroize` + `ZeroizeOnDrop` türetmek zorundadır.
- **Arayüz Kilidi:** Tauri v2 + SolidJS + Tailwind CSS. Tema: Emerald Green (`#10B981`) + Obsidian AMOLED (`#000000` / `#0A0A0C`), 3+1 sütunlu yerleşim.

## 3. ZORUNLU KLASÖR HİYERARŞİSİ
```text
syncore/
├── MASTER_PLAN.md
├── AGENTS.md
├── PROGRESS.md
├── Cargo.toml                  # Workspace kökü
├── scripts/
│   ├── verify-all.ps1          # Tek komutluk faz kapısı
│   └── supply-chain-audit.ps1  # Faz 8 güvenlik denetimi
├── crates/
│   ├── crypto-pq/              # Faz 1: PQXDH, ML-KEM-1024, ML-DSA-65, Shamir SSS
│   ├── wire-rkyv/              # Faz 1: rkyv şemaları ve 16 KB Sphinx zarfları
│   ├── storage-vault/          # Faz 2: Dual-Vault, Argon2id, SQLCipher FTS5
│   ├── transport-client/       # Faz 3: QUIC (quinn), 3-Hop Mixnet, blind-auth
│   ├── mls-sync/               # Faz 4: OpenMLS gruplar ve Self-MLS
│   ├── media-sanitizer/        # Faz 4: Zero-EXIF medya temizleme
│   ├── rtc-media/              # Faz 5: WebRTC + SFrame E2EE arama/ekran
│   ├── updater-core/           # Faz 6: ML-DSA-65 imzalı güncelleyici
│   ├── lora-bridge/            # Faz 7: 200B LoRa afet telsizi köprüsü
│   ├── local-stt/              # Faz 7: Offline Whisper Q4 (opsiyonel feature)
│   ├── airgap-qr/              # Faz 7: RaptorQ animasyonlu QR
│   ├── dpi-cloak/              # Faz 7: TCP 443 uTLS/Reality kamuflajı
│   ├── ram-hardening/          # Faz 8: VirtualLock, dump engelleme
│   ├── cover-traffic/          # Faz 8: Poisson 16 KB sahte Sphinx trafiği
│   ├── opsec-radar/            # Faz 8: Sansür tespiti ve cihaz iptali
│   └── fuzz-suite/             # Faz 8: proptest/fuzzing hedefleri
├── nodes/
│   ├── common-win/             # Ortak sunucu altyapısı
│   ├── mix-router/             # 3-Hop soğan yönlendirici (RAM-only)
│   ├── mailbox-ram/            # Kör QueueId RAM kutusu (disk sıfır)
│   └── blob-edge/              # 4 MB şifreli medya parçaları
└── apps/
    └── desktop/                # Tauri v2 + SolidJS masaüstü istemcisi
```

## 4. FAZ GEÇİŞ PROTOKOLÜ (KATI KURAL)
- Her seferinde yalnızca 1 faz üzerinde çalış. Bir sonraki faza asla atlama.
- Faz tamamlandığında `.\scripts\verify-all.ps1` betiğini çalıştır (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`).
- Tüm testler %100 yeşil geçmeden `PROGRESS.md` dosyasını `[x]` yapma.
- Her faz sonunda kullanıcıya kısa bir özet (değişen dosyalar, test sonuçları) ver ve sonraki faz için onay iste.

## 5. KOD KALİTESİ, MODÜLERLİK VE TOKEN VERİMLİLİĞİ

### 5.1. Temiz ve Anlaşılır Kod
- **Tek Sorumluluk (SRP):** Her fonksiyon tek bir iş yapar; ideal olarak **40–50 satırı**, her kaynak dosya ise **300–400 satırı** geçmez. Büyüyen dosyaları mantıksal alt modüllere (`mod.rs` / `src/<alt_modul>.rs`) böl.
- **Sığ Girinti:** İç içe `if/match` bloklarını erken dönüş (`return`, `?`, `let-else`) ile düzleştir.
- **Anlamlı İsimlendirme:** Kısaltma veya belirsiz adlar (`data`, `tmp`, `mgr`) yerine niyeti anlatan adlar kullan.
- **Yorum Disiplini:** Kodun *ne* yaptığını tekrarlayan yorum yazma; yalnızca *neden* öyle yapıldığını (özellikle kriptografik/güvenlik kararlarını) tek satırla açıkla.

### 5.2. Müdahale Edilebilir Modüler Mimari
- **Trait Tabanlı Soyutlama:** Donanım, ağ ve depolama sınırlarını (`VaultStore`, `TransportLayer`, `RadioBridge` gibi) `trait` arkasına al; ileride bir modül değiştiğinde diğer crate'lere dokunulmasın.
- **Gevşek Bağlılık:** Crate'ler birbirinin iç yapısına değil, yalnızca `lib.rs` üzerinden dışa açılan temiz `pub` API'ye ve `wire-rkyv` tiplerine bağımlı olur.
- **Sabitler ve Ayarlar:** Sihirli sayılar (*magic numbers*) yasaktır; zaman aşımları, paket boyutları (ör. `SPHINX_PACKET_SIZE = 16_384`) merkezi `config.rs` / `constants.rs` içinde tutulur.

### 5.3. Token ve İletişim Verimliliği
- **Sıfır Gevezelik:** Uzun açıklamalar, tekrarlanan plan özetleri ve gereksiz dosya listeleri yazma.
- **Hedefli Okuma/Düzenleme:** Tüm dosyayı baştan sona yeniden yazmak yerine yalnızca ilgili fonksiyon veya modülü güncelle.
- **Kısa Rapor:** Faz sonu raporunu en fazla **5–8 madde** (oluşturulan/değişen modüller + `verify-all.ps1` sonucu) ile sınırla.
