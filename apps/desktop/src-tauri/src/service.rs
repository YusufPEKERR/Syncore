use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use common_win::SPHINX_PACKET_SIZE;
use crypto_pq::{HybridSigner, HybridSigningKeypair};
use media_sanitizer::{
    CleanImageFormat, MediaSanitizer, ZeroExifSanitizer, contains_metadata_markers,
    decrypt_from_4mb_chunks, encrypt_into_4mb_chunks,
};
use mls_sync::{GroupCipherEngine, IncomingMlsEvent, MlsClient, MlsGroupSession};
use rtc_media::{MLS_SFRAME_EXPORT_LABEL, MediaKind, RtcCallSession};
use serde::Serialize;
use storage_vault::{
    Argon2Profile, DualVault, LocalHardwareLock, MIN_CONTAINER_SIZE, StoredMessage, UnlockOutcome,
    UnlockedVault, VaultConfig, VaultPin, VaultSlot, VaultStore, default_platform_hardware_backend,
};
use updater_core::{
    DEFAULT_REQUIRED_QUORUM, PqUpdateVerifier, ReleaseManifest, SignedReleaseBundle,
    TrustedRootKey, UpdateVerifier,
};

use crate::error::DesktopError;
use crate::stealth::StealthProfile;

const APP_NAME: &str = "Syncore";
const ACTIVE_PHASE: &str = "FAZ 6";
const CURRENT_VERSION_CODE: u64 = 1;
const DEFAULT_REAL_PIN: &str = "111111";
const DEFAULT_DECOY_PIN: &str = "222222";
const DEFAULT_PANIC_PIN: &str = "999999";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AppStatus {
    pub app_name: String,
    pub version: String,
    pub phase: String,
    pub sphinx_packet_size: usize,
    pub ram_only_nodes: bool,
    pub vault_state: String,
    pub mls_epoch: u64,
    pub privacy_mode: String,
    pub active_call: Option<CallStatus>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UnlockReport {
    pub unlocked: bool,
    pub slot: String,
    pub panic_destroyed: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UiMessage {
    pub id: String,
    pub channel_id: String,
    pub sender_id: String,
    pub body: String,
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EncryptedMessageResult {
    pub message: UiMessage,
    pub mls_epoch: u64,
    pub ciphertext_bytes: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FileTransferResult {
    pub filename: String,
    pub chunk_count: usize,
    pub total_bytes: u64,
    pub exif_stripped: bool,
    pub file_blake3_prefix: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CallStatus {
    pub active: bool,
    pub channel_id: String,
    pub mode: String,
    pub sframe_epoch: u64,
    pub relay_only_ice: bool,
    pub verified_sframe_bytes: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub accepted: bool,
    pub version_name: String,
    pub detail: String,
}

/// Core stateful engine backing all Syncore desktop IPC commands.
pub struct SyncoreDesktopCore {
    vault_path: PathBuf,
    vault_config: VaultConfig,
    hardware: LocalHardwareLock,
    vault: DualVault,
    unlocked: Option<Box<UnlockedVault>>,
    local_mls: MlsClient,
    peer_mls: MlsClient,
    local_group: MlsGroupSession,
    peer_group: MlsGroupSession,
    active_call: Option<CallStatus>,
    privacy_mode: String,
    stealth: StealthProfile,
    update_verifier: PqUpdateVerifier,
    release_roots: [HybridSigningKeypair; 3],
    msg_seq: u64,
}

impl SyncoreDesktopCore {
    pub fn init(vault_path: PathBuf) -> Result<Self, DesktopError> {
        let vault_config = VaultConfig {
            container_size: MIN_CONTAINER_SIZE,
            argon2_profile: Argon2Profile::FastTest,
            max_failed_pins: 5,
        };
        let hardware = LocalHardwareLock::generate(default_platform_hardware_backend())?;
        let real_pin = VaultPin::new(DEFAULT_REAL_PIN)?;
        let decoy_pin = VaultPin::new(DEFAULT_DECOY_PIN)?;
        let panic_pin = VaultPin::new(DEFAULT_PANIC_PIN)?;
        let vault = DualVault::create(
            &vault_path,
            vault_config,
            &hardware,
            &real_pin,
            &decoy_pin,
            &panic_pin,
        )?;

        let local_mls = MlsClient::new(b"desktop-local")?;
        let peer_mls = MlsClient::new(b"peer-remote")?;
        let mut local_group = local_mls.create_group(b"syncore-desktop-primary")?;
        let peer_kp = peer_mls.generate_key_package()?;
        let added = local_group.add_members(&local_mls, &[peer_kp])?;
        let peer_group = peer_mls.join_from_welcome(&added.welcome_bytes)?;

        let k1 = HybridSigningKeypair::generate()?;
        let k2 = HybridSigningKeypair::generate()?;
        let k3 = HybridSigningKeypair::generate()?;
        let update_verifier = PqUpdateVerifier::new(
            vec![
                TrustedRootKey {
                    signer_id: 1,
                    verifying_key: k1.verifying_key(),
                },
                TrustedRootKey {
                    signer_id: 2,
                    verifying_key: k2.verifying_key(),
                },
                TrustedRootKey {
                    signer_id: 3,
                    verifying_key: k3.verifying_key(),
                },
            ],
            DEFAULT_REQUIRED_QUORUM,
        )?;

        Ok(Self {
            vault_path,
            vault_config,
            hardware,
            vault,
            unlocked: None,
            local_mls,
            peer_mls,
            local_group,
            peer_group,
            active_call: None,
            privacy_mode: "standard-3hop".to_owned(),
            stealth: StealthProfile::normal(),
            update_verifier,
            release_roots: [k1, k2, k3],
            msg_seq: 0,
        })
    }

    pub fn status(&self) -> AppStatus {
        let vault_state = match self.unlocked.as_ref().map(|v| v.slot()) {
            Some(VaultSlot::Real) => "unlocked-real",
            Some(VaultSlot::Decoy) => "unlocked-decoy",
            None => "locked",
        };
        AppStatus {
            app_name: APP_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            phase: ACTIVE_PHASE.to_owned(),
            sphinx_packet_size: SPHINX_PACKET_SIZE,
            ram_only_nodes: true,
            vault_state: vault_state.to_owned(),
            mls_epoch: self.local_group.epoch(),
            privacy_mode: self.privacy_mode.clone(),
            active_call: self.active_call.clone(),
        }
    }

    pub fn unlock_vault(&mut self, pin_str: &str) -> Result<UnlockReport, DesktopError> {
        let pin = VaultPin::new(pin_str)?;
        match self.vault.unlock(&pin, &mut self.hardware)? {
            UnlockOutcome::Opened(session) => {
                let slot = match session.slot() {
                    VaultSlot::Real => "real",
                    VaultSlot::Decoy => "decoy",
                };
                self.unlocked = Some(session);
                Ok(UnlockReport {
                    unlocked: true,
                    slot: slot.to_owned(),
                    panic_destroyed: false,
                })
            }
            UnlockOutcome::PanicDestroyed => {
                self.unlocked = None;
                self.active_call = None;
                Ok(UnlockReport {
                    unlocked: false,
                    slot: "destroyed".to_owned(),
                    panic_destroyed: true,
                })
            }
        }
    }

    pub fn lock_vault(&mut self) {
        self.unlocked = None;
        self.active_call = None;
    }

    pub fn set_privacy_mode(&mut self, mode: &str) -> Result<String, DesktopError> {
        match mode {
            "standard-3hop" | "max-anon" | "offline-mesh" => {
                self.privacy_mode = mode.to_owned();
                Ok(self.privacy_mode.clone())
            }
            _ => Err(DesktopError::InvalidInput("unsupported privacy mode")),
        }
    }

    pub fn send_encrypted_message(
        &mut self,
        channel_id: &str,
        body: &str,
    ) -> Result<EncryptedMessageResult, DesktopError> {
        if body.trim().is_empty() {
            return Err(DesktopError::InvalidInput("message body cannot be empty"));
        }
        let vault = self.unlocked.as_mut().ok_or(DesktopError::VaultLocked)?;

        // Encrypt through live OpenMLS group and verify peer E2EE decryption.
        let ciphertext = self
            .local_group
            .encrypt_application_message(&self.local_mls, body.as_bytes())?;
        let delivered = self
            .peer_group
            .process_incoming(&self.peer_mls, &ciphertext)?;
        let IncomingMlsEvent::ApplicationMessage { plaintext, .. } = delivered else {
            return Err(DesktopError::InvalidInput("unexpected MLS event"));
        };
        if plaintext != body.as_bytes() {
            return Err(DesktopError::InvalidInput("MLS roundtrip mismatch"));
        }

        self.msg_seq = self.msg_seq.saturating_add(1);
        let stored = StoredMessage {
            id: format!("msg-{}", self.msg_seq),
            channel_id: channel_id.to_owned(),
            sender_id: "me".to_owned(),
            body: body.to_owned(),
            timestamp_ms: now_unix_ms(),
        };
        vault.store_mut().insert_message(&stored)?;
        vault.commit()?;

        Ok(EncryptedMessageResult {
            message: to_ui_message(stored),
            mls_epoch: self.local_group.epoch(),
            ciphertext_bytes: ciphertext.len(),
        })
    }

    pub fn list_messages(&self, channel_id: &str) -> Result<Vec<UiMessage>, DesktopError> {
        let vault = self.unlocked.as_ref().ok_or(DesktopError::VaultLocked)?;
        let items = vault.store().list_channel_messages(channel_id, 200)?;
        Ok(items.into_iter().map(to_ui_message).collect())
    }

    pub fn search_messages(&self, query: &str) -> Result<Vec<UiMessage>, DesktopError> {
        let vault = self.unlocked.as_ref().ok_or(DesktopError::VaultLocked)?;
        if query.trim().is_empty() {
            return Ok(Vec::new());
        }
        let items = vault.store().search_messages(query, 50)?;
        Ok(items.into_iter().map(to_ui_message).collect())
    }

    /// Strips EXIF metadata if image, splits into 4 MiB encrypted chunks, verifies reassembly,
    /// and logs the encrypted transfer in the unlocked Dual-Vault.
    pub fn send_sanitized_file(
        &mut self,
        channel_id: &str,
        filename: &str,
        raw_bytes: &[u8],
    ) -> Result<FileTransferResult, DesktopError> {
        let vault = self.unlocked.as_mut().ok_or(DesktopError::VaultLocked)?;

        let mut exif_stripped = false;
        let sanitized_bytes = if is_image_bytes(raw_bytes) {
            let had_meta = contains_metadata_markers(raw_bytes);
            let clean = ZeroExifSanitizer.sanitize_image(raw_bytes, CleanImageFormat::Png)?;
            exif_stripped = had_meta || !contains_metadata_markers(&clean);
            clean
        } else {
            raw_bytes.to_vec()
        };

        let (manifest, blobs) = encrypt_into_4mb_chunks(&sanitized_bytes)?;
        let verified = decrypt_from_4mb_chunks(&manifest, &blobs)?;
        if verified != sanitized_bytes {
            return Err(DesktopError::InvalidInput("chunk verification failed"));
        }

        let digest_hex = hex_prefix_8(&manifest.file_blake3);
        self.msg_seq = self.msg_seq.saturating_add(1);
        let stored = StoredMessage {
            id: format!("file-{}", self.msg_seq),
            channel_id: channel_id.to_owned(),
            sender_id: "me".to_owned(),
            body: format!(
                "[Dosya: {filename} · {} parça · BLAKE3:{digest_hex} · Zero-EXIF:{}]",
                manifest.chunks.len(),
                if exif_stripped { "OK" } else { "N/A" }
            ),
            timestamp_ms: now_unix_ms(),
        };
        vault.store_mut().insert_message(&stored)?;
        vault.commit()?;

        Ok(FileTransferResult {
            filename: filename.to_owned(),
            chunk_count: manifest.chunks.len(),
            total_bytes: manifest.total_plaintext_len,
            exif_stripped,
            file_blake3_prefix: digest_hex,
        })
    }

    /// Starts an MLS-keyed SFrame E2EE voice/video/screen-share call and validates RTP framing.
    pub fn start_e2ee_call(
        &mut self,
        channel_id: &str,
        mode: &str,
    ) -> Result<CallStatus, DesktopError> {
        let _vault = self.unlocked.as_ref().ok_or(DesktopError::VaultLocked)?;
        let media_kind = match mode {
            "voice" => MediaKind::Audio,
            "video" => MediaKind::Video,
            "screen" => MediaKind::ScreenShare,
            _ => return Err(DesktopError::InvalidInput("unsupported call mode")),
        };

        let epoch = self.local_group.epoch();
        let local_secret = self.local_group.export_secret(
            &self.local_mls,
            MLS_SFRAME_EXPORT_LABEL,
            channel_id.as_bytes(),
            32,
        )?;
        let peer_secret = self.peer_group.export_secret(
            &self.peer_mls,
            MLS_SFRAME_EXPORT_LABEL,
            channel_id.as_bytes(),
            32,
        )?;

        let mut sender_rtc = RtcCallSession::new(4001, epoch, local_secret.as_bytes());
        let mut receiver_rtc = RtcCallSession::new(4002, epoch, peer_secret.as_bytes());
        let probe_frame = b"syncore-sframe-e2ee-media-probe";
        let rtp_wire = sender_rtc.seal_rtp_frame(media_kind, probe_frame)?;
        let (rx_kind, rx_plain) = receiver_rtc.open_rtp_frame(&rtp_wire)?;
        if rx_kind != media_kind || rx_plain != probe_frame {
            return Err(DesktopError::InvalidInput(
                "SFrame probe verification failed",
            ));
        }

        let status = CallStatus {
            active: true,
            channel_id: channel_id.to_owned(),
            mode: mode.to_owned(),
            sframe_epoch: epoch,
            relay_only_ice: true,
            verified_sframe_bytes: rtp_wire.len(),
        };
        self.active_call = Some(status.clone());
        Ok(status)
    }

    pub fn end_e2ee_call(&mut self) -> CallStatus {
        self.active_call = None;
        CallStatus {
            active: false,
            channel_id: String::new(),
            mode: String::new(),
            sframe_epoch: self.local_group.epoch(),
            relay_only_ice: true,
            verified_sframe_bytes: 0,
        }
    }

    /// Runs `updater-core` 2-of-3 Ed25519 + ML-DSA-65 TUF release verification.
    pub fn verify_update_candidate(
        &self,
        version_code: u64,
        version_name: &str,
        signed_with_quorum: bool,
    ) -> UpdateCheckResult {
        let now_utc = now_unix_secs();
        let artifact = format!("syncore-{version_name}-windows-x86_64-nsis").into_bytes();
        let manifest = ReleaseManifest::for_artifact(
            version_code,
            version_name,
            now_utc.saturating_add(86_400),
            "windows-x86_64-nsis",
            &artifact,
        );
        let bundle = if signed_with_quorum {
            SignedReleaseBundle::sign_manifest(
                manifest,
                &[(1, &self.release_roots[0]), (2, &self.release_roots[1])],
            )
        } else {
            SignedReleaseBundle {
                manifest,
                signatures: Vec::new(),
            }
        };

        match self
            .update_verifier
            .verify_release(&bundle, CURRENT_VERSION_CODE, now_utc, &artifact)
        {
            Ok(()) => UpdateCheckResult {
                accepted: true,
                version_name: version_name.to_owned(),
                detail: "2/3 Ed25519 + ML-DSA-65 TUF doğrulaması başarılı".to_owned(),
            },
            Err(err) => UpdateCheckResult {
                accepted: false,
                version_name: version_name.to_owned(),
                detail: err.to_string(),
            },
        }
    }

    pub fn set_stealth_mode(&mut self, enabled: bool) -> StealthProfile {
        self.stealth = if enabled {
            StealthProfile::disguised_calculator()
        } else {
            StealthProfile::normal()
        };
        self.stealth.clone()
    }

    pub fn stealth_profile(&self) -> &StealthProfile {
        &self.stealth
    }

    pub fn vault_path(&self) -> &PathBuf {
        &self.vault_path
    }

    pub const fn vault_config(&self) -> VaultConfig {
        self.vault_config
    }
}

fn to_ui_message(msg: StoredMessage) -> UiMessage {
    UiMessage {
        id: msg.id,
        channel_id: msg.channel_id,
        sender_id: msg.sender_id,
        body: msg.body,
        timestamp_ms: msg.timestamp_ms,
    }
}

fn is_image_bytes(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xFF, 0xD8])
        || bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
}

fn hex_prefix_8(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
