use mls_sync::{MlsClient, MlsError, SelfMlsSync};
use thiserror::Error;

/// Consecutive QUIC/UDP blocks before radar classifies network as actively censored.
pub const CENSORSHIP_QUIC_FAILURE_THRESHOLD: u32 = 3;

/// Active DPI probe detections that immediately trigger Reality / Offline escalation.
pub const CENSORSHIP_PROBE_THRESHOLD: u32 = 1;

#[derive(Debug, Error)]
pub enum OpsecError {
    #[error("MLS device revocation failed: {0}")]
    Mls(#[from] MlsError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformCapabilities {
    pub os_name: &'static str,
    pub supports_usb_uart_lora: bool,
    pub supports_ble_lora: bool,
    pub supports_camera_airgap_qr: bool,
}

impl PlatformCapabilities {
    pub const fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            Self {
                os_name: "windows",
                supports_usb_uart_lora: true,
                supports_ble_lora: true,
                supports_camera_airgap_qr: true,
            }
        }
        #[cfg(target_os = "android")]
        {
            Self {
                os_name: "android",
                supports_usb_uart_lora: false,
                supports_ble_lora: true,
                supports_camera_airgap_qr: true,
            }
        }
        #[cfg(target_os = "ios")]
        {
            Self {
                os_name: "ios",
                supports_usb_uart_lora: false,
                supports_ble_lora: true,
                supports_camera_airgap_qr: true,
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "android", target_os = "ios")))]
        {
            Self {
                os_name: "unix",
                supports_usb_uart_lora: true,
                supports_ble_lora: true,
                supports_camera_airgap_qr: false,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CensorshipLevel {
    Clear,
    SuspectedThrottling,
    ActiveCensorship,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecommendedTransport {
    Quic3HopMixnet,
    DpiCloakRealityTcp443,
    OfflineLoraAndAirgapQr,
}

/// Live censorship detector ingesting QUIC/DPI telemetry to escalate transports automatically.
#[derive(Debug, Default)]
pub struct OpsecRadar {
    quic_udp_failures: u32,
    tcp_rst_injections: u32,
    dpi_probe_alerts: u32,
    reality_blocked: bool,
}

impl OpsecRadar {
    pub const fn new() -> Self {
        Self {
            quic_udp_failures: 0,
            tcp_rst_injections: 0,
            dpi_probe_alerts: 0,
            reality_blocked: false,
        }
    }

    pub fn record_quic_failure(&mut self) {
        self.quic_udp_failures = self.quic_udp_failures.saturating_add(1);
    }

    pub fn record_quic_success(&mut self) {
        self.quic_udp_failures = 0;
        self.reality_blocked = false;
    }

    pub fn record_tcp_rst_injection(&mut self) {
        self.tcp_rst_injections = self.tcp_rst_injections.saturating_add(1);
    }

    pub fn record_dpi_active_probe(&mut self) {
        self.dpi_probe_alerts = self.dpi_probe_alerts.saturating_add(1);
    }

    pub fn record_reality_blocked(&mut self) {
        self.reality_blocked = true;
    }

    pub fn threat_level(&self) -> CensorshipLevel {
        if self.reality_blocked
            || self.quic_udp_failures >= CENSORSHIP_QUIC_FAILURE_THRESHOLD
            || self.dpi_probe_alerts >= CENSORSHIP_PROBE_THRESHOLD
        {
            return CensorshipLevel::ActiveCensorship;
        }
        if self.quic_udp_failures > 0 || self.tcp_rst_injections > 0 {
            return CensorshipLevel::SuspectedThrottling;
        }
        CensorshipLevel::Clear
    }

    pub fn recommended_transport(&self) -> RecommendedTransport {
        if self.reality_blocked {
            return RecommendedTransport::OfflineLoraAndAirgapQr;
        }
        if self.threat_level() == CensorshipLevel::ActiveCensorship {
            return RecommendedTransport::DpiCloakRealityTcp443;
        }
        RecommendedTransport::Quic3HopMixnet
    }
}

/// Receipt proving a lost/stolen device was cryptographically removed via Self-MLS Commit.
#[derive(Debug, Clone)]
pub struct DeviceRevocationReceipt {
    pub revoked_device_id: Vec<u8>,
    pub new_epoch: u64,
    pub remaining_devices: usize,
    pub commit_bytes: Vec<u8>,
}

/// One-click lost-device revocation (`Remove + Commit`) on the user's accountless Self-MLS group.
pub fn revoke_lost_device(
    self_sync: &mut SelfMlsSync,
    acting_device: &MlsClient,
    lost_device_id: &[u8],
) -> Result<DeviceRevocationReceipt, OpsecError> {
    let commit_bytes = self_sync.revoke_device(acting_device, lost_device_id)?;
    Ok(DeviceRevocationReceipt {
        revoked_device_id: lost_device_id.to_vec(),
        new_epoch: self_sync.epoch(),
        remaining_devices: self_sync.device_count(),
        commit_bytes,
    })
}

#[cfg(test)]
mod tests {
    use mls_sync::SelfSyncEvent;

    use super::*;

    #[test]
    fn radar_detects_censorship_and_escalates_transport() {
        let mut radar = OpsecRadar::new();
        assert_eq!(radar.threat_level(), CensorshipLevel::Clear);
        assert_eq!(
            radar.recommended_transport(),
            RecommendedTransport::Quic3HopMixnet
        );

        radar.record_quic_failure();
        assert_eq!(radar.threat_level(), CensorshipLevel::SuspectedThrottling);

        radar.record_quic_failure();
        radar.record_quic_failure();
        assert_eq!(radar.threat_level(), CensorshipLevel::ActiveCensorship);
        assert_eq!(
            radar.recommended_transport(),
            RecommendedTransport::DpiCloakRealityTcp443
        );

        // Total internet blackout escalates automatically to LoRa + Air-Gapped QR.
        radar.record_reality_blocked();
        assert_eq!(
            radar.recommended_transport(),
            RecommendedTransport::OfflineLoraAndAirgapQr
        );
    }

    #[test]
    fn one_click_self_mls_device_revocation_ejects_lost_device() {
        let desktop = MlsClient::new(b"desktop-primary").unwrap();
        let stolen_phone = MlsClient::new(b"phone-stolen").unwrap();
        let tablet = MlsClient::new(b"tablet-safe").unwrap();

        let mut desktop_sync = SelfMlsSync::create(&desktop, b"opsec-self").unwrap();
        let phone_add = desktop_sync
            .link_device(&desktop, stolen_phone.generate_key_package().unwrap())
            .unwrap();
        let mut phone_sync =
            SelfMlsSync::join_device(&stolen_phone, &phone_add.welcome_bytes).unwrap();

        let tablet_add = desktop_sync
            .link_device(&desktop, tablet.generate_key_package().unwrap())
            .unwrap();
        let mut tablet_sync = SelfMlsSync::join_device(&tablet, &tablet_add.welcome_bytes).unwrap();
        let _ = phone_sync
            .process_wire(&stolen_phone, &tablet_add.commit_bytes)
            .unwrap();

        // One-click revocation removes stolen phone and advances epoch for Desktop + Tablet.
        let receipt = revoke_lost_device(&mut desktop_sync, &desktop, b"phone-stolen").unwrap();
        assert_eq!(receipt.remaining_devices, 2);
        assert!(receipt.new_epoch >= 3);
        let _ = tablet_sync
            .process_wire(&tablet, &receipt.commit_bytes)
            .unwrap();

        let post_ev = SelfSyncEvent::NoteSync {
            note_id: "n-sec".into(),
            title: "Rotated Keys".into(),
            content: "Stolen phone cannot read this".into(),
        };
        let wire = desktop_sync.encrypt_event(&desktop, &post_ev).unwrap();
        assert_eq!(
            tablet_sync.process_wire(&tablet, &wire).unwrap(),
            Some(post_ev)
        );
        assert!(phone_sync.process_wire(&stolen_phone, &wire).is_err());
    }
}
