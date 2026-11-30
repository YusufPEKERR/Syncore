use serde::Serialize;

/// Disguised application identity for Stealth Mode (camouflaged icon, title, and notifications).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StealthProfile {
    pub enabled: bool,
    pub window_title: String,
    pub tray_icon_alias: String,
    pub masked_notification_title: String,
    pub masked_notification_body: String,
}

impl StealthProfile {
    pub fn normal() -> Self {
        Self {
            enabled: false,
            window_title: "Syncore".to_owned(),
            tray_icon_alias: "syncore-emerald".to_owned(),
            masked_notification_title: "Syncore".to_owned(),
            masked_notification_body: "Yeni şifreli mesaj".to_owned(),
        }
    }

    pub fn disguised_calculator() -> Self {
        Self {
            enabled: true,
            window_title: "Hesap Makinesi".to_owned(),
            tray_icon_alias: "calc-minimal".to_owned(),
            masked_notification_title: "Sistem Bakımı".to_owned(),
            masked_notification_body: "Arka plan eşitleme tamamlandı.".to_owned(),
        }
    }
}
