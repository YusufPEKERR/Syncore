export type NavModule = "all" | "direct" | "groups" | "lora" | "notes";

export type PrivacyMode = "standard-3hop" | "max-anon" | "offline-mesh";

export type CallMode = "voice" | "video" | "screen";

export interface ChannelPreview {
  id: string;
  title: string;
  subtitle: string;
  module: Exclude<NavModule, "all">;
  unreadCount: number;
  verifiedPq: boolean;
}

export interface CallStatus {
  active: boolean;
  channel_id: string;
  mode: string;
  sframe_epoch: number;
  relay_only_ice: boolean;
  verified_sframe_bytes: number;
}

export interface AppStatus {
  app_name: string;
  version: string;
  phase: string;
  sphinx_packet_size: number;
  ram_only_nodes: boolean;
  vault_state: string;
  mls_epoch: number;
  privacy_mode: string;
  active_call: CallStatus | null;
}

export interface UnlockReport {
  unlocked: boolean;
  slot: string;
  panic_destroyed: boolean;
}

export interface UiMessage {
  id: string;
  channel_id: string;
  sender_id: string;
  body: string;
  timestamp_ms: number;
}

export interface EncryptedMessageResult {
  message: UiMessage;
  mls_epoch: number;
  ciphertext_bytes: number;
}

export interface FileTransferResult {
  filename: string;
  chunk_count: number;
  total_bytes: number;
  exif_stripped: boolean;
  file_blake3_prefix: string;
}

export interface UpdateCheckResult {
  accepted: boolean;
  version_name: string;
  detail: string;
}
