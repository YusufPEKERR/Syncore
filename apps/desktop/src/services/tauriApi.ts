import { invoke } from "@tauri-apps/api/core";
import type {
  AppStatus,
  CallMode,
  CallStatus,
  EncryptedMessageResult,
  FileTransferResult,
  PrivacyMode,
  UiMessage,
  UnlockReport,
  UpdateCheckResult,
} from "../types/layout";

export async function getAppStatus(): Promise<AppStatus> {
  return invoke<AppStatus>("get_app_status");
}

export async function unlockVault(pin: string): Promise<UnlockReport> {
  return invoke<UnlockReport>("unlock_vault", { pin });
}

export async function lockVault(): Promise<void> {
  return invoke<void>("lock_vault");
}

export async function setPrivacyMode(mode: PrivacyMode): Promise<string> {
  return invoke<string>("set_privacy_mode", { mode });
}

export async function sendEncryptedMessage(
  channelId: string,
  body: string
): Promise<EncryptedMessageResult> {
  return invoke<EncryptedMessageResult>("send_encrypted_message", {
    channelId,
    body,
  });
}

export async function listMessages(channelId: string): Promise<UiMessage[]> {
  return invoke<UiMessage[]>("list_messages", { channelId });
}

export async function searchMessages(query: string): Promise<UiMessage[]> {
  return invoke<UiMessage[]>("search_messages", { query });
}

export async function sendSanitizedFile(
  channelId: string,
  filename: string,
  rawBytes: number[]
): Promise<FileTransferResult> {
  return invoke<FileTransferResult>("send_sanitized_file", {
    channelId,
    filename,
    rawBytes,
  });
}

export async function startE2eeCall(
  channelId: string,
  mode: CallMode
): Promise<CallStatus> {
  return invoke<CallStatus>("start_e2ee_call", { channelId, mode });
}

export async function endE2eeCall(): Promise<CallStatus> {
  return invoke<CallStatus>("end_e2ee_call");
}

export async function verifyUpdateCandidate(
  versionCode: number,
  versionName: string,
  signedWithQuorum: boolean
): Promise<UpdateCheckResult> {
  return invoke<UpdateCheckResult>("verify_update_candidate", {
    versionCode,
    versionName,
    signedWithQuorum,
  });
}
