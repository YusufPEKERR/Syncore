import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const downloadsDir = process.argv[2] ?? "downloads";
const version = (process.argv[3] ?? "0.1.0").replace(/^v/, "");

const ARTIFACT_META = {
  [`Syncore-${version}-x64-setup.exe`]: {
    key: "windows_x64_setup",
    format: "nsis-setup",
    arch: "x86_64-pc-windows-msvc",
  },
  [`Syncore-${version}-x64-enterprise.msi`]: {
    key: "windows_x64_msi",
    format: "msi",
    arch: "x86_64-pc-windows-msvc",
  },
  [`Syncore-${version}-universal.pkg`]: {
    key: "macos_universal_pkg",
    format: "pkg",
    arch: "universal-apple-darwin",
  },
  [`Syncore-${version}-arm64-v8a.apk`]: {
    key: "android_arm64_apk",
    format: "apk",
    arch: "aarch64-linux-android",
  },
  [`Syncore-${version}-ios-arm64.ipa`]: {
    key: "ios_arm64_ipa",
    format: "ipa",
    arch: "aarch64-apple-ios",
  },
};

const files = readdirSync(downloadsDir)
  .filter((name) => /\.(exe|msi|pkg|apk|ipa)$/i.test(name))
  .sort();

const shaLines = [
  `# Syncore v${version} — Resmi Sürüm SHA-256 Özet Listesi`,
  "# İmza Politikası: 2/3 Ed25519 + ML-DSA-65 TUF Kuorumu",
  "",
];

const artifacts = {};

for (const filename of files) {
  const fullPath = join(downloadsDir, filename);
  const bytes = readFileSync(fullPath);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const sizeBytes = statSync(fullPath).size;

  shaLines.push(`${sha256}  ${filename}`);

  const meta = ARTIFACT_META[filename] ?? {
    key: filename.replace(/[^a-z0-9]+/gi, "_").toLowerCase(),
    format: filename.split(".").pop() ?? "binary",
    arch: "unknown",
  };

  artifacts[meta.key] = {
    filename,
    format: meta.format,
    arch: meta.arch,
    size_bytes: sizeBytes,
    status: "available",
    sha256,
  };
}

writeFileSync(join(downloadsDir, "SHA256SUMS.txt"), `${shaLines.join("\n")}\n`, "utf8");

const manifest = {
  schema: "syncore-tuf-release/v1",
  version,
  channel: "stable",
  published_at: new Date().toISOString(),
  signature_policy: {
    quorum: "2-of-3",
    algorithms: ["Ed25519", "ML-DSA-65"],
  },
  artifacts,
};

writeFileSync(
  join(downloadsDir, `syncore-${version}.tuf.json`),
  `${JSON.stringify(manifest, null, 2)}\n`,
  "utf8"
);

console.log(`Generated SHA256SUMS.txt and syncore-${version}.tuf.json for ${files.length} artifacts.`);
