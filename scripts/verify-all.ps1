$ErrorActionPreference = "Stop"

Write-Host "=== [1/3] Cargo Format Kontrolu ===" -ForegroundColor Cyan
cargo fmt --all -- --check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== [2/3] Cargo Clippy (Sifir Uyari) ===" -ForegroundColor Cyan
cargo clippy --workspace --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== [3/3] Cargo Workspace Testleri ===" -ForegroundColor Cyan
cargo test --workspace
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== TUM FAZ KAPILARI %100 YESIL GECTI ===" -ForegroundColor Green
