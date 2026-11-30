$ErrorActionPreference = "Stop"

Write-Host "=== [1/4] Saf Rust / Sifir OpenSSL Bagimlilik Kilidi ===" -ForegroundColor Cyan
$lockContent = Get-Content -Path "Cargo.lock" -Raw
foreach ($banned in @('name = "openssl-sys"', 'name = "openssl"', 'name = "libssl-sys"')) {
    if ($lockContent -match [regex]::Escape($banned)) {
        Write-Error "YASAKLI BAGIMLILIK TESPIT EDILDI: $banned"
        exit 1
    }
}
Write-Host "OK: Cargo.lock icinde sifir OpenSSL / libssl bagimliligi." -ForegroundColor Green

Write-Host "=== [2/4] cargo-deny (Lisans, Kaynak, Yasakli Crate, RUSTSEC) ===" -ForegroundColor Cyan
if (Get-Command cargo-deny -ErrorAction SilentlyContinue) {
    cargo deny check advisories bans licenses sources
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "BILGI: cargo-deny kurulu degil (cargo install --locked cargo-deny ile eklenebilir)." -ForegroundColor Yellow
}

Write-Host "=== [3/4] cargo-audit (RUSTSEC Guvenlik Acigi Taramasi) ===" -ForegroundColor Cyan
if (Get-Command cargo-audit -ErrorAction SilentlyContinue) {
    cargo audit --deny warnings
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "BILGI: cargo-audit kurulu degil (cargo install --locked cargo-audit ile eklenebilir)." -ForegroundColor Yellow
}

Write-Host "=== [4/4] SBOM Uretimi (CycloneDX) ===" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path "target" | Out-Null
if (Get-Command cargo-cyclonedx -ErrorAction SilentlyContinue) {
    cargo cyclonedx --format json --override-filename syncore-sbom
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    # Fallback: deterministic CycloneDX 1.5 JSON SBOM directly from cargo metadata
    $metaJson = cargo metadata --format-version 1 --locked | ConvertFrom-Json
    $components = @()
    foreach ($pkg in $metaJson.packages) {
        $components += [ordered]@{
            type    = "library"
            name    = $pkg.name
            version = $pkg.version
            license = $pkg.license
        }
    }
    $sbom = [ordered]@{
        bomFormat   = "CycloneDX"
        specVersion = "1.5"
        version     = 1
        metadata    = [ordered]@{
            component = [ordered]@{
                type    = "application"
                name    = "syncore-protocol"
                version = "0.1.0"
            }
        }
        components  = $components
    }
    $sbom | ConvertTo-Json -Depth 5 | Set-Content -Path "target\syncore-sbom.cdx.json" -Encoding UTF8
    Write-Host "OK: CycloneDX 1.5 SBOM olusturuldu -> target\syncore-sbom.cdx.json ($($components.Count) bilesen)" -ForegroundColor Green
}

Write-Host "=== SUPPLY CHAIN DENETIMI BASARIYLA TAMAMLANDI ===" -ForegroundColor Green
