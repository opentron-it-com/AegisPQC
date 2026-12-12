$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($env:JVMAI_SIGN_CERT_THUMBPRINT)) {
  throw 'Set JVMAI_SIGN_CERT_THUMBPRINT to an installed code-signing certificate thumbprint.'
}
$certificate = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My |
  Where-Object { $_.Thumbprint -eq $env:JVMAI_SIGN_CERT_THUMBPRINT -and $_.HasPrivateKey } |
  Select-Object -First 1
if (-not $certificate) { throw 'The requested signing certificate with a private key was not found.' }

npm run build
cargo test --manifest-path rust-core/Cargo.toml
npm run tauri -- build --bundles msi,nsis

$artifacts = Get-ChildItem 'desktop-app\target\release\bundle' -Recurse -File |
  Where-Object { $_.Extension -in '.msi', '.exe' }
if (-not $artifacts) { throw 'No MSI/NSIS installer artifacts were generated.' }

foreach ($artifact in $artifacts) {
  & signtool.exe sign /sha1 $certificate.Thumbprint /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 $artifact.FullName
  if ($LASTEXITCODE -ne 0) { throw "Signing failed: $($artifact.FullName)" }
  & signtool.exe verify /pa /all $artifact.FullName
  if ($LASTEXITCODE -ne 0) { throw "Signature verification failed: $($artifact.FullName)" }
}

Write-Output "Signed and verified $($artifacts.Count) installer artifact(s)."
