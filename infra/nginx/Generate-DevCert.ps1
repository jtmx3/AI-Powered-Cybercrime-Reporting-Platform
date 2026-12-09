# ==============================================================================
# WATHIQ / ACCP — Generate Self-Signed TLS 1.3 Certificate for Nginx WAF (Windows)
# ==============================================================================
$ErrorActionPreference = "Stop"

$certDir = Join-Path $PSScriptRoot "certs"
New-Item -ItemType Directory -Path $certDir -Force | Out-Null

$crtPath = Join-Path $certDir "wathiq.crt"
$keyPath = Join-Path $certDir "wathiq.key"

if (Get-Command openssl -ErrorAction SilentlyContinue) {
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 `
        -keyout $keyPath `
        -out $crtPath `
        -subj "/CN=localhost/O=WATHIQ Cybercrime Platform/C=JO" `
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
} else {
    # Fallback via Docker alpine/openssl when local openssl is not installed on Windows
    docker run --rm -v "${certDir}:/certs" alpine/openssl req -x509 -nodes -days 365 -newkey rsa:2048 `
        -keyout /certs/wathiq.key `
        -out /certs/wathiq.crt `
        -subj "/CN=localhost/O=WATHIQ Cybercrime Platform/C=JO" `
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
}

Write-Host "✓ تم توليد شهادة TLS 1.3 في: $certDir" -ForegroundColor Green
