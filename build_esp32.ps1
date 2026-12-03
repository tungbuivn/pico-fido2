# =============================================================================
#  Build script for pico-fido2 on ESP32 (ESP32-S2 / ESP32-S3 / ESP32-C6)
#
#  Usage:
#    .\build_esp32.ps1 -Target esp32s3     # build (default target: esp32s3)
#    .\build_esp32.ps1 -Target esp32c6 -Clean
#
#  NOTE: ESP32-C6 has NO USB-OTG peripheral (only USB Serial/JTAG), so USB
#        device mode (TinyUSB) - required for FIDO2 HID + CCID - is not
#        available on that chip. Use esp32s3 / esp32s2 for a working FIDO2.
# =============================================================================
param(
    [ValidateSet("esp32s3", "esp32s2", "esp32c6")]
    [string]$Target = "esp32s3",
    [switch]$Clean,
    [switch]$AutoAuth
)

$ErrorActionPreference = "Stop"

$ProjectDir  = "D:\pico-fido2"
$EspIdfPath  = "D:\esp-idf"
$EspressifTools = "C:\Users\buitu\.espressif\tools"

# ---------------------------------------------- export ESP-IDF environment --
# export.ps1 sets IDF_PATH, IDF_PYTHON_ENV_PATH, ESP_ROM_ELF_DIR and puts the
# Espressif toolchains + cmake/ninja on PATH.
if (Test-Path "$EspIdfPath\export.ps1") {
    Write-Host "==> Exporting ESP-IDF environment from $EspIdfPath" -ForegroundColor Cyan
    & "$EspIdfPath\export.ps1" | Out-Null
    $env:IDF_PATH = $EspIdfPath
} else {
    Write-Warning "ESP-IDF export.ps1 not found at $EspIdfPath"
}

# The export script resolves the toolchain for the *default* target, so make
# sure the requested target's toolchain is on PATH as well.
$toolchain = switch ($Target) {
    "esp32c6" { "$EspressifTools\riscv32-esp-elf\esp-14.2.0_20241119\riscv32-esp-elf\bin" }
    default   { "$EspressifTools\xtensa-esp-elf\esp-14.2.0_20241119\xtensa-esp-elf\bin" }
}
if (Test-Path $toolchain) { $env:PATH = "$toolchain;$env:PATH" }

$env:IDF_TARGET = $Target

Write-Host "==> Target: $Target" -ForegroundColor Cyan
Write-Host "==> IDF_PATH: $env:IDF_PATH" -ForegroundColor DarkGray

# ------------------------------------------------------------- build -----
Set-Location $ProjectDir

if ($Clean -and (Test-Path build)) {
    Write-Host "==> Removing build directory" -ForegroundColor Yellow
    Remove-Item -Recurse -Force build
}

$defaults = switch ($Target) {
    "esp32c6" { "sdkconfig.defaults.esp32c6" }
    "esp32s2" { "sdkconfig.defaults.esp32s2" }
    default   { "sdkconfig.defaults.esp32s3" }
}
Copy-Item $defaults sdkconfig -Force

# AUTO_AUTH: accept every authentication automatically (no button, no PIN).
$cmakeExtra = @()
if ($AutoAuth) {
    Write-Host "==> Auto auth enabled (no button press, no PIN)" -ForegroundColor Yellow
    $cmakeExtra += "-DAUTO_AUTH=1"
}

python.exe "$env:IDF_PATH\tools\idf.py" @cmakeExtra build
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }

$bin = Join-Path $ProjectDir "build\pico_fido2.bin"
if (Test-Path $bin) {
    Write-Host "`n==> BUILD OK" -ForegroundColor Green
    Write-Host "    $bin ($((Get-Item $bin).Length) bytes)"
    Write-Host "    Flash with:  idf.py -p <PORT> flash"
} else {
    Write-Warning "pico_fido2.bin not found in build directory"
}
