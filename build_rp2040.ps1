# =============================================================================
#  Build script for pico-fido2 (Raspberry Pi RP2040 / RP2350)
#
#  Usage:
#    .\build_rp2040.ps1              # build (default board: pico)
#    .\build_rp2040.ps1 -Board pico  # build for a specific board
#    .\build_rp2040.ps1 -Clean        # wipe build dir first
#    .\build_rp2040.ps1 -Flash        # flash + reset the board over USB (BOOTSEL)
#    .\build_rp2040.ps1 -AutoAuth     # accept every auth automatically (no button, no PIN)
#
#  The script also exports the ESP-IDF environment from D:\esp-idf so that
#  `idf.py`, `esptool` and the ESP32 toolchains are available in the session.
# =============================================================================
param(
    [string]$Board = "pico",
    [switch]$Clean,
    [switch]$Flash,
    [switch]$Release,
    [switch]$AutoAuth
)

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------- paths ----
$ProjectDir = "D:\pico-fido2"
$PicoSdkPath = "D:\pico-fido2\pico-sdk"
$EspIdfPath  = "D:\esp-idf"
$ArmToolchain = "D:\arm-toolchain\arm-gnu-toolchain-13.2.Rel1-mingw-w64-i686-arm-none-eabi\bin"
$EspressifTools = "C:\Users\buitu\.espressif\tools"

# ---------------------------------------------- export ESP-IDF environment --
# export.ps1 activates ESP-IDF: it sets IDF_PATH, IDF_PYTHON_ENV_PATH,
# ESP_ROM_ELF_DIR and puts the Espressif toolchains on PATH.
if (Test-Path "$EspIdfPath\export.ps1") {
    Write-Host "==> Exporting ESP-IDF environment from $EspIdfPath" -ForegroundColor Cyan
    & "$EspIdfPath\export.ps1" | Out-Null
    $env:IDF_PATH = $EspIdfPath
} else {
    Write-Warning "ESP-IDF export.ps1 not found at $EspIdfPath - skipping export"
}

# ------------------------------------------- ARM toolchain (RP2040/RP2350) --
if (Test-Path $ArmToolchain) {
    $env:PATH = "$ArmToolchain;$env:PATH"
} else {
    Write-Warning "ARM toolchain not found at $ArmToolchain"
}

# ------------------------------------------------------- cmake / ninja ----
foreach ($tool in @(
        "$EspressifTools\cmake\3.30.2\bin",
        "$EspressifTools\ninja\1.12.1",
        "$EspressifTools\ccache\4.10.2",
        "$EspressifTools\openocd-esp32\v0.12.0-esp32-20250422\bin")) {
    if (Test-Path $tool) { $env:PATH = "$tool;$env:PATH" }
}

$env:PICO_SDK_PATH = $PicoSdkPath

# ------------------------------------------------------------- sanity -----
if (-not (Test-Path $PicoSdkPath)) {
    throw "Pico SDK not found at $PicoSdkPath"
}
if (-not (Get-Command arm-none-eabi-gcc -ErrorAction SilentlyContinue)) {
    throw "arm-none-eabi-gcc not on PATH - check $ArmToolchain"
}

Write-Host "==> arm-none-eabi-gcc: $((Get-Command arm-none-eabi-gcc).Source)" -ForegroundColor DarkGray
Write-Host "==> cmake:            $((Get-Command cmake -ErrorAction SilentlyContinue).Source)" -ForegroundColor DarkGray
Write-Host "==> board:            $Board" -ForegroundColor DarkGray

# -------------------------------------------------------------- build -----
Set-Location $ProjectDir

$buildDir = "build_rp2040"
if ($Clean -and (Test-Path $buildDir)) {
    Write-Host "==> Removing $buildDir" -ForegroundColor Yellow
    Remove-Item -Recurse -Force $buildDir
}

$cmakeArgs = @(
    "-S", $ProjectDir,
    "-B", $buildDir,
    "-G", "Ninja",
    "-DPICO_SDK_PATH=$PicoSdkPath",
    "-DPICO_BOARD=$Board",
    "-DENABLE_EDDSA=1"
)
if ($AutoAuth) {
    $cmakeArgs += "-DAUTO_AUTH=1"
    Write-Host "==> Auto auth: enabled (no button, no PIN)" -ForegroundColor Cyan
}
if ($Release) {
    $cmakeArgs += "-DCMAKE_BUILD_TYPE=MinSizeRel"
} else {
    $cmakeArgs += "-DCMAKE_BUILD_TYPE=Release"
}

Write-Host "==> Configuring..." -ForegroundColor Cyan
& cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed ($LASTEXITCODE)" }

Write-Host "==> Building..." -ForegroundColor Cyan
& cmake --build $buildDir --parallel
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }

$uf2 = Join-Path $buildDir "pico_fido2.uf2"
if (Test-Path $uf2) {
    Write-Host "`n==> BUILD OK" -ForegroundColor Green
    Write-Host "    $uf2"
    Write-Host "    Size: $((Get-Item $uf2).Length) bytes"
} else {
    Write-Warning "pico_fido2.uf2 not found in $buildDir"
}

# -------------------------------------------------------------- flash -----
function Get-RpiRp2Volume {
    $vol = Get-Volume -ErrorAction SilentlyContinue |
           Where-Object { $_.FileSystemLabel -eq 'RPI-RP2' -and $_.DriveLetter } |
           Select-Object -First 1
    if ($vol) { return "$($vol.DriveLetter):\" }
    return $null
}

if ($Flash) {
    Write-Host "`n==> Flashing to $Board (hold BOOTSEL while plugging in)" -ForegroundColor Cyan
    $target = Get-RpiRp2Volume
    if (-not $target) {
        throw "Khong tim thay o RPI-RP2 (BOOTSEL). Hay giu nut BOOTSEL roi cam lai USB."
    }
    Write-Host "    BOOTSEL volume: $target" -ForegroundColor DarkGray
    Copy-Item $uf2 -Destination $target -Force
    Write-Host "==> Flashed. The board will auto-reboot into pico-fido2." -ForegroundColor Green
    Start-Sleep -Seconds 4
    Write-Host "`n==> Thiet bi USB sau khi flash:" -ForegroundColor Cyan
    Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -match 'VID_1D50' } |
        Select-Object Status, Class, FriendlyName |
        Format-Table -AutoSize
}
