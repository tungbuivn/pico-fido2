param(
    [string]$BackupDir = "",
    [string]$Port = "",
    [int]$Baud = 460800,
    [string]$Password = "",
    [switch]$CloneOtpKey,
    [switch]$WithFirmware,
    [int]$BumpCounter = 100,
    [string]$IdfDir = "D:\esp-idf",
    [int]$TimeoutSeconds = 120
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$ToolPy = Join-Path $ScriptDir "fido_key_tool.py"
$BackupsDir = Join-Path $ScriptDir "backups"

function Resolve-EspPython {
    $candidates = @(
        (Join-Path $env:USERPROFILE ".espressif\python_env\idf5.5_py3.12_env\Scripts\python.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    $exportPs1 = Join-Path $IdfDir "export.ps1"
    if (Test-Path $exportPs1) {
        . $exportPs1 | Out-Null
        return (Get-Command python -ErrorAction Stop).Source
    }
    throw "Khong tim thay Python cua ESP-IDF. Hay kiem tra $IdfDir."
}

function Wait-Esp32S2Port([int]$TimeoutSec) {
    Write-Host "==> Dang cho ESP32-S2 o che do nap (VID_303A)..." -ForegroundColor Cyan
    Write-Host "    Giu nut BOOT -> bam RST -> tha BOOT (khong can rut USB)." -ForegroundColor Yellow
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $dev = Get-PnpDevice -Class Ports -Status OK -ErrorAction SilentlyContinue |
               Where-Object { $_.InstanceId -match 'VID_303A' } |
               Select-Object -First 1
        if ($dev -and $dev.FriendlyName -match '\((COM\d+)\)') {
            return $Matches[1]
        }
        Start-Sleep -Milliseconds 300
    }
    throw "Het thoi gian cho ($TimeoutSec s) nhung khong thay cong COM cua ESP32-S2 (VID_303A)."
}

if (-not $BackupDir) {
    $latest = Get-ChildItem -Path $BackupsDir -Directory -ErrorAction SilentlyContinue |
              Sort-Object LastWriteTime -Descending |
              Select-Object -First 1
    if (-not $latest) {
        throw "Khong tim thay ban backup nao trong $BackupsDir."
    }
    $BackupDir = $latest.FullName
    Write-Host "==> Tu dong chon ban backup moi nhat: $BackupDir" -ForegroundColor Cyan
}
elseif (-not (Test-Path $BackupDir)) {
    $alt = Join-Path $BackupsDir $BackupDir
    if (Test-Path $alt) {
        $BackupDir = $alt
    }
    else {
        throw "Khong tim thay thu muc backup: $BackupDir"
    }
}

$py = Resolve-EspPython
if (-not $Port) {
    $Port = Wait-Esp32S2Port -TimeoutSec $TimeoutSeconds
}
Write-Host "==> Phat hien ESP32-S2 tai $Port" -ForegroundColor Green

if ($WithFirmware) {
    $bootBin = Join-Path $RepoRoot "build\bootloader\bootloader.bin"
    $partBin = Join-Path $RepoRoot "build\partition_table\partition-table.bin"
    $appBin  = Join-Path $RepoRoot "build\pico_fido2.bin"
    foreach ($f in @($bootBin, $partBin, $appBin)) {
        if (-not (Test-Path $f)) {
            throw "Thieu file firmware: $f. Hay build truoc bang build_esp32.ps1 -Target esp32s2 -AutoAuth"
        }
    }
    Write-Host "==> Dang nap firmware pico-fido2 (bootloader + partition-table + app)..." -ForegroundColor Cyan
    & $py -m esptool --chip esp32s2 -p $Port -b $Baud `
        --before default_reset --after no_reset write_flash `
        --flash_mode dio --flash_size 4MB --flash_freq 40m `
        0x1000 $bootBin 0x8000 $partBin 0x10000 $appBin
    if ($LASTEXITCODE -ne 0) {
        throw "Nap firmware that bai (exit code $LASTEXITCODE)."
    }
}

$pyArgs = @($ToolPy, "restore", $BackupDir, "-p", $Port, "-b", $Baud, "--bump-counter", $BumpCounter)
if ($Password)    { $pyArgs += @("--password", $Password) }
if ($CloneOtpKey) { $pyArgs += @("--clone-otp-key") }

& $py @pyArgs
if ($LASTEXITCODE -ne 0) {
    throw "Restore that bai (exit code $LASTEXITCODE)."
}

Start-Sleep -Seconds 2
Write-Host ""
Write-Host "==> Thiet bi USB FIDO2 sau khi phuc hoi:" -ForegroundColor Cyan
Get-PnpDevice -Status OK -ErrorAction SilentlyContinue |
    Where-Object { $_.InstanceId -match 'VID_1D50' } |
    Select-Object Status, Class, FriendlyName |
    Format-Table -AutoSize
