# =============================================================================
#  Auto-watcher: waits for an ESP32-S2 to appear in download mode, then flashes
#  pico-fido2 automatically.
#
#  Usage:
#    .\watch_flash_esp32s2.ps1          # watch + flash, auto-detect port
#    .\watch_flash_esp32s2.ps1 -Timeout 300
#
#  How it works:
#    1. Polls Windows for an Espressif USB device (VID_303A) exposing a COM port.
#    2. As soon as one shows up, it runs esptool write_flash.
#    3. To get the board into download mode without pressing BOOT, the script
#       asks esptool to try a USB reset first; if that fails it keeps waiting.
#
#  NOTE: To enter download mode automatically the board must expose its
#  USB Serial/JTAG interface (ESP32-S2 native USB). If your board only shows
#  up after holding BOOT, just hold BOOT and plug it in - the script will
#  pick it up from there.
# =============================================================================
param(
    [int]$Timeout = 300,
    [string]$Port = ""
)

$ErrorActionPreference = "Continue"

$ProjectDir = "D:\pico-fido2"
$EspIdfPath = "D:\esp-idf"

Write-Host "==> Exporting ESP-IDF environment..." -ForegroundColor Cyan
& "$EspIdfPath\export.ps1" | Out-Null
$env:IDF_PATH = $EspIdfPath

Write-Host "==> Watching for an ESP32 (VID_303A) serial port..." -ForegroundColor Cyan
Write-Host "    (plug the board in; hold BOOT if it does not appear automatically)"

$deadline = (Get-Date).AddSeconds($Timeout)
$found = $Port

while ((Get-Date) -lt $deadline) {
    if (-not $found) {
        $dev = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
               Where-Object { $_.InstanceId -like "USB\VID_303A*" -and $_.Class -eq "Ports" }
        if ($dev) {
            $found = ($dev.FriendlyName -replace '^.*\((COM\d+)\).*$', '$1')
            Write-Host "`n==> Found $found" -ForegroundColor Green
        }
    } else {
        break
    }
    Start-Sleep -Milliseconds 700
}

if (-not $found) {
    Write-Host "`n==> No ESP32 serial port found within $Timeout s." -ForegroundColor Yellow
    exit 1
}

# Give Windows a moment to finish enumerating the port
Start-Sleep -Seconds 2

Write-Host "`n==> Flashing pico-fido2 to $found" -ForegroundColor Cyan
& python.exe -m esptool --chip esp32s2 --port $found -b 460800 `
    write_flash -z --flash_mode dio --flash_freq 40m --flash_size 4MB `
    0x1000 "$ProjectDir\build\bootloader\bootloader.bin" `
    0x10000 "$ProjectDir\build\pico_fido2.bin" `
    0x8000 "$ProjectDir\build\partition_table\partition-table.bin"

if ($LASTEXITCODE -eq 0) {
    Write-Host "`n==> FLASH OK - the board will reboot into pico-fido2" -ForegroundColor Green
    Start-Sleep -Seconds 3
    Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -like "USB\VID_303A*" -or $_.InstanceId -like "USB\VID_1D50*" } |
        Select-Object Status, Class, FriendlyName, InstanceId |
        Format-Table -AutoSize | Out-String -Width 160 | Write-Host
} else {
    Write-Host "`n==> FLASH FAILED (exit $LASTEXITCODE)" -ForegroundColor Red
    exit $LASTEXITCODE
}
