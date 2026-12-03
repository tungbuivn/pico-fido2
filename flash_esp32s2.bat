@echo off
REM Flash pico-fido2 to ESP32-S2 (method 2: bootloader + app + partition table)
set IDF_PATH=D:\esp-idf
call "D:\esp-idf\export.ps1" >nul 2>&1
cd /d D:\pico-fido2
set PORT=%1
if "%PORT%"=="" set PORT=COM7
python.exe -m esptool --chip esp32s2 --port %PORT% -b 460800 write_flash -z --flash_mode dio --flash_freq 40m --flash_size 4MB 0x1000 "build\bootloader\bootloader.bin" 0x10000 "build\pico_fido2.bin" 0x8000 "build\partition_table\partition-table.bin"
