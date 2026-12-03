# Backup & Phục hồi khóa FIDO2 cho ESP32-S2 (`pico-fido2`)

Thư mục này chứa script sao lưu và phục hồi toàn bộ khóa FIDO2 (master key `keydev`, chứng chỉ thiết bị, sign counter, và tất cả passkey / resident credentials) cho ESP32-S2 — hỗ trợ **cả phục hồi trên cùng mạch** lẫn **chuyển sang mạch ESP32-S2 mới khi mạch cũ hỏng**.

## Cấu trúc thư mục

- `backup_esp32s2.ps1` — Script sao lưu 1 lệnh.
- `restore_esp32s2.ps1` — Script phục hồi 1 lệnh (tự nhận diện cùng board hay board mới).
- `fido_key_tool.py` — Công cụ Python xử lý `esptool`/`espefuse`, giải mã & tái mã hóa `ef_keydev` và cập nhật `silent_tag`.
- `backups\` — Nơi lưu từng bản sao lưu theo dạng `esp32s2_<MAC>_<YYYYMMDD_HHMMSS>\` (đã có `.gitignore` để không lộ khóa lên git).

## Mỗi bản backup chứa gì?

| File | Ý nghĩa |
|---|---|
| `part0.bin` | Ảnh flash đầy đủ 1 MiB (`0x200000`) chứa `ef_keydev`, `ef_certdev`, `ef_counter`, toàn bộ passkeys (`EF_CRED`) |
| `key_bundle.json` hoặc `key_bundle.enc.json` | Chứa `pico_serial`, `otp_key_1` (`BLOCK_KEY2`), và **master key `keydev` đã giải mã & kiểm chứng khớp X.509 cert** (mã hóa AES-256-GCM nếu dùng `-Encrypt`) |
| `efuse_dump.txt` | Bản dump eFuse gốc từ `espefuse` |
| `metadata.json` | Thông tin công khai (thời gian backup, MAC, số passkeys, SHA-256) |

> **Cảnh báo bảo mật:** Thư mục `backups\` chứa khóa bí mật FIDO2. Hãy dùng cờ `-Encrypt` khi backup và sao lưu thêm ra USB rời / nơi an toàn.

---

## 1. Sao lưu (Backup)

Đưa ESP32-S2 vào chế độ nạp (**giữ `BOOT` → bấm `RST` → thả `BOOT`**), sau đó chạy:

```powershell
# Backup nhanh (lưu plaintext trong key-backup\backups\)
powershell -ExecutionPolicy Bypass -File .\key-backup\backup_esp32s2.ps1

# Khuyên dùng: Backup có mã hóa mật khẩu (AES-256-GCM) + gắn nhãn
powershell -ExecutionPolicy Bypass -File .\key-backup\backup_esp32s2.ps1 -Encrypt -Label "main"
```

Kiểm tra tính toàn vẹn của 1 bản backup bất kỳ (offline, không cần cắm board):

```powershell
C:\Users\buitu\.espressif\python_env\idf5.5_py3.12_env\Scripts\python.exe .\key-backup\fido_key_tool.py verify .\key-backup\backups\<ten_thu_muc_backup>
```

---

## 2. Phục hồi (Restore)

### Trường hợp A: Phục hồi lại lên CÙNG board ESP32-S2 cũ

Đưa board vào chế độ nạp (`BOOT` + `RST`), rồi chạy:

```powershell
# Tự động lấy bản backup mới nhất
powershell -ExecutionPolicy Bypass -File .\key-backup\restore_esp32s2.ps1

# Hoặc chỉ định rõ thư mục backup
powershell -ExecutionPolicy Bypass -File .\key-backup\restore_esp32s2.ps1 -BackupDir .\key-backup\backups\esp32s2_84f703e5b47e_...
```

### Trường hợp B: Board cũ hỏng — chuyển sang board ESP32-S2 MỚI

Khi thay sang một board ESP32-S2 mới hoàn toàn (`BLOCK_KEY2` còn trống), đưa board mới vào chế độ nạp (`BOOT` + `RST`) và chạy 1 lệnh duy nhất:

```powershell
powershell -ExecutionPolicy Bypass -File .\key-backup\restore_esp32s2.ps1 -WithFirmware -CloneOtpKey
```

Script sẽ tự động:
1. Nạp firmware `pico-fido2` (`bootloader.bin`, `partition-table.bin`, `pico_fido2.bin`).
2. Nạp `otp_key_1` đã sao lưu vào `BLOCK_KEY2` của chip mới (để cả non-resident lẫn resident credentials đều tương thích 100%).
3. Tái mã hóa `ef_keydev` theo `pico_serial` của chip mới và tự kiểm chứng giải mã ngược khớp 100% với `keydev` gốc.
4. Tăng `ef_counter` thêm `+100` (tránh website báo lỗi `signCount` bị tụt) và nạp phân vùng `part0.bin` đã chuyển đổi.

*(Nếu board ESP32-S2 mới đã từng chạy `pico-fido2` trước đó và đã có sẵn `BLOCK_KEY2`, bỏ cờ `-CloneOtpKey` — script sẽ tự tái mã hóa `ef_keydev` và cập nhật `silent_tag` của các passkey theo `BLOCK_KEY2` của board mới mà không đụng vào eFuse.)*
