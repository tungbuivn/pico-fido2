#!/usr/bin/env python3
"""
ESP32-S2 pico-fido2 Key Backup & Restore Tool

Supports:
  1. Full backup of ESP32-S2 FIDO2 state:
     - Raw 1MB flash partition `part0` (0x200000..0x300000) containing
       ef_keydev, ef_certdev, ef_counter, resident passkeys (EF_CRED), etc.
     - Chip eFuse identity: EFUSE_BLK1 (pico_serial) + BLOCK_KEY2 (otp_key_1).
     - Offline decryption & cryptographic verification of the 32-byte master
       key (`keydev`) against the device X.509 certificate (`ef_certdev`).
     - Optional AES-256-GCM + PBKDF2-SHA256 password encryption of the backup.
  2. Restore to the SAME ESP32-S2 board (100% bit-for-bit restore).
  3. Restore / migration to a REPLACEMENT ESP32-S2 board if the original dies:
     - Automatically re-encrypts `ef_keydev` for the new board's
       `(pico_serial, otp_key_1)` and updates resident credential silent tags.
     - Optional `--clone-otp-key` burns the original `otp_key_1` onto a
       brand-new ESP32-S2 whose `BLOCK_KEY2` is still blank.
     - Optional `--bump-counter N` advances the global sign counter to prevent
       signCount rollback warnings on websites.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Partition layout from pico-keys-sdk/config/esp32/partitions.csv
PART0_OFFSET = 0x200000
PART0_SIZE = 0x100000  # 1 MiB

# Flash filesystem layout from pico-keys-sdk/src/fs/flash.c (32-bit ESP32)
FLASH_SECTOR_SIZE = 4096
FLASH_DATA_HEADER_SIZE = 8       # sizeof(uintptr_t) + sizeof(uint32_t)
FLASH_PERMANENT_REGION = 4 * FLASH_SECTOR_SIZE
END_FLASH = PART0_SIZE
END_ROM_POOL = END_FLASH - FLASH_DATA_HEADER_SIZE - 4          # 0xFFFF4
START_ROM_POOL = END_ROM_POOL - FLASH_PERMANENT_REGION         # 0xFBFF4
END_DATA_POOL = START_ROM_POOL - FLASH_DATA_HEADER_SIZE        # 0xFBFEC
START_DATA_POOL = 0

# Known pico-fido2 File IDs (pico-fido/src/fido/files.h)
EF_COUNTER = 0xC000
EF_KEY_DEV = 0xCC00
EF_KEY_DEV_ENC = 0xCC01
EF_EE_DEV = 0xCE00
EF_EE_DEV_EA = 0xCE01
EF_CRED_BASE = 0xCF00
EF_CRED_END = 0xCFFF
EF_PIN = 0x1080
EF_AUTHTOKEN = 0xC003
EF_PAUTHTOKEN = 0xC004

CRED_PROTO_22_S = b"\xf1\xd0\x02\x02"
CRED_RESIDENT_LEN = 42
CRED_SILENT_TAG_LEN = 16

PBKDF2_ITERATIONS = 310_000


# ---------------------------------------------------------------------------
# Crypto helpers matching pico-keys-sdk/src/crypto_utils.c & fido.c
# ---------------------------------------------------------------------------

def derive_kbase(pico_serial: bytes, otp_key_1: Optional[bytes]) -> bytes:
    """Match derive_kbase() in pico-keys-sdk/src/crypto_utils.c."""
    if len(pico_serial) != 8:
        raise ValueError(f"pico_serial must be 8 bytes, got {len(pico_serial)}")
    pico_serial_hash = hashlib.sha256(pico_serial).digest()
    # NOTE: C code passes length 12 for "DEVICE/ROOT" (includes NUL terminator!)
    info = b"DEVICE/ROOT\x00"
    if otp_key_1 is not None:
        if len(otp_key_1) != 32:
            raise ValueError(f"otp_key_1 must be 32 bytes, got {len(otp_key_1)}")
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=pico_serial_hash,
            info=info,
        )
        return hkdf.derive(otp_key_1)
    else:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"NO-OTP",
            info=info,
        )
        return hkdf.derive(pico_serial_hash)


def decrypt_keydev_f1(ef_keydev_payload: bytes, pico_serial: bytes, otp_key_1: bytes) -> bytes:
    """Decrypt format-0x01 ef_keydev (33 bytes) -> 32-byte raw P-256 private scalar."""
    if len(ef_keydev_payload) != 33 or ef_keydev_payload[0] != 0x01:
        raise ValueError(
            f"Unsupported ef_keydev format: len={len(ef_keydev_payload)}, "
            f"prefix=0x{ef_keydev_payload[0]:02x} (expected 33 bytes starting with 0x01)"
        )
    kbase = derive_kbase(pico_serial, otp_key_1)
    iv = hashlib.sha256(pico_serial).digest()[:16]
    cipher = Cipher(algorithms.AES(kbase), modes.CBC(iv))
    dec = cipher.decryptor()
    return dec.update(ef_keydev_payload[1:33]) + dec.finalize()


def encrypt_keydev_f1(keydev: bytes, pico_serial: bytes, otp_key_1: bytes) -> bytes:
    """Encrypt 32-byte raw keydev -> 33-byte format-0x01 ef_keydev payload."""
    if len(keydev) != 32:
        raise ValueError(f"keydev must be 32 bytes, got {len(keydev)}")
    kbase = derive_kbase(pico_serial, otp_key_1)
    iv = hashlib.sha256(pico_serial).digest()[:16]
    cipher = Cipher(algorithms.AES(kbase), modes.CBC(iv))
    enc = cipher.encryptor()
    return b"\x01" + enc.update(keydev) + enc.finalize()


def verify_keydev_against_cert(keydev: bytes, cert_der: bytes) -> Tuple[bool, str]:
    """Verify decrypted 32-byte keydev matches public key in ef_certdev (X.509 DER)."""
    priv_int = int.from_bytes(keydev, "big")
    priv = ec.derive_private_key(priv_int, ec.SECP256R1())
    pub_nums = priv.public_key().public_numbers()

    cert = x509.load_der_x509_certificate(cert_der)
    cert_pub = cert.public_key()
    if not isinstance(cert_pub, ec.EllipticCurvePublicKey):
        return False, "ef_certdev public key is not EC"
    cert_nums = cert_pub.public_numbers()
    ok = (pub_nums.x == cert_nums.x) and (pub_nums.y == cert_nums.y)
    return ok, f"subject={cert.subject.rfc4514_string()}"


def compute_silent_tag(cred_id: bytes, rp_id_hash: bytes, otp_key_1: bytes) -> bytes:
    """Match credential_silent_tag() in pico-fido/src/fido/credential.c."""
    h = hashlib.sha256(otp_key_1 + rp_id_hash).digest()
    mac = hmac.new(h, cred_id[:-CRED_SILENT_TAG_LEN], hashlib.sha256).digest()
    return mac[:CRED_SILENT_TAG_LEN]


# ---------------------------------------------------------------------------
# part0.bin filesystem parser & in-place patcher
# ---------------------------------------------------------------------------

class FlashFileEntry:
    def __init__(self, pool: str, addr: int, next_addr: int, prev_addr: int, fid: int, length: int, payload_offset: int, payload: bytes):
        self.pool = pool
        self.addr = addr
        self.next_addr = next_addr
        self.prev_addr = prev_addr
        self.fid = fid
        self.length = length
        self.payload_offset = payload_offset
        self.payload = payload


def parse_part0(part0: bytes) -> Dict[int, FlashFileEntry]:
    """Walk the linked lists in part0.bin and return active {fid: FlashFileEntry}."""
    if len(part0) != PART0_SIZE:
        raise ValueError(f"part0.bin must be {PART0_SIZE} bytes, got {len(part0)}")

    files: Dict[int, FlashFileEntry] = {}

    def walk_pool(pool_name: str, head_addr: int, min_addr: int, max_addr: int) -> None:
        visited = set()
        curr = struct.unpack_from("<I", part0, head_addr)[0]
        while curr not in (0, 0xFFFFFFFF):
            if curr in visited or curr < min_addr or curr + 12 > max_addr:
                break
            visited.add(curr)
            next_addr, prev_addr, fid, length = struct.unpack_from("<IIHH", part0, curr)
            payload_offset = curr + 12
            if payload_offset + length > PART0_SIZE:
                break
            payload = part0[payload_offset : payload_offset + length]
            if length > 0 and fid not in (0, 0xFFFF):
                files[fid] = FlashFileEntry(
                    pool=pool_name,
                    addr=curr,
                    next_addr=next_addr,
                    prev_addr=prev_addr,
                    fid=fid,
                    length=length,
                    payload_offset=payload_offset,
                    payload=payload,
                )
            curr = next_addr

    walk_pool("data", END_DATA_POOL, START_DATA_POOL, END_DATA_POOL)
    walk_pool("rom", END_ROM_POOL, START_ROM_POOL, END_ROM_POOL)
    return files


def migrate_part0_for_target(
    part0: bytes,
    keydev: bytes,
    target_serial: bytes,
    target_otp_key_1: bytes,
    bump_counter: int = 0,
) -> Tuple[bytes, Dict[str, int]]:
    """
    Patch part0.bin in-place for a target ESP32-S2 board:
      - Re-encrypt EF_KEY_DEV (0xCC00) with target (pico_serial, otp_key_1)
      - Recompute silent_tag for every EF_CRED (0xCF00..0xCFFF) with target otp_key_1
      - Optionally bump EF_COUNTER (0xC000)
    """
    buf = bytearray(part0)
    entries = parse_part0(part0)
    stats = {"creds_updated": 0, "counter_old": 0, "counter_new": 0}

    if EF_KEY_DEV not in entries:
        raise RuntimeError("EF_KEY_DEV (0xCC00) not found in part0.bin")

    kd_entry = entries[EF_KEY_DEV]
    if kd_entry.length != 33:
        raise RuntimeError(f"EF_KEY_DEV length is {kd_entry.length}, expected 33 (format 0x01)")

    new_ef_keydev = encrypt_keydev_f1(keydev, target_serial, target_otp_key_1)
    buf[kd_entry.payload_offset : kd_entry.payload_offset + 33] = new_ef_keydev

    for fid, entry in entries.items():
        if EF_CRED_BASE <= fid <= EF_CRED_END:
            # Payload: [rp_id_hash (32B)] [cred_idr (42B)] [cred_id (...)]
            if entry.length > 32 + CRED_RESIDENT_LEN + CRED_SILENT_TAG_LEN + 4:
                rp_id_hash = entry.payload[:32]
                cred_id_offset = 32 + CRED_RESIDENT_LEN
                cred_id = entry.payload[cred_id_offset:]
                if cred_id[:4] == CRED_PROTO_22_S:
                    new_tag = compute_silent_tag(cred_id, rp_id_hash, target_otp_key_1)
                    tag_abs_offset = entry.payload_offset + entry.length - CRED_SILENT_TAG_LEN
                    buf[tag_abs_offset : tag_abs_offset + CRED_SILENT_TAG_LEN] = new_tag
                    stats["creds_updated"] += 1

    if EF_COUNTER in entries and entries[EF_COUNTER].length == 4:
        ctr_entry = entries[EF_COUNTER]
        old_ctr = struct.unpack_from("<I", buf, ctr_entry.payload_offset)[0]
        new_ctr = old_ctr + max(0, bump_counter)
        stats["counter_old"] = old_ctr
        stats["counter_new"] = new_ctr
        if new_ctr != old_ctr:
            struct.pack_into("<I", buf, ctr_entry.payload_offset, new_ctr)

    return bytes(buf), stats


# ---------------------------------------------------------------------------
# Single-session esptool / espefuse helpers (never closes/reopens COM port!)
# ---------------------------------------------------------------------------

def open_esp32s2_session(port: str):
    """Connect ONCE to ESP32-S2 ROM bootloader at 115200 baud."""
    import esptool.cmds

    last_err = None
    for mode in ("no_reset", "default_reset"):
        try:
            esp = esptool.cmds.detect_chip(
                port=port,
                baud=115200,
                connect_mode=mode,
                connect_attempts=4,
            )
            if esp.CHIP_NAME != "ESP32-S2":
                esp._port.close()
                raise RuntimeError(f"Expected ESP32-S2, detected {esp.CHIP_NAME}")
            return esp
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"Could not connect to ESP32-S2 on {port}: {last_err}")


def read_efuse_info_from_esp(esp) -> Dict[str, object]:
    """Read ESP32-S2 BLOCK1 (pico_serial) and BLOCK_KEY2 (otp_key_1) on an open ROM handle."""
    import espefuse

    efuses, _ops = espefuse.get_efuses(esp, do_not_confirm=True)
    blocks: Dict[str, bytes] = {}
    dump_lines: List[str] = []

    for block in efuses.blocks:
        bs = block.get_bitstring()
        bs.pos = 0
        words = bs.readlist(f"{bs.len // 32}*uint:32")[::-1]
        raw = b"".join(struct.pack("<I", w) for w in words)
        alias_str = " ".join(block.alias)
        dump_lines.append(
            f"{block.name:<15} ({alias_str:<16}) [{block.id:<2}] dump: "
            + " ".join(f"{w:08x}" for w in words)
        )
        blocks[block.name] = raw
        blocks[f"BLOCK{block.id}"] = raw
        for a in block.alias:
            blocks[a] = raw

    blk1 = blocks.get("BLOCK1") or blocks.get("MAC_SPI_8M_0")
    if not blk1 or len(blk1) < 8:
        raise RuntimeError("Could not read BLOCK1 from ESP32-S2 eFuse")
    pico_serial = blk1[:8]

    blk_key2 = blocks.get("BLOCK_KEY2") or blocks.get("BLOCK6")
    if not blk_key2 or len(blk_key2) < 32:
        raise RuntimeError("Could not read BLOCK_KEY2 (BLOCK6) from ESP32-S2 eFuse")
    otp_key_1 = blk_key2[:32]

    mac_bytes = blk1[:6][::-1]
    mac_str = ":".join(f"{b:02x}" for b in mac_bytes)

    return {
        "chip": "esp32s2",
        "mac": mac_str,
        "pico_serial_hex": pico_serial.hex(),
        "pico_serial_usb": pico_serial.hex().upper(),
        "otp_key_1_hex": otp_key_1.hex(),
        "otp_key_1_blank": otp_key_1 == b"\x00" * 32,
        "raw_dump": "\n".join(dump_lines) + "\n",
    }


def burn_otp_key_on_esp(esp, otp_key_1: bytes) -> None:
    """Burn 32-byte otp_key_1 into BLOCK_KEY2 (USER purpose) on an open ROM handle."""
    import espefuse

    efuses, ops = espefuse.get_efuses(esp, do_not_confirm=True)
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tf:
        tf.write(otp_key_1)
        key_file = tf.name
    try:
        burn_args = argparse.Namespace(
            block=["BLOCK_KEY2"],
            keyfile=[open(key_file, "rb")],
            keypurpose=["USER"],
            no_write_protect=False,
            no_read_protect=True,
            show_sensitive_info=False,
            force_write_always=False,
        )
        try:
            ops.burn_key(esp, efuses, burn_args)
        finally:
            for f in burn_args.keyfile:
                f.close()
    finally:
        try:
            os.remove(key_file)
        except OSError:
            pass


def upgrade_to_stub(esp, baud: int = 460800):
    import esptool

    stub = esp.run_stub()
    if baud and baud != 115200:
        stub.change_baud(baud)
    stub.flash_set_parameters(esptool.flash_size_bytes("4MB"))
    return stub


def read_part0_on_stub(stub) -> bytes:
    last_pct = [-1]

    def _progress(read_bytes: int, total_bytes: int) -> None:
        pct = int(read_bytes * 100 / total_bytes)
        if pct >= last_pct[0] + 10 or pct == 100:
            last_pct[0] = pct
            print(f"    Reading part0: {pct}% ({read_bytes}/{total_bytes} bytes)", flush=True)

    return stub.read_flash(PART0_OFFSET, PART0_SIZE, progress_fn=_progress)


def write_flash_on_stub(
    stub,
    part0_bytes: bytes,
    extra_images: Optional[List[Tuple[int, Path]]] = None,
) -> None:
    import io
    import esptool.cmds

    opened_files = []
    addr_filename = []
    try:
        if extra_images:
            for off, path in extra_images:
                fh = open(path, "rb")
                opened_files.append(fh)
                addr_filename.append((off, fh))
        part0_io = io.BytesIO(part0_bytes)
        part0_io.name = "part0.bin"
        addr_filename.append((PART0_OFFSET, part0_io))

        write_args = argparse.Namespace(
            addr_filename=addr_filename,
            compress=True,
            no_compress=False,
            no_stub=False,
            force=False,
            encrypt=False,
            encrypt_files=None,
            erase_all=False,
            flash_mode="dio",
            flash_size="4MB",
            flash_freq="40m",
            ignore_flash_encryption_efuse_setting=False,
        )
        esptool.cmds.write_flash(stub, write_args)
    finally:
        for fh in opened_files:
            fh.close()


# ---------------------------------------------------------------------------
# Password encryption for key_bundle.enc (AES-256-GCM + PBKDF2-SHA256)
# ---------------------------------------------------------------------------

def encrypt_json_payload(data: dict, password: str) -> dict:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(password.encode("utf-8"))
    plaintext = json.dumps(data, indent=2).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, plaintext, b"pico-fido2-esp32s2-backup-v1")
    return {
        "format": "pico-fido2-esp32s2-backup-enc-v1",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }


def decrypt_json_payload(enc_doc: dict, password: str) -> dict:
    salt = base64.b64decode(enc_doc["salt_b64"])
    nonce = base64.b64decode(enc_doc["nonce_b64"])
    ct = base64.b64decode(enc_doc["ciphertext_b64"])
    iterations = int(enc_doc.get("iterations", PBKDF2_ITERATIONS))
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    key = kdf.derive(password.encode("utf-8"))
    pt = AESGCM(key).decrypt(nonce, ct, b"pico-fido2-esp32s2-backup-v1")
    return json.loads(pt.decode("utf-8"))


def load_backup_bundle(backup_dir: Path, password: Optional[str]) -> Tuple[dict, bytes]:
    enc_path = backup_dir / "key_bundle.enc.json"
    plain_path = backup_dir / "key_bundle.json"
    part0_path = backup_dir / "part0.bin"

    if not part0_path.is_file():
        raise FileNotFoundError(f"Missing part0.bin in {backup_dir}")
    part0 = part0_path.read_bytes()

    if enc_path.is_file():
        if password is None:
            password = getpass.getpass("Nhap mat khau giai ma backup: ")
        enc_doc = json.loads(enc_path.read_text(encoding="utf-8"))
        bundle = decrypt_json_payload(enc_doc, password)
    elif plain_path.is_file():
        bundle = json.loads(plain_path.read_text(encoding="utf-8"))
    else:
        raise FileNotFoundError(f"Missing key_bundle.json / key_bundle.enc.json in {backup_dir}")

    expected_sha = bundle.get("part0_sha256")
    actual_sha = hashlib.sha256(part0).hexdigest()
    if expected_sha and expected_sha != actual_sha:
        raise RuntimeError(
            f"part0.bin checksum mismatch! expected={expected_sha}, actual={actual_sha}"
        )
    return bundle, part0


# ---------------------------------------------------------------------------
# CLI subcommands
# ---------------------------------------------------------------------------

def cmd_backup(args: argparse.Namespace) -> int:
    print(f"==> [1/4] Connecting & reading ESP32-S2 eFuse identity from {args.port} ...")
    esp = open_esp32s2_session(args.port)
    stub = None
    try:
        efuse = read_efuse_info_from_esp(esp)
        pico_serial = bytes.fromhex(efuse["pico_serial_hex"])
        otp_key_1 = bytes.fromhex(efuse["otp_key_1_hex"])
        print(f"    Chip MAC        : {efuse['mac']}")
        print(f"    USB Serial      : {efuse['pico_serial_usb']}")
        print(f"    BLOCK_KEY2 blank: {efuse['otp_key_1_blank']}")

        mac_tag = efuse["mac"].replace(":", "")
        ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        label = f"_{args.label}" if args.label else ""
        out_root = Path(args.out_dir).resolve()
        backup_dir = out_root / f"esp32s2_{mac_tag}_{ts}{label}"
        backup_dir.mkdir(parents=True, exist_ok=True)

        part0_path = backup_dir / "part0.bin"
        print(f"==> [2/4] Dumping flash partition part0 (1 MiB @ 0x200000) to {part0_path} ...")
        stub = upgrade_to_stub(esp, args.baud)
        part0 = read_part0_on_stub(stub)
        part0_path.write_bytes(part0)
        part0_sha256 = hashlib.sha256(part0).hexdigest()
        try:
            stub.hard_reset()
        except Exception:
            pass
    finally:
        try:
            (stub or esp)._port.close()
        except Exception:
            pass

    print("==> [3/4] Parsing part0.bin & cryptographically verifying master keydev ...")
    entries = parse_part0(part0)
    fids = sorted(entries.keys())
    cred_fids = [f for f in fids if EF_CRED_BASE <= f <= EF_CRED_END]

    counter = 0
    if EF_COUNTER in entries and entries[EF_COUNTER].length == 4:
        counter = struct.unpack("<I", entries[EF_COUNTER].payload)[0]

    keydev_hex: Optional[str] = None
    cert_verified = False
    cert_info = "no ef_certdev"

    if EF_KEY_DEV in entries:
        ef_kd = entries[EF_KEY_DEV].payload
        try:
            keydev = decrypt_keydev_f1(ef_kd, pico_serial, otp_key_1)
            keydev_hex = keydev.hex()
            if EF_EE_DEV in entries:
                cert_verified, cert_info = verify_keydev_against_cert(keydev, entries[EF_EE_DEV].payload)
        except Exception as exc:
            print(f"    [WARN] Could not decrypt ef_keydev offline: {exc}")
    else:
        print("    [WARN] EF_KEY_DEV (0xCC00) not found in part0.bin (device not initialized yet?)")

    print(f"    Files in part0       : {len(entries)} ({', '.join(f'0x{f:04X}' for f in fids)})")
    print(f"    Resident credentials : {len(cred_fids)}")
    print(f"    Global sign counter  : {counter}")
    print(f"    Master keydev valid  : {cert_verified} ({cert_info})")

    if EF_KEY_DEV in entries and not cert_verified:
        print("    [WARN] keydev verification against ef_certdev failed! Check eFuse/flash state.")

    bundle = {
        "format": "pico-fido2-esp32s2-backup-v1",
        "created_at": dt.datetime.now().isoformat(timespec="seconds"),
        "chip": efuse["chip"],
        "mac": efuse["mac"],
        "pico_serial_hex": efuse["pico_serial_hex"],
        "pico_serial_usb": efuse["pico_serial_usb"],
        "otp_key_1_hex": efuse["otp_key_1_hex"],
        "otp_key_1_blank": efuse["otp_key_1_blank"],
        "keydev_hex": keydev_hex,
        "keydev_verified": cert_verified,
        "cert_info": cert_info,
        "counter": counter,
        "resident_credential_count": len(cred_fids),
        "resident_credential_fids": [f"0x{f:04X}" for f in cred_fids],
        "file_count": len(entries),
        "part0_size": len(part0),
        "part0_sha256": part0_sha256,
    }

    (backup_dir / "efuse_dump.txt").write_text(efuse["raw_dump"], encoding="utf-8")

    # Public non-secret metadata for easy listing
    meta = {
        k: bundle[k]
        for k in (
            "format", "created_at", "chip", "mac", "pico_serial_usb",
            "keydev_verified", "counter", "resident_credential_count",
            "file_count", "part0_sha256",
        )
    }

    password = args.password
    if args.encrypt and password is None:
        p1 = getpass.getpass("Nhap mat khau de ma hoa key_bundle (de trong = khong ma hoa): ")
        if p1:
            p2 = getpass.getpass("Nhap lai mat khau: ")
            if p1 != p2:
                raise RuntimeError("Mat khau khong khop!")
            password = p1

    if password:
        enc_doc = encrypt_json_payload(bundle, password)
        (backup_dir / "key_bundle.enc.json").write_text(json.dumps(enc_doc, indent=2), encoding="utf-8")
        meta["encrypted"] = True
        print("==> [4/4] Saved ENCRYPTED key_bundle.enc.json (AES-256-GCM)")
    else:
        (backup_dir / "key_bundle.json").write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        meta["encrypted"] = False
        print("==> [4/4] Saved key_bundle.json (plaintext - keep this folder private!)")

    (backup_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print(f"\n==> BACKUP OK: {backup_dir}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    backup_dir = Path(args.backup_dir).resolve()
    bundle, part0 = load_backup_bundle(backup_dir, args.password)
    entries = parse_part0(part0)
    pico_serial = bytes.fromhex(bundle["pico_serial_hex"])
    otp_key_1 = bytes.fromhex(bundle["otp_key_1_hex"])
    keydev = decrypt_keydev_f1(entries[EF_KEY_DEV].payload, pico_serial, otp_key_1)
    assert keydev.hex() == bundle["keydev_hex"], "keydev mismatch with bundle!"
    ok, cert_info = verify_keydev_against_cert(keydev, entries[EF_EE_DEV].payload)
    print(f"Backup dir       : {backup_dir}")
    print(f"Created at       : {bundle['created_at']}")
    print(f"Source MAC       : {bundle['mac']} (USB {bundle['pico_serial_usb']})")
    print(f"part0.bin SHA256 : {bundle['part0_sha256']} (OK)")
    print(f"Files / Passkeys : {len(entries)} files / {bundle['resident_credential_count']} resident credentials")
    print(f"Global counter   : {bundle['counter']}")
    print(f"Master keydev    : {'VERIFIED OK' if ok else 'FAILED'} ({cert_info})")
    return 0 if ok else 1


def cmd_restore(args: argparse.Namespace) -> int:
    backup_dir = Path(args.backup_dir).resolve()
    print(f"==> [1/4] Loading & verifying backup from {backup_dir} ...")
    bundle, orig_part0 = load_backup_bundle(backup_dir, args.password)

    src_serial = bytes.fromhex(bundle["pico_serial_hex"])
    src_otp_key_1 = bytes.fromhex(bundle["otp_key_1_hex"])
    if not bundle.get("keydev_hex"):
        raise RuntimeError("Backup does not contain decrypted keydev_hex.")
    keydev = bytes.fromhex(bundle["keydev_hex"])

    print(f"    Source MAC : {bundle['mac']} (USB {bundle['pico_serial_usb']})")
    print(f"    Passkeys   : {bundle['resident_credential_count']} resident credential(s), counter={bundle['counter']}")

    print(f"==> [2/4] Connecting & reading target ESP32-S2 eFuse identity on {args.port} ...")
    esp = open_esp32s2_session(args.port)
    stub = None
    try:
        target = read_efuse_info_from_esp(esp)
        dst_serial = bytes.fromhex(target["pico_serial_hex"])
        dst_otp_key_1 = bytes.fromhex(target["otp_key_1_hex"])
        print(f"    Target MAC : {target['mac']} (USB {target['pico_serial_usb']})")
        print(f"    BLOCK_KEY2 : {'BLANK (brand-new chip)' if target['otp_key_1_blank'] else 'SET'}")

        same_board = (dst_serial == src_serial) and (dst_otp_key_1 == src_otp_key_1)

        if same_board and args.bump_counter == 0:
            print("==> [3/4] Same ESP32-S2 detected -> performing exact bit-for-bit part0 restore.")
            image_to_write = orig_part0
        else:
            if same_board:
                print(f"==> [3/4] Same ESP32-S2 detected -> bumping counter by +{args.bump_counter}.")
            else:
                print("==> [3/4] DIFFERENT / REPLACEMENT ESP32-S2 detected -> migrating keydev & credentials!")
                if target["otp_key_1_blank"]:
                    if args.clone_otp_key and not bundle.get("otp_key_1_blank", False):
                        print("    Burning backed-up otp_key_1 into target BLOCK_KEY2 (one-time eFuse)...")
                        burn_otp_key_on_esp(esp, src_otp_key_1)
                        dst_otp_key_1 = src_otp_key_1
                    else:
                        raise RuntimeError(
                            "Target ESP32-S2 has a BLANK BLOCK_KEY2 (never booted pico-fido2 yet).\n"
                            "Choose one of:\n"
                            "  (A) Recommended for 100% clone: re-run with --clone-otp-key (-CloneOtpKey) to burn the backed-up OTP key into BLOCK_KEY2.\n"
                            "  (B) Flash & boot pico-fido2 once on the new ESP32-S2 so it generates its own BLOCK_KEY2, then re-run restore."
                        )

            image_to_write, stats = migrate_part0_for_target(
                part0=orig_part0,
                keydev=keydev,
                target_serial=dst_serial,
                target_otp_key_1=dst_otp_key_1,
                bump_counter=args.bump_counter,
            )
            # Double-check our patched image decrypts back to the exact same keydev!
            patched_entries = parse_part0(image_to_write)
            check_kd = decrypt_keydev_f1(patched_entries[EF_KEY_DEV].payload, dst_serial, dst_otp_key_1)
            if check_kd != keydev:
                raise RuntimeError("Internal self-check failed: patched ef_keydev did not decrypt back to keydev!")
            print(
                f"    Self-check OK: ef_keydev re-encrypted for {target['mac']}, "
                f"{stats['creds_updated']} resident credential silent tag(s) updated, "
                f"counter {stats['counter_old']} -> {stats['counter_new']}."
            )

        extra_images: List[Tuple[int, Path]] = []
        if args.firmware_dir:
            fw_dir = Path(args.firmware_dir).resolve()
            fw_files = [
                (0x1000, fw_dir / "bootloader" / "bootloader.bin"),
                (0x8000, fw_dir / "partition_table" / "partition-table.bin"),
                (0x10000, fw_dir / "pico_fido2.bin"),
            ]
            for off, path in fw_files:
                if not path.is_file():
                    raise FileNotFoundError(f"Missing firmware file: {path}")
                extra_images.append((off, path))

        flash_desc = "firmware + restored part0" if extra_images else "restored part0 (1 MiB @ 0x200000)"
        print(f"==> [4/4] Flashing {flash_desc} to {args.port} ...")
        stub = upgrade_to_stub(esp, args.baud)
        write_flash_on_stub(stub, image_to_write, extra_images=extra_images or None)
        if not args.no_reset:
            try:
                stub.hard_reset()
            except Exception:
                pass
    finally:
        try:
            (stub or esp)._port.close()
        except Exception:
            pass

    print("\n==> RESTORE OK! The ESP32-S2 now has the restored FIDO2 master key and credentials.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="ESP32-S2 pico-fido2 Key Backup & Restore Tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    pb = sub.add_parser("backup", help="Backup ESP32-S2 part0 flash + eFuse + decrypted master key")
    pb.add_argument("-p", "--port", required=True, help="ESP32-S2 ROM download COM port (e.g. COM7)")
    pb.add_argument("-b", "--baud", type=int, default=460800)
    pb.add_argument("-o", "--out-dir", default=str(Path(__file__).parent / "backups"))
    pb.add_argument("--label", default="", help="Optional suffix label for backup folder")
    pb.add_argument("--encrypt", action="store_true", help="Encrypt key_bundle with a password (AES-256-GCM)")
    pb.add_argument("--password", default=None, help="Encryption password (prompted if --encrypt without --password)")
    pb.set_defaults(func=cmd_backup)

    pv = sub.add_parser("verify", help="Verify backup integrity and keydev <-> certdev match offline")
    pv.add_argument("backup_dir", help="Path to a backup folder")
    pv.add_argument("--password", default=None, help="Password if key_bundle.enc.json is encrypted")
    pv.set_defaults(func=cmd_verify)

    pr = sub.add_parser("restore", help="Restore backup to the same or a replacement ESP32-S2")
    pr.add_argument("backup_dir", help="Path to a backup folder")
    pr.add_argument("-p", "--port", required=True, help="Target ESP32-S2 ROM download COM port (e.g. COM7)")
    pr.add_argument("-b", "--baud", type=int, default=460800)
    pr.add_argument("--password", default=None, help="Password if key_bundle.enc.json is encrypted")
    pr.add_argument("--clone-otp-key", action="store_true", help="Burn backed-up otp_key_1 to blank BLOCK_KEY2 on a new ESP32-S2")
    pr.add_argument("--bump-counter", type=int, default=100, help="Advance global sign counter on restore (default: +100)")
    pr.add_argument("--firmware-dir", default=None, help="Optional build/ dir to also flash bootloader, partition-table, and pico_fido2.bin in one pass")
    pr.add_argument("--no-reset", action="store_true", help="Do not hard-reset board after writing part0")
    pr.set_defaults(func=cmd_restore)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
