#!/usr/bin/env python3
"""
Extractor & TEA Decryptor for Leobog Hi75C Pro SinoWealth Firmware Updater (.exe).

Extracts the embedded `\x5a\xa5SINO` firmware container from
`LB Hi75C Pro 3.0-20250523.exe`, dumps the raw encrypted payload, and decrypts
the 60 KB SH68F073 (8051) firmware binary using SinoWealth's 32-round modified TEA.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
from pathlib import Path

MAGIC = b"\x5a\xa5SINO"
TEA_INIT_SUM = 0xC6ED3720
TEA_DELTA_STEP = 0x61C89647  # (-0x9E3769B9) mod 2^32
TEA_ROUNDS = 32


def tea_decrypt_sinowealth(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt SinoWealth firmware payload using 32-round modified TEA (big-endian)."""
    if len(key) != 4:
        raise ValueError(f"Expected 4-byte key, got {len(key)} bytes")
    if len(ciphertext) % 8 != 0:
        raise ValueError(f"Ciphertext length ({len(ciphertext)}) must be a multiple of 8")

    k0, k1, k2, k3 = key
    out = bytearray(len(ciphertext))

    for offset in range(0, len(ciphertext), 8):
        v0, v1 = struct.unpack_from(">II", ciphertext, offset)
        s = TEA_INIT_SUM
        for _ in range(TEA_ROUNDS):
            t1 = (((v0 >> 5) + k3) & 0xFFFFFFFF) ^ (((v0 << 4) + k2) & 0xFFFFFFFF) ^ ((s + v0) & 0xFFFFFFFF)
            v1 = (v1 - t1) & 0xFFFFFFFF
            t0 = (((v1 >> 5) + k1) & 0xFFFFFFFF) ^ (((v1 << 4) + k0) & 0xFFFFFFFF) ^ ((s + v1) & 0xFFFFFFFF)
            v0 = (v0 - t0) & 0xFFFFFFFF
            s = (s + TEA_DELTA_STEP) & 0xFFFFFFFF
        struct.pack_into(">II", out, offset, v0, v1)

    return bytes(out)


def extract_from_exe(exe_path: Path, out_dir: Path) -> None:
    data = exe_path.read_bytes()
    idx = data.find(MAGIC)
    if idx == -1:
        raise RuntimeError(f"Magic {MAGIC!r} not found in {exe_path}")

    vid, pid, fw_size = struct.unpack_from(">HHH", data, idx + 6)
    enc_start = idx + 12
    enc_end = enc_start + fw_size
    if enc_end + 4 > len(data):
        raise RuntimeError("Truncated SINO container in executable")

    encrypted = data[enc_start:enc_end]
    key = data[enc_end : enc_end + 4]
    decrypted = tea_decrypt_sinowealth(encrypted, key)

    out_dir.mkdir(parents=True, exist_ok=True)
    enc_path = out_dir / "LB_Hi75C_Pro_encrypted.bin"
    dec_path = out_dir / "LB_Hi75C_Pro_firmware.bin"
    hdr_path = out_dir / "sino_container_header.txt"

    enc_path.write_bytes(encrypted)
    dec_path.write_bytes(decrypted)

    ljmp_target = (decrypted[1] << 8) | decrypted[2] if decrypted[0] == 0x02 else None
    header_summary = [
        f"Source EXE        : {exe_path.name}",
        f"EXE Size          : {len(data)} bytes",
        f"EXE MD5           : {hashlib.md5(data).hexdigest()}",
        f"EXE SHA256        : {hashlib.sha256(data).hexdigest()}",
        f"SINO Magic Offset : 0x{idx:06X}",
        f"Target VID        : 0x{vid:04X}",
        f"Target PID        : 0x{pid:04X}",
        f"Firmware Size     : {fw_size} bytes (0x{fw_size:04X})",
        f"Payload Offset    : 0x{enc_start:06X} - 0x{enc_end:06X}",
        f"TEA Key Offset    : 0x{enc_end:06X}",
        f"TEA Key Bytes     : {key.hex(' ').upper()}",
        f"Encrypted MD5     : {hashlib.md5(encrypted).hexdigest()}",
        f"Encrypted SHA256  : {hashlib.sha256(encrypted).hexdigest()}",
        f"Decrypted MD5     : {hashlib.md5(decrypted).hexdigest()}",
        f"Decrypted SHA256  : {hashlib.sha256(decrypted).hexdigest()}",
        f"8051 Reset Vector : {'LJMP 0x%04X' % ljmp_target if ljmp_target is not None else 'Unknown'}",
    ]
    hdr_path.write_text("\n".join(header_summary) + "\n", encoding="utf-8")

    print("\n".join(header_summary))
    print(f"\nSaved:\n  {enc_path}\n  {dec_path}\n  {hdr_path}")


def main() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    default_exe = repo_root / "Original Firmware" / "LB Hi75C Pro 3.0-20250523.exe"
    default_out = repo_root / "Reverse Engineering" / "extracted"

    parser = argparse.ArgumentParser(description="Extract and decrypt Leobog Hi75C Pro firmware.")
    parser.add_argument("--exe", type=Path, default=default_exe, help="Path to updater .exe")
    parser.add_argument("--out", type=Path, default=default_out, help="Output directory for extracted files")
    args = parser.parse_args()

    extract_from_exe(args.exe, args.out)


if __name__ == "__main__":
    main()
