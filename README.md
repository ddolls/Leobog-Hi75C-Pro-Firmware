# Leobog Hi75C Pro Firmware Reverse Engineering

Reverse engineering documentation, extracted binaries, USB/HID protocol analysis, and 8051 disassembly for the official **Leobog Hi75C Pro** firmware updater (`LB Hi75C Pro 3.0-20250523.exe`).

## Overview

| Item | Details |
| --- | --- |
| Source Executable | `LB Hi75C Pro 3.0-20250523.exe` (`2,146,304` bytes) |
| Executable MD5 | `ff823220c52029a75af24087b529fccb` |
| Executable SHA256 | `789b0de5076670cfa8ebd59e7cfea71e1eb6ec50dc518d838b2b95d2be419c26` |
| Updater Binary | Windows PE32 x86 GUI (MSVC 2013 / MFC `Update Tool V2.0`, built `2025-02-27 00:10:31 UTC`) |
| Target MCU | SinoWealth `SH68F073` (8051 core, 60 KB / `0xF000` bytes Flash) |
| USB VID / PID (Application) | `0x258A` / `0x010C` (`bcdDevice = 0x0800`, `"BY Tech"` / `"Gaming Keyboard"`) |
| USB VID / PID (ISP Bootloader) | `0x0603` / `0x1020` (`UsagePage = 0xFF00`) |
| Bluetooth Advertising Names | `LB Hi75C Pro 3.0`, `LB Hi75C Pro 5.0` |
| Embedded Container Magic | `\x5a\xa5SINO` at file offset `0x18CD58` (`.rdata`) |
| Encryption Algorithm | Modified 32-round TEA (big-endian), 4-byte key `2D E9 2F 61` |
| Decrypted Firmware MD5 | `a61fbcb8241898832dcb00db7736db56` |
| Decrypted Firmware SHA256 | `b58aac3fd9d9a0f837f72861b54394a1eb7d0250702b51475f29c11d05f9018e` |

## Repository Contents

```text
.
├── README.md
├── analysis/
│   ├── 8051_ivt_and_key_routines.asm
│   ├── pe_info.txt
│   ├── updater_hid_protocol.txt
│   └── usb_hid_descriptors.txt
├── extracted/
│   ├── LB_Hi75C_Pro_encrypted.bin
│   ├── LB_Hi75C_Pro_firmware.bin
│   └── sino_container_header.txt
└── scripts/
    └── extract_firmware.py
```

- [`extracted/LB_Hi75C_Pro_firmware.bin`](extracted/LB_Hi75C_Pro_firmware.bin) - Decrypted 60 KB (`0xF000` bytes) `SH68F073` 8051 firmware image.
- [`extracted/LB_Hi75C_Pro_encrypted.bin`](extracted/LB_Hi75C_Pro_encrypted.bin) - Raw TEA-encrypted payload extracted from the `.exe`.
- [`extracted/sino_container_header.txt`](extracted/sino_container_header.txt) - Parsed `SINO` container metadata, key, and checksums.
- [`analysis/pe_info.txt`](analysis/pe_info.txt) - PE headers, sections, version metadata, and DLL imports.
- [`analysis/updater_hid_protocol.txt`](analysis/updater_hid_protocol.txt) - Disassembled x86 updater routines and SinoWealth ISP HID protocol.
- [`analysis/usb_hid_descriptors.txt`](analysis/usb_hid_descriptors.txt) - Decoded USB Device, Configuration, String, and HID Report descriptors.
- [`analysis/8051_ivt_and_key_routines.asm`](analysis/8051_ivt_and_key_routines.asm) - 8051 disassembly of the IVT, Keil startup, `main()`, Bluetooth name setup, and bootloader jump routine.
- [`scripts/extract_firmware.py`](scripts/extract_firmware.py) - Standalone Python 3 extraction and decryption script.

## Firmware Container Format

In `CUpdateToolApp::InitInstance` (`0x00406AB8` - `0x00406C46`), the updater opens its own executable via `GetModuleFileNameW` and `_wfopen(..., "rb")` and scans for the 6-byte magic header `5A A5 53 49 4E 4F` (`\x5a\xa5SINO`):

| File Offset | Size | Field | Value |
| --- | --- | --- | --- |
| `0x18CD58` | 6 bytes | Magic Signature | `5A A5 53 49 4E 4F` (`\x5a\xa5SINO`) |
| `0x18CD5E` | 2 bytes (BE) | Target USB VID | `0x258A` |
| `0x18CD60` | 2 bytes (BE) | Target USB PID | `0x010C` |
| `0x18CD62` | 2 bytes (BE) | Firmware Size | `0xF000` (`61,440` bytes) |
| `0x18CD64` | `0xF000` bytes | Encrypted Payload | `0x18CD64` - `0x19BD64` |
| `0x19BD64` | 4 bytes | TEA Key | `2D E9 2F 61` |

## Decryption Algorithm

The decryption routine at `0x00403970` / `0x004038E0` processes the payload in 8-byte blocks (`v0`, `v1` as big-endian `uint32`) for 32 rounds using the 4-byte key (`k0..k3`):

```python
s = 0xC6ED3720
for _ in range(32):
    v1 = (v1 - (((v0 >> 5) + k3) ^ ((v0 << 4) + k2) ^ (s + v0))) & 0xFFFFFFFF
    v0 = (v0 - (((v1 >> 5) + k1) ^ ((v1 << 4) + k0) ^ (s + v1))) & 0xFFFFFFFF
    s = (s + 0x61C89647) & 0xFFFFFFFF  # equivalent to s -= 0x9E3769B9 (mod 2^32)
```

## USB HID and ISP Bootloader Protocol

### Entering ISP Bootloader Mode

1. The updater enumerates HID devices matching `VID = 0x258A`, `PID = 0x010C`, and `UsagePage = 0xFF00` (`0x004086A9`).
2. It reads `Attributes.VersionNumber` to display the current firmware version.
3. It sends a 6-byte HID Feature Report via `HidD_SetFeature`:
   - `05 75 00 00 00 00` (Report ID `0x05`, subcommand `0x75`).
4. Inside the 8051 firmware (`0x0239` - `0x026E`), receiving `SET_REPORT` with length `6` and prefix `05 75` invokes `0xEF3A`:
   - `CLR IE.7` (disable interrupts)
   - `MOV B, #0xA5`
   - `MOV A, #0x5A`
   - `LJMP 0xFF00` (jump to the internal SH68F073 ISP bootloader).

### Bootloader Flashing Sequence (`VID 0x0603 / PID 0x1020`)

In ISP mode, the device exposes two vendor HID collections (`UsagePage = 0xFF00`) with Feature Report lengths of `6` bytes (control) and `2050` / `0x802` bytes (data):

1. **Query Remaining Flash Cycles (`TimesLeft`)**:
   - `SetFeature(6B)`: `05 52 F0 FC 04 00`
   - `GetFeature(6B)`: `05 72 ...` (`buf[2] == 0x61`, `buf[5]` bitmask maps `0xFF -> 8` down to `0x01 -> 1`).
2. **Erase**:
   - `SetFeature(6B)`: `05 45 45 45 45 45`, followed by a `2000 ms` delay.
3. **Write Flash (30 x 2048-byte blocks)**:
   - Send control command `05 57 00 F0 00 00` on the 6-byte handle.
   - Send 30 blocks via `SetFeature(0x802B)` prefixed with `06 77` + `2048` payload bytes.
   - On block 0 of the first pass, byte `0x0000` (`0x02`, `LJMP`) is masked to `0x00` (`0x00402C67`) as a power-loss safeguard. After all 30 blocks succeed, `05 57 00 F0 00 00` is sent again and block 0 is written with the original `0x02` byte (`0x00402D89` - `0x00402DB1`).
4. **Verify Read-Back**:
   - Send `05 52 00 F0 00 00` on the 6-byte handle, then read 30 blocks via `GetFeature(0x802B)` with header `06 72` and compare byte-for-byte.
5. **Reboot to Application**:
   - `SetFeature(6B)`: `05 55 55 55 55 55`.

## Firmware Summary (`SH68F073` / 8051)

- **Reset Vector (`0x0000`)**: `LJMP 0x9BC3` (Keil `?C_STARTUP` clears 256 bytes of IDATA and 4 KB of XDATA `0x0000` - `0x0FFF`, initializes globals via `?C_INITSEG`, and jumps to `main()` at `0x8F81`).
- **USB Descriptors (`0x2FDD` - `0x305A`)**:
  - **Interface 0**: Boot Keyboard (`Protocol = 1`, 67-byte Report Descriptor at `0x2EAA`, Endpoint `0x81 IN` 8 bytes, `1 ms` / 1000 Hz polling).
  - **Interface 1**: Composite HID (240-byte Report Descriptor at `0x2EED`, Endpoint `0x82 IN` 16 bytes, `1 ms` / 1000 Hz polling) defining 7 Report IDs:
    - `ID 1`: System Control (Power / Sleep / Wake)
    - `ID 2`: Consumer Control (16-bit Media Keys)
    - `ID 3`: Vendor Input (3 bytes)
    - `ID 4`: NKRO Keyboard (120-bit bitmap, usages `0x04` - `0x70`)
    - `ID 5`: Vendor Feature Report (5-byte payload / 6 bytes total; used for `05 75` bootloader entry)
    - `ID 6`: Vendor Input (7 bytes) + Vendor Feature Report (519-byte payload / 520 bytes total; driver/keymap/RGB protocol)
    - `ID 7`: Mouse (5 buttons, 16-bit X/Y, wheel, AC pan)
- **Bluetooth Names (`0xAEF0`, `0xAF01`)**:
  - `LB Hi75C Pro 3.0` (`0xAEF0`, initialized at `0xA2CE` with `R7 = 1`)
  - `LB Hi75C Pro 5.0` (`0xAF01`, initialized at `0xA2CE` with `R7 = 0`)

## Usage

Requires Python 3 (standard library only):

```bash
python scripts/extract_firmware.py --exe "/path/to/LB Hi75C Pro 3.0-20250523.exe" --out extracted
```

When run inside the original project workspace, no arguments are needed:

```powershell
python "Reverse Engineering/scripts/extract_firmware.py"
```
