# Biometric Driver Harness (`src/`)

This directory contains the reference Windows User-Mode Driver Framework (UMDF) C++ host harness and canonical stripped PE32+ executable originally authored by Viktor Dragomiretskyy ([`uunicorn/synaWudfBioUsb-sandbox`](https://github.com/uunicorn/synaWudfBioUsb-sandbox)) and adapted for the Synaptics `06cb:0081` Match-on-Chip sensor.

---

## 1. Files

- **`hello.cc`**: Reference C++ UMDF/WBF host harness. Dynamically loads `synawudfbiousb.dll`, initializes `IDriverEntry`, exposes `IWDFDevice` / `IWDFNamedPropertyStore2`, and drives initialization, enrollment, identification, and record deletion IOCTLs.
- **`enroll.exe`**: Canonical stripped x86-64 PE32+ binary (~117 KB) from which all operational modes are derived via VMA-verified binary patching in `lib/synaptics_bio_common.py`:
  - **`identify.exe`** (`patch_identify_binary`): Synthesized during `install.sh` (or on demand) by NOP-ing hardcoded sleeps and `enroll()` so execution runs `setMode(2)` -> `identify()` with zero artificial delay.
  - **Enrollment** (`patch_enroll_binary`): Patches target Linux UID (Windows SID RID), SubFactor finger slot (`0xF5..0xFE`), and UTF-8 identity label into a private runtime staging executable mounted read-only into the container.
  - **Deletion** (`patch_delete_binary`): Redirects `main()` to `deleteRecord()` (`0x442034`) for a specific finger slot or `WINBIO_SUBTYPE_ANY` (`0xFF`).

Raw reverse-engineering packet logs and state transitions are archived in [`../docs/protocol-notes.txt`](../docs/protocol-notes.txt).

---

## 2. Rebuilding From Source (Advanced / Optional)

A precompiled 64-bit `enroll.exe` is included so cross-compilation is **not** required for standard installation.

Rebuilding `hello.cc` into `a.exe` requires MinGW-w64 **plus** external Windows Driver Kit (WDK 10) UMDF 1.11 headers (`wudfddi.h`, `winbio_ioctl.h`) and Wine's `libpropsys.def`:

```bash
sudo apt install gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 mingw-w64-tools
make WDK_INCLUDE=/path/to/wdk-10/Include/wdf/umdf/1.11
```

> **Note:** Because `lib/synaptics_bio_common.py` verifies exact instruction/data VMA signatures in the bundled `src/enroll.exe`, rebuilding from modified source requires updating the expected VMA signatures in `lib/synaptics_bio_common.py`.
