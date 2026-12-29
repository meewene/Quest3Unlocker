# Quest3Unlocker

> [!IMPORTANT]
> **Tested on Meta Quest 3 (`53145330037100520`) — unlocked successfully.** Bootloader + critical unlock, `/system` patch, boot/vbmeta flashing, and clean Android boot with root and permissive SELinux were all verified on real hardware.

Cross-platform (**Linux & Windows**) bootloader unlock and Android boot/root fix for **Meta Quest 3** on Horizon OS builds **`53145330037100520`** and **`53145330044500520`** (`UP1A.231005.007.A1`).

**Credits & Fork Notice:** This repository ([meewene/Quest3Unlocker](https://github.com/meewene/Quest3Unlocker)) is a hardened, bug-fixed fork of [**GoshaByte/Quest3Unlocker**](https://github.com/GoshaByte/Quest3Unlocker) by **GoshaByte**. All original exploit integration, keymaster ROP chains, system/boot patches, and Windows tooling credit belongs strictly to **GoshaByte** and the upstream third-party projects listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Key improvements over upstream

- **Clean first-time unlock boot**: Detects locked -> unlocked transitions and erases `metadata`, `userdata`, and `vision` in fastboot so Horizon OS boots cleanly with fresh unlocked KeyMint keys instead of looping into recovery.
- **Working recovery `adbd`**: Both bundled patched boot images patch recovery ramdisk `init` to remain SELinux Permissive so `adb shell` and `adb reboot` work in recovery.
- **Critical exploit & asset fixes**: Fixed the keymaster `S_after` leak key mismatch, keyed all build-specific assets (`boot`, `vbmeta`, `syspatch.json`) by build ID instead of A/B slot, and hardened ROP response bounds checks and revert logic.
- **Read-only preflight before touching RPMB**: Validates device identity (`Quest 3` / `eureka` / `UP1A.231005.007.A1`), OTA/Virtual A/B snapshot status, GPT slot attributes, `/system` SHA-256, and `boot`/`vbmeta` integrity before writing RPMB.
- **Interrupted-flash resume & multi-device support**: Tracks staged flash state (`pending_flash.json`) with auto-resume (`--resume-fastboot`, `--wipe`, `--build`), `--serial` targeting, and strict `vbmeta` rewrite verification.
- **Distro-agnostic Linux support**: POSIX launcher (`./quest3-unlocker.sh`) with full host preflight, guided `--setup` (system package manager or `--from-source` fallback), and vendor-wide USB udev rules (`2833`, `18d1`).

## Download

Prebuilt Windows releases are built and self-tested automatically via [GitHub Actions](.github/workflows/release.yml) on `windows-latest`. Latest release: [**v1.0.2**](https://github.com/meewene/Quest3Unlocker/releases/tag/v1.0.2).

| File | Size | SHA-256 |
| --- | --- | --- |
| [`Quest3Unlocker.exe`](https://github.com/meewene/Quest3Unlocker/releases/download/v1.0.2/Quest3Unlocker.exe) (Windows x64 standalone) | 128,854,079 bytes (122.88 MiB) | `fb8c11546288712fa6f2ce2cf0e1a1487cbd4119d122e7ad0394da9c4c98f744` |
| [`Quest3Unlocker-source.zip`](https://github.com/meewene/Quest3Unlocker/releases/download/v1.0.2/Quest3Unlocker-source.zip) (full source + assets) | 96,529,626 bytes (92.06 MiB) | `3b2a1a4283565c0606b3ad9c53a1c4e5fded5ffeb4d34cc3c062a32e74847647` |
| [`SHA256SUMS.txt`](https://github.com/meewene/Quest3Unlocker/releases/download/v1.0.2/SHA256SUMS.txt) | checksums | — |

## Supported firmware

| Property | Required value |
| --- | --- |
| `ro.product.model` | `Quest 3` |
| `ro.product.device` | `eureka` |
| `ro.build.display.id` | `UP1A.231005.007.A1` |
| `ro.build.version.incremental` | `53145330037100520` *(tested on hardware; bundled Tiramisu temp root works directly)* or `53145330044500520` *(assets verified offline; requires pre-existing root)* |

Verify your headset before running:

```sh
adb shell getprop ro.product.model
adb shell getprop ro.product.device
adb shell getprop ro.build.version.incremental
adb shell getprop ro.build.display.id
```

Any other model, codename, display ID, or build is rejected **before anything is modified**.

## Warnings

> [!CAUTION]
> - **First-time unlocking erases all user data and apps.** Stock signed `keymaster` binds hardware encryption keys to the bootloader lock state, so transitioning from locked (`green`) to unlocked (`orange`) invalidates existing `/data` and `/vision` keys. On a first-time unlock, the tool erases `metadata`, `userdata`, and `vision` in fastboot (already-unlocked headsets are not wiped). **Back up everything important first.**
> - **Do not unplug USB** while the tool is running, especially during fastboot flashing.
> - **Never relock the bootloader** after running this tool.
> - **Never flash `xbl*`, `abl*`, `imagefv*`, `tz*`, or `hyp*`** — writing those can hard-brick the headset. This tool never touches them.
> - Only run on a headset you own.

## Requirements

- **Host PC**: Linux (any distro, init, or libc) or Windows 10/11 x64 + a data-capable USB cable.
- **Headset**: Meta Quest 3 on a supported 5314 build with **Developer Mode** and **USB Debugging** enabled.
- **Connected state**: Booted to the home screen, unlocked, and authorized when prompted (*Allow USB debugging?* -> **Allow**).

## Usage

### Linux

Run from the repository root (`--setup` installs missing host deps, local venv, and USB udev rules; `--check` runs the offline self-test):

```sh
./quest3-unlocker.sh --setup
./quest3-unlocker.sh --check
./quest3-unlocker.sh
```

Host preflight checks Python stdlib, `unicorn`, `lief`, `adb`, `fastboot` (`--disable-verity`/`--disable-verification`), bundled assets, disk space, TCP bridge port, and USB udev permissions for VIDs `2833`/`18d1`. Missing items prompt for automatic installation via your detected package manager (`doas`/`sudo`/`run0`/`pkexec`/`su`) or source build fallback (`--from-source`).

### Windows

Download [`Quest3Unlocker.exe`](https://github.com/meewene/Quest3Unlocker/releases/download/v1.0.2/Quest3Unlocker.exe) from the [**v1.0.2 release**](https://github.com/meewene/Quest3Unlocker/releases/tag/v1.0.2) (self-contained — no Python or ADB install needed), verify its SHA-256, and run it:

```powershell
Get-FileHash .\Quest3Unlocker.exe -Algorithm SHA256
.\Quest3Unlocker.exe --check
.\Quest3Unlocker.exe
```

Or run directly from source with Python 3.9+ x64 (tested on Python 3.14 x64; `adb.exe`/`fastboot.exe` are bundled):

```powershell
python -m pip install -r requirements-build.txt
python src\main.py --check
python src\main.py
```

> [!NOTE]
> Unsigned Windows executables bundling `adb` and exploit payloads may trigger SmartScreen or antivirus warnings. Verify the SHA-256 above against [`SHA256SUMS.txt`](https://github.com/meewene/Quest3Unlocker/releases/download/v1.0.2/SHA256SUMS.txt) (or build from source) before choosing **More info -> Run anyway**.

### CLI options

| Option | Description |
| --- | --- |
| `--setup` | Check and install Linux host dependencies, venv (`unicorn`/`lief`), `adb`/`fastboot`, and USB udev rules. |
| `--from-source` | With `--setup`, build `adb`/`fastboot` and native Python deps from source. |
| `--check` | Offline self-test of all bundled assets, hashes, `syspatch.json`, and ROP chain builders. |
| `--yes` | Skip the `YES` confirmation prompt (and auto-accept `--setup` prompts). |
| `--no-pause` | Exit without waiting for Enter. |
| `--wait N` | Seconds to wait for an authorized ADB/fastboot device (default: `90`). |
| `--serial ID` | Target a specific ADB/fastboot serial when multiple devices are connected. |
| `--resume-fastboot` | Resume flashing `vbmeta`/`boot` directly from bootloader fastboot mode. |
| `--wipe` | With `--resume-fastboot`, wipe `metadata`, `userdata`, and `vision` (required for an unwiped first-time unlock). |
| `--build ID` | Explicit build ID (`53145330037100520` or `53145330044500520`) for `--resume-fastboot` if no saved state exists. |

Logs are saved to `~/.local/share/Quest3Unlocker/logs/` (`$XDG_DATA_HOME/Quest3Unlocker/logs/`) on Linux and `%LOCALAPPDATA%\Quest3Unlocker\logs\` on Windows.

## What it does

1. **Preflight** — verifies model, codename, display ID, build, active slot, OTA/Virtual A/B snapshot state, GPT slot flags, stock `/system` SHA-256, and bundled `boot`/`vbmeta` assets before modifying anything.
2. **Temporary root** — runs bundled Tiramisu (`53145330037100520`) or reuses existing root (`uid=0` / `su` / `/data/local/tmp/su`).
3. **Bootloader + critical unlock** — talks to `keymaster64` via `cc_passthrough` and sets RPMB `OVR0` flags `0x1c -> 0x1d -> 0x1f`, double-checked with EL1 `rpmb_dump` and auto-reverted on mismatch.
4. **`/system` boot fix** — patches 4 verified 4 KB ext4 blocks (FBE keyring stub in `/system/bin/init` + debug/permissive flags in `build.prop`), checking full-partition SHA-256 before and after with rollback on failure.
5. **Fastboot flash & first-unlock wipe** — reboots to bootloader via `rb_bl`, verifies `unlocked: yes` and `current-slot`, erases `misc`, flashes `vbmeta_<slot>` (verity & verification disabled), `vbmeta_system_<slot>`, and patched `boot_<slot>`, and erases `metadata`/`userdata`/`vision` on a first-time unlock.
6. **Verify & clean up** — waits for `sys.boot_completed=1`, checks root, slot, build, unlocked/orange boot state, SELinux Permissive, `enforcing=0`, `/metadata`, `/data`, `/vision` mounts, and removes temporary files from `/data/local/tmp`.

Re-running on an already-unlocked/patched headset is safe: completed steps are skipped and state is verified.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Waiting for device / `no permissions` | Enable Developer Mode + USB Debugging, use a data cable, unlock headset, tap **Allow**. On Linux, run `./quest3-unlocker.sh --setup` to install udev rules for VIDs `2833`/`18d1` and replug (or run as root on non-udev systems). |
| Tiramisu did not produce root | Check `/data/local/tmp/tira_now.log`, reboot normally, unlock, and retry. Build `53145330044500520` requires pre-existing root. |
| `/system` hash mismatch | Active `/system` does not match stock 5314. Nothing was modified; do not force it. |
| Interrupted fastboot / boot failure | Enter bootloader fastboot and run with `--resume-fastboot` (add `--wipe` if resuming an unwiped first-time unlock, and `--build <id>` if no saved state exists). Inspect the log file. |

## Building standalone binaries

Windows releases are built automatically via [`.github/workflows/release.yml`](.github/workflows/release.yml) (trigger manually via **Actions -> Release Windows Executable** or push a `v*` tag). You can also build a PyInstaller one-file executable locally on the target OS (`dist/Quest3Unlocker` on Linux, `dist\Quest3Unlocker.exe` on Windows):

Linux:

```sh
./quest3-unlocker.sh --setup --no-pause
.venv/bin/python -m pip install -r requirements-build.txt
.venv/bin/python build.py
./dist/Quest3Unlocker --check --no-pause
```

Windows x64:

```powershell
python -m pip install -r requirements-build.txt
python build.py
dist\Quest3Unlocker.exe --check --no-pause
```

Optional asset-regeneration scripts live in `tools/` (`gen_syspatch.py`, `prep_images.py`) and require local raw partition dumps; all generated assets are already committed under `src/assets/` and validated by `--check`.

<details>
<summary>Project layout & reference asset SHA-256 hashes</summary>

```text
Quest3Unlocker/
  .github/workflows/
    release.yml            GitHub Actions Windows x64 release builder
  quest3-unlocker.sh       POSIX sh Linux launcher (auto-bootstraps Python / venv)
  build.py                 PyInstaller one-file builder (Linux & Windows)
  requirements-build.txt   Pinned Python deps (pyinstaller, unicorn, lief)
  THIRD_PARTY_NOTICES.md   Upstream component licenses
  src/
    main.py                CLI, UI, resume flow, logging
    linux_env.py           Host preflight, Linux --setup, source build fallback
    unlock_core.py         ADB/fastboot, Tiramisu root, RPMB dump, syspatch, flash, verify
    rop_unlock.py          keymaster64 TCP bridge client, stage-0 + OVR0 ROP read/write
    selftest.py            Offline self-test (6 groups)
    assets/                Bundled Windows platform-tools, Tiramisu, device helpers, images, syspatch.json
    tw/                    keymaster/libqsee chain builders and runtime data
  tools/                   Optional syspatch.json and image manifest generators
```

Full hashes live in [`src/assets/images/manifest.json`](src/assets/images/manifest.json) and [`src/assets/syspatch.json`](src/assets/syspatch.json):

| Asset | Size (bytes) | SHA-256 |
| --- | --- | --- |
| `boot_53145330037100520_p2.img` (uncompressed) | 100,663,296 | `70e5658327dfe65153e13fe99338d73fc1c582f27e4acfbf988b65b60b126538` |
| `boot_53145330044500520_p2.img` (uncompressed) | 100,663,296 | `e491286fbbb0f75bbdc364d45a98ed30507f3db67c467e79ae674448f6715cb3` |
| `vbmeta_53145330037100520_stock.img` | 65,536 | `cf651c7f6efc155ba0e02a7095e43c502fd72231d16c1351686e4add4d7adb71` |
| `vbmeta_system_53145330037100520_stock.img` | 65,536 | `8a421bc3ed130c9a508cb39ae643b977a419468f23ec748dd5509cc10bf68ffa` |
| `vbmeta_53145330044500520_stock.img` | 65,536 | `7abdb4dc6b79600f6a7153ea81c606e364dff0c343c26d19a23509084b7ccdfa` |
| `vbmeta_system_53145330044500520_stock.img` | 65,536 | `da485dea6c851afb750fdd9c9199f7747a391bbd6f3d831cdd5607998d59b165` |
| `/system` `53145330037100520` (stock) | 961,753,088 | `f02efbd8ccd5ecbe28d7ee513e140f0d2c69b0d8c07f59af3cac3483076893d7` |
| `/system` `53145330037100520` (patched) | 961,753,088 | `32ce24bb519ab1be5f5a037228b9079fc8768ce2988b5b2eec6ee04ace645d61` |
| `/system` `53145330044500520` (stock) | 961,753,088 | `1bdda87cdb71922a2e4abd0991c4d209612c3030c6c6fa5986d3c6604af605df` |
| `/system` `53145330044500520` (patched) | 961,753,088 | `49d497814adef5a78b9d62a5e8c434783eaab17309318dc716d23f30dfb4c16f` |

</details>

## Credits & license

- **Original project**: [**GoshaByte/Quest3Unlocker**](https://github.com/GoshaByte/Quest3Unlocker) — original code and assets are (c) **GoshaByte** (no separate license file is included upstream).
- **Third-party components**: Unmodified third-party binaries, runtime libraries, and optional Linux setup downloads remain under their own upstream licenses — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
