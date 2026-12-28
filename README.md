# Quest3Unlocker

Cross-platform (Linux & Windows) tool that unlocks the bootloader of a **Meta Quest 3 on Horizon OS build `53145330037100520` / `53145330044500520`** (display id `UP1A.231005.007.A1`) and applies the Android boot / root fix, so the headset boots normally with root, permissive SELinux and unlocked verified boot.

Offline self-test (`./quest3-unlocker.sh --check` on Linux or `Quest3Unlocker.exe --check` on Windows, no headset required):

```text
[ok] adb/fastboot binaries present
[ok] Tiramisu + device helper binaries present
[ok] keymaster/libqsee runtime data present
[ok] syspatch.json: 4 blocks per build, hashes/offsets consistent, common blocks identical
[ok] vbmeta images (AVB0, stock flags 0) + boot zlib images (SHA-256 round-trip)
[ok] keymaster ROP builders: stage-0 + OVR read/write chains compose offline
[ok] self-test PASSED (6 groups)
```

## Download

Everything is on the [**v1.0.0 release page**](https://github.com/GoshaByte/Quest3Unlocker/releases/tag/v1.0.0):

| File | Size | SHA-256 |
| --- | --- | --- |
| [`Quest3Unlocker.exe`](https://github.com/GoshaByte/Quest3Unlocker/releases/download/v1.0.0/Quest3Unlocker.exe) — ready-to-run Windows executable | 128,996,081 bytes (~123 MB) | `4684805574cfaf342660cef89f837d27f28eca9bf76a23abfef2ebe5e1894532` |
| [`Quest3Unlocker-source.zip`](https://github.com/GoshaByte/Quest3Unlocker/releases/download/v1.0.0/Quest3Unlocker-source.zip) — full source tree + bundled assets | ~96 MB | see [`SHA256SUMS.txt`](https://github.com/GoshaByte/Quest3Unlocker/releases/download/v1.0.0/SHA256SUMS.txt) |

The executable is a self-contained PyInstaller one-file build — **no Python, ADB or other install is needed on the Windows PC**. It is attached to the release rather than committed to git because it is larger than GitHub's 100 MB regular-file limit.

Verify the download in PowerShell before running it:

```powershell
Get-FileHash .\Quest3Unlocker.exe -Algorithm SHA256
# must print 4684805574CFAF342660CEF89F837D27F28ECA9BF76A23ABFEF2EBE5E1894532
```

The executable is unsigned. Windows SmartScreen or antivirus software may warn about it because it is an unsigned binary that bundles `adb` and device exploit payloads; verify the SHA-256 above and use **More info -> Run anyway** if you trust the hash.

## Supported firmware

| | |
| --- | --- |
| Headset | Meta Quest 3 (`ro.product.model` = `Quest 3`, device `eureka`) only |
| Horizon OS build | `53145330037100520` **or** `53145330044500520` (`ro.build.version.incremental`; bundled Tiramisu temporary root supports `53145330037100520` directly, while `53145330044500520` requires pre-existing root) |
| Display id | `UP1A.231005.007.A1` |
| Fingerprint | `oculus/eureka/eureka:14/UP1A.231005.007.A1/<build>:user/...` |

Check the headset's build before running:

```powershell
adb shell getprop ro.product.model
adb shell getprop ro.build.version.incremental
adb shell getprop ro.build.display.id
```

The tool refuses any other model or build **before changing anything**. Do not try to force it on a different firmware version.

## Important warnings

- **First-time unlocking erases all user data and apps.** Stock signed `keymaster` binds Qualcomm hardware-wrapped encryption keys to the bootloader's locked/unlocked Root of Trust, so transitioning from a locked (`green`) to unlocked (`orange`) bootloader makes pre-existing `/data` and `/vision` encryption keys undecryptable. The tool automatically wipes `metadata`, `userdata`, and `vision` in fastboot on a first-time unlock (already-unlocked headsets are not wiped). **Back up anything you care about first.**
- **Do not unplug the USB cable** while the tool is running, especially during the fastboot flash steps.
- **Never relock the bootloader** after running this tool.
- **Never flash `xbl*`, `abl*`, `imagefv*`, `tz*` or `hyp*`** — writing those partitions can hard-brick the headset. Quest3Unlocker never touches them.
- Only run this on a headset **you own**. Unlocking the bootloader may void warranty and can affect access to Meta services.

## Requirements

- **Linux** (any distro, init system, or libc; distro-agnostic POSIX launcher `./quest3-unlocker.sh` auto-detects package manager or source fallback, `doas`/`sudo`/`run0`/`pkexec`/`su`, and `udev`/`eudev`/`mdev`/`devtmpfs`) **or** **Windows 10/11 x64 PC**, plus a USB data cable (data-capable, not charge-only). Internet is only needed during initial Linux dependency setup if dependencies are missing; not required at unlock time.
- Meta Quest 3 on build `53145330037100520` or `53145330044500520` (see above).
- **Developer Mode** enabled (Meta Horizon phone app -> headset settings -> Developer Mode) and **USB debugging** turned on (headset **Settings -> System -> Developer -> USB Debugging**).
- Headset booted to the home screen and unlocked; when prompted in the headset, tap **Allow** on the *Allow USB debugging?* dialog.
- Keep the headset connected to USB until the tool prints **SUCCESS**. Do not unplug during flashing.

## Usage

### Linux

Run the POSIX launcher from the repository root (works with `/bin/sh` on any distro/init):

```sh
./quest3-unlocker.sh --setup   # check and install all host deps + USB udev rules (optional; also runs automatically if anything is missing)
./quest3-unlocker.sh --check   # offline self-test (no headset needed)
./quest3-unlocker.sh           # run the unlocker
```

Before touching the headset, the tool runs a full host preflight check (`python3` stdlib, `unicorn` ARM64, `lief` ELF parsing, `adb`, `fastboot` with `--disable-verity`/`--disable-verification`, bundled assets, writable disk space, localhost TCP bridge port, `adb` server, and Linux USB/udev permissions for vendor IDs `2833` and `18d1`). If anything is missing, it suggests the exact command for your detected package manager and privilege escalator (`doas`, `sudo`, `run0`, `pkexec`, `su`, etc.), or installs/builds straight from source when no package manager is present (`--from-source` forces source builds).

### Windows

1. Download `Quest3Unlocker.exe` from the [release page](https://github.com/GoshaByte/Quest3Unlocker/releases/tag/v1.0.0) and verify its SHA-256.
2. Double-click `Quest3Unlocker.exe` (or run it from a terminal).
3. Read the summary and type `YES` to continue.
4. Wait. The whole process usually takes 5-10 minutes (first Android boot after flashing can take 1-3 minutes).

Optionally run the offline self-test first (no headset needed):

```powershell
.\Quest3Unlocker.exe --check
```

Command-line options:

| Option | Meaning |
| --- | --- |
| `--setup` | Check all Linux host dependencies and interactively install/configure missing packages, local venv (`unicorn`/`lief`), `adb`/`fastboot`, and USB udev rules. |
| `--from-source` | With `--setup`, build `adb`/`fastboot` and Python native deps from source instead of using a package manager or prebuilt binaries. |
| `--check` | Offline self-test of all bundled assets, hashes, syspatch data and ROP chain builders (no headset needed). |
| `--yes` | Skip the `YES` confirmation prompt (and auto-accept `--setup` prompts). |
| `--no-pause` | Do not wait for Enter before closing (useful for scripts). |
| `--wait N` | Seconds to wait for an authorized adb device (default 90). |
| `--serial ID` | Target a specific ADB/fastboot device serial when multiple devices are connected. |
| `--resume-fastboot` | Resume flashing `vbmeta`/`boot` directly when the headset is already in fastboot mode after an interrupted run. |
| `--wipe` | With `--resume-fastboot`, wipe `metadata`, `userdata`, and `vision` (required after a first-time locked -> unlocked transition if no saved wipe state is present). |
| `--build ID` | Explicit build id (`53145330037100520` or `53145330044500520`) for `--resume-fastboot` if no saved state is present. |

Logs are written to `~/.local/share/Quest3Unlocker/logs/unlock-<date>-<time>.log` (or `$XDG_DATA_HOME/Quest3Unlocker/logs/`) on Linux, and `%LOCALAPPDATA%\Quest3Unlocker\logs\unlock-<date>-<time>.log` on Windows.

## What it does

1. **Temporary root** — deploys Tiramisu (kernel exploit, build `53145330037100520`) to the headset, or reuses an existing root (`adb shell` uid 0 / `su`).
2. **Bootloader + critical unlock** — talks to the live `keymaster64` TA through a bundled `cc_passthrough` bridge and writes the RPMB `OVR0` unlock flags using the proven stage-0 pivot + ROP write:
   - reads the OVR0 flags through the EL1 `rpmb_dump` helper first;
   - `0x1c -> 0x1d` (bootloader unlock) then `0x1d -> 0x1f` (critical unlock), skipping either step if its bit is already set, or the whole exploit if flags are already `0x1f`;
   - every ROP write is verified against both the ROP readback and an independent EL1 RPMB dump, and is reverted to the original sector bytes if verification fails.
3. **Android boot fix (/system)** — patches the 4 changed ext4 blocks of the active `system_<slot>` partition in place (patched `/system/bin/init` FBE keyring stub + `build.prop` debug/permissive props). Reads are hashed and verified first; the whole partition SHA-256 is checked before and after.
4. **Flash patched boot + vbmeta (and wipe on first unlock)** — reboots to fastboot with the safe `rb_bl` syscall helper (never plain `adb reboot`), checks `unlocked: yes` and `current-slot`, erases `misc` to clear any stale BCB, then flashes for the active slot:
   - `--disable-verity --disable-verification flash vbmeta_<slot>` (stock AVB0 image; fastboot sets flags to 3, disabling verity/verification for all chained partitions)
   - `flash vbmeta_system_<slot>` (stock AVB0 image)
   - `flash boot_<slot>` (patched boot image with `enforcing=0` cmdline and permissive recovery `init` for working recovery `adbd`)
   - on a first-time `locked -> unlocked` transition, erases `metadata`, `userdata`, and `vision` so Android formats them with fresh unlocked KeyMint keys on first boot
5. **Verify** — waits for `sys.boot_completed=1`, then checks root, slot, build, `ro.boot.flash.locked=0`, `ro.boot.verifiedbootstate=orange`, `ro.secure=0`, `ro.debuggable=1`, SELinux Permissive, encrypted crypto, `/metadata`/`/data`/`/vision` mounts, `enforcing=0` cmdline, and storage decryption.
6. **Cleanup** — removes the pushed helpers, Tiramisu files, logs and temporary patch files from `/data/local/tmp`.

Re-running the tool is safe: finished steps are detected and skipped. On an already fully patched headset it only verifies state and cleans up.

## Safety checks built in

- **Build locked**: refuses any device other than `Quest 3` on the two supported 5314 builds before changing anything.
- **No boot-chain flashing**: only `vbmeta_<slot>`, `vbmeta_system_<slot>`, `boot_<slot>`, and `misc` erase (plus `metadata`, `userdata`, and `vision` erase on a first-time locked -> unlocked transition) are touched; `xbl*`, `abl*`, `imagefv*`, `tz*`, `hyp*` are never written.
- **No relock**: the tool only sets unlock bits, never clears them.
- **Verified ROP writes**: stage-0 pivot, keymaster base and leaked pointers are cross-checked; write target must be sector 0 (`OVR0`, length `0xA28`, only header/flag bytes non-zero); only byte 8 may change; a failed check triggers one exact revert.
- **Verified system patch**: whole-partition SHA-256 must match the known 5314 stock image (or the patch blocks must already be patched); each of the 4 blocks is checked before and read back after writing; the final whole-partition SHA-256 must match the reference patched image.
- **Fastboot guard**: requires `unlocked: yes` in fastboot and matching `current-slot`; asserts `OKAY` for each flash step.
- **Cross-platform safe subprocess handling**: adb/fastboot output is captured via temp files (no inherited-pipe hangs on Linux or Windows).

## Troubleshooting

- **"Waiting for a Quest 3 in USB debugging mode..."** — make sure Developer Mode + USB Debugging are enabled, the cable supports data, and the headset screen is unlocked. On Linux, run `./quest3-unlocker.sh --setup` to verify udev rules for VIDs `2833` and `18d1`; on Windows, accept any USB driver prompt.
- **"adb: no permissions" / fastboot `no permissions` (Linux)** — run `./quest3-unlocker.sh --setup` to install `/etc/udev/rules.d/51-quest3.rules` and reload udev (works with both `systemd-udevd` and `eudev`), then replug the headset. On systems without udev (`mdev`/`devtmpfs`), run with your privilege escalator (`doas`/`sudo`/`su`).
- **"Headset is connected but USB debugging is not authorized"** — put on the headset and tap **Allow**.
- **"Tiramisu did not produce root"** — the tool prints the tail of `/data/local/tmp/tira_now.log`. Reboot the headset normally, unlock it, keep USB debugging authorized, and run again.
- **"does not match the expected 5314 stock image"** — the headset's `/system` is not the supported stock build. Nothing was written; do not force it.
- **"Android did not finish booting" / "booted into recovery" / fastboot interrupted** — boot into fastboot (if not already there) and re-run the tool with `--resume-fastboot` (add `--build <build>` if no saved state exists, and add `--wipe` if resuming a first-time locked -> unlocked transition whose data was not yet wiped), and check the log file.

## Building from source

The source tree in this repository (and in `Quest3Unlocker-source.zip`) contains all bundled device binaries and image assets needed to rebuild the standalone binary on Linux or Windows.

Linux:

```sh
./quest3-unlocker.sh --setup --no-pause
.venv/bin/python -m pip install -r requirements-build.txt
.venv/bin/python build.py         # builds dist/Quest3Unlocker
./dist/Quest3Unlocker --check
```

Windows:

```powershell
# Python 3.14 x64
python -m pip install -r requirements-build.txt   # pyinstaller, unicorn, lief

python src\main.py --check        # offline self-test from source
python build.py                   # builds dist\Quest3Unlocker.exe
dist\Quest3Unlocker.exe --check   # self-test of the built exe
```

Tested build environment: Python 3.14.7 x64, PyInstaller 6.22.3, Unicorn 2.1.4, LIEF 1.0.0 (Windows x64).

The scripts in `tools/` are optional asset-regeneration helpers and are not needed to build or run the tool:

- `tools/prep_images.py` regenerates `src/assets/images/` (zlib-compressed patched boot images per supported build, stock vbmeta images, `manifest.json`) from the original image dumps.
- `tools/gen_syspatch.py` regenerates `src/assets/syspatch.json` from the stock/patched system image dumps.

Both expect the original dumps in a local `dumps/` directory (override with the `Q3_DIAG` / `Q3_DUMPS` environment variables, or pass explicit paths to `gen_syspatch.py`). Those raw dumps are not part of the repository; the generated data they produce is already committed under `src/assets/` and checked by the self-test.

## Project layout

```
quest3-unlocker/
  quest3-unlocker.sh       POSIX sh Linux launcher (auto-bootstraps Python / venv)
  build.py                 PyInstaller one-file build script (Linux & Windows)
  requirements-build.txt   Python build dependencies
  README.md
  THIRD_PARTY_NOTICES.md
  src/
    main.py                console UI, argument handling, logging
    linux_env.py           Linux/cross-platform detection, dependency audit, setup & source build fallback
    unlock_core.py         adb/fastboot plumbing, Tiramisu root, RPMB dump, syspatch, flashing, verification, cleanup
    rop_unlock.py          keymaster64 TCP bridge client, stage-0 probe, OVR0 ROP read/write + revert
    selftest.py            offline self-test (assets, hashes, ROP builders)
    assets/
      bin/                 adb.exe, fastboot.exe, AdbWinApi.dll, AdbWinUsbApi.dll, libwinpthread-1.dll
      tiramisu/            libtiramisu.so, tiramisu-root, ksud, kernelsu-quest.ko, SukiSU_Nova.apk
      device/              cc_passthrough, rpmb_dump, rb_bl
      images/              boot_<build>_p2.img.zlib, vbmeta_<build>_stock.img, vbmeta_system_<build>_stock.img, manifest.json
      syspatch.json        per-build 4-block system patch delta (before/after blocks + hashes)
    tw/                    patched copies of the keymaster/libqsee chain builder modules + runtime data
  tools/
    gen_syspatch.py        builds/validates syspatch.json
    prep_images.py         prepares images/ + manifest.json
```

The release executable is built to `dist\Quest3Unlocker.exe` (ignored by git; attached to the GitHub release instead).

## Reference hashes

| Asset | Size | SHA-256 |
| --- | --- | --- |
| `Quest3Unlocker.exe` (v1.0.0) | 128,996,081 | `4684805574cfaf342660cef89f837d27f28eca9bf76a23abfef2ebe5e1894532` |
| Patched boot, `53145330044500520` (`boot_53145330044500520_p2.img`) | 100,663,296 | `e491286fbbb0f75bbdc364d45a98ed30507f3db67c467e79ae674448f6715cb3` |
| Patched boot, `53145330037100520` (`boot_53145330037100520_p2.img`) | 100,663,296 | `70e5658327dfe65153e13fe99338d73fc1c582f27e4acfbf988b65b60b126538` |
| Stock vbmeta (`53145330044500520`) | 65,536 | `7abdb4dc6b79600f...` (flags 0, flashed with disable flags -> 3) |
| Stock vbmeta_system (`53145330044500520`) | 65,536 | `da485dea6c851afb...` |
| Stock vbmeta (`53145330037100520`) | 65,536 | `cf651c7f6efc155b...` |
| Stock vbmeta_system (`53145330037100520`) | 65,536 | `8a421bc3ed130c9a...` |
| Stock `/system` `53145330044500520` / final | 961,753,088 | `1bdda87cdb71922a...` / `49d497814adef5a7...` |
| Stock `/system` `53145330037100520` / final | 961,753,088 | `f02efbd8ccd5ecbe...` / `32ce24bb519ab1be...` |

Full hashes are in `src/assets/images/manifest.json` and `src/assets/syspatch.json`.

## Third-party components and license

Quest3Unlocker bundles unmodified third-party binaries (Android Platform-Tools, Tiramisu/KernelSU components, SukiSU, and the Python libraries frozen into the exe). They remain under their own upstream licenses — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The original Quest3Unlocker code and assets in this repository are (c) GoshaByte; no separate license file is included.
