# Third-party components

Quest3Unlocker is originally by **GoshaByte** (https://github.com/GoshaByte/Quest3Unlocker).
This fork (https://github.com/meewene/Quest3Unlocker) preserves all upstream attribution and notices.

Quest3Unlocker bundles unmodified third-party binaries and uses third-party libraries. They remain
under their own upstream licenses and are not covered by any license that may be applied to the
Quest3Unlocker code.

## Bundled binaries

| Component | Where | Upstream / license |
| --- | --- | --- |
| Android SDK Platform-Tools (`adb.exe`, `fastboot.exe`, `AdbWinApi.dll`, `AdbWinUsbApi.dll`) | `src/assets/bin/` | https://developer.android.com/tools/releases/platform-tools — Apache License 2.0 |
| MinGW-w64 winpthreads (`libwinpthread-1.dll`, shipped with Windows Platform-Tools) | `src/assets/bin/` | https://www.mingw-w64.org — MIT / BSD-3-Clause-style (`winpthreads` license) |
| Tiramisu / KernelSU components (`libtiramisu.so`, `tiramisu-root`, `ksud`, `kernelsu-quest.ko`) | `src/assets/tiramisu/` | Tiramisu / KernelSU ecosystem; see the upstream projects for source and licenses |
| SukiSU Ultra (`SukiSU_Nova.apk`) | `src/assets/tiramisu/` | https://sukisu.org — SukiSU project |

## Runtime and build dependencies

Installed via pip / `--setup` when running from source, or bundled into standalone executables by `build.py`:

| Component | Role | Upstream / license |
| --- | --- | --- |
| Unicorn Engine (`unicorn`, native `libunicorn`/`unicorn.dll`) | runtime & build dependency | https://www.unicorn-engine.org — GPL-2.0 |
| LIEF (`lief`) | runtime & build dependency | https://lief.re — Apache License 2.0 |
| PyInstaller (bootloader bundled into standalone binaries) | optional build dependency | https://pyinstaller.org — GPL-2.0 with bootloader exception |

## Optional Linux setup downloads

Not bundled in this repository; fetched on demand only when running `./quest3-unlocker.sh --setup` or `--from-source` on Linux:

| Component | Role | Upstream / license |
| --- | --- | --- |
| Android SDK Platform-Tools for Linux | fallback `adb`/`fastboot` binary install | https://developer.android.com/tools/releases/platform-tools — Apache License 2.0 |
| `nmeum/android-tools` | `--from-source` `adb`/`fastboot` build | https://github.com/nmeum/android-tools — Apache License 2.0 |
| CPython source | fallback Python build when no package manager is present | https://www.python.org — Python Software Foundation License |

If you redistribute a standalone binary (`Quest3Unlocker.exe` / `Quest3Unlocker`) or a source
archive, keep the upstream license notices for the components listed above.
