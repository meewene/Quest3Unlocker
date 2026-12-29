import glob
import importlib
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import urllib.request
import zipfile

try:
    import grp
    import pwd
except ImportError:
    grp = None
    pwd = None

PORT = 39527
QUEST_USB_VIDS = ('2833', '18d1')
PLATFORM_TOOLS_URL = 'https://dl.google.com/android/repository/platform-tools-latest-linux.zip'
ANDROID_TOOLS_VER = '35.0.2'
ANDROID_TOOLS_SRC_URL = (
    'https://github.com/nmeum/android-tools/releases/download/%s/android-tools-%s.tar.xz'
    % (ANDROID_TOOLS_VER, ANDROID_TOOLS_VER)
)
GET_PIP_URL = 'https://bootstrap.pypa.io/get-pip.py'
PINNED_PY_DEPS = ('unicorn==2.1.4', 'lief==1.0.0')
REQUIRED_STDLIB = (
    'argparse', 'base64', 'collections', 'ctypes', 'datetime', 'hashlib',
    'json', 'os', 're', 'shutil', 'socket', 'struct', 'subprocess', 'sys',
    'tempfile', 'time', 'traceback', 'zlib',
)
MIN_DATA_BYTES = 250 * 1024 * 1024
MIN_TMP_BYTES = 32 * 1024 * 1024
UDEV_RULE_PATH = '/etc/udev/rules.d/51-quest3.rules'
ANDROID_BUILD_PKGS = (
    'protobuf', 'libzstd', 'liblz4', 'libbrotlidec', 'libbrotlienc',
    'libpcre2-8', 'zlib', 'fmt',
)


def is_linux():
    return sys.platform.startswith('linux')


def is_windows():
    return os.name == 'nt'


def default_app_data_dir(create=False):
    if is_windows():
        base = os.environ.get('LOCALAPPDATA') or os.path.expanduser('~')
        d = os.path.join(base, 'Quest3Unlocker')
    else:
        xdg = os.environ.get('XDG_DATA_HOME', '')
        if xdg and os.path.isabs(xdg):
            d = os.path.join(xdg, 'Quest3Unlocker')
        else:
            d = os.path.join(os.path.expanduser('~'), '.local', 'share', 'Quest3Unlocker')
    if create:
        os.makedirs(d, exist_ok=True)
    return d


def pylibs_dir(data_dir=None):
    return os.path.join(data_dir or default_app_data_dir(), 'pylibs')


def platform_tools_dir(data_dir=None):
    return os.path.join(data_dir or default_app_data_dir(), 'platform-tools')


def preferred_venv_dir(res_root=None, data_dir=None):
    data = data_dir or default_app_data_dir()
    if res_root and not getattr(sys, 'frozen', False):
        repo = os.path.dirname(os.path.abspath(res_root))
        if os.path.isdir(repo) and os.access(repo, os.W_OK):
            return os.path.join(repo, '.venv')
    return os.path.join(data, 'venv')


def find_venv_pythons(res_root=None, data_dir=None):
    cands = []
    if res_root and not getattr(sys, 'frozen', False):
        repo = os.path.dirname(os.path.abspath(res_root))
        cands.append(os.path.join(repo, '.venv', 'bin', 'python'))
        cands.append(os.path.join(repo, '.venv', 'bin', 'python3'))
    data = data_dir or default_app_data_dir()
    cands.append(os.path.join(data, 'venv', 'bin', 'python'))
    cands.append(os.path.join(data, 'venv', 'bin', 'python3'))
    seen = set()
    out = []
    for p in cands:
        ap = os.path.abspath(p)
        if ap in seen:
            continue
        seen.add(ap)
        if os.path.isfile(ap) and os.access(ap, os.X_OK):
            out.append(ap)
    return out


def is_pe_binary(path):
    try:
        with open(path, 'rb') as f:
            return f.read(2) == b'MZ'
    except OSError:
        return False


def format_cmd(argv):
    return ' '.join(shlex.quote(str(a)) for a in argv)


def _run_quick(cmd, timeout=15):
    tmp = tempfile.mkdtemp(prefix='q3_chk_')
    p_out = os.path.join(tmp, 'out.txt')
    p_err = os.path.join(tmp, 'err.txt')
    try:
        with open(p_out, 'wb') as out_f, open(p_err, 'wb') as err_f:
            try:
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out_f, stderr=err_f)
            except OSError as e:
                return -998, '', str(e)
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
                return -999, '', 'timeout'
        with open(p_out, 'rb') as f:
            out = f.read().decode('utf-8', 'replace')
        with open(p_err, 'rb') as f:
            err = f.read().decode('utf-8', 'replace')
        return rc, out, err
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def detect_arch():
    m = platform.machine().lower()
    if m in ('amd64', 'x86_64'):
        return 'x86_64'
    if m in ('arm64', 'aarch64'):
        return 'aarch64'
    return m


def detect_libc():
    if not is_linux():
        return 'unknown'
    lib, _ = platform.libc_ver()
    if lib and 'glibc' in lib.lower():
        return 'glibc'
    if glob.glob('/lib/ld-musl-*.so*') or glob.glob('/usr/lib/ld-musl-*.so*'):
        if not glob.glob('/lib*/libc.so.6') and not glob.glob('/usr/lib*/libc.so.6'):
            return 'musl'
    rc, out, err = _run_quick(['ldd', '--version'], timeout=5)
    txt = (out + '\n' + err).lower()
    if 'musl' in txt:
        return 'musl'
    if 'glibc' in txt or 'gnu libc' in txt:
        return 'glibc'
    return 'unknown'


def detect_distro_id(os_release_path='/etc/os-release'):
    if not os.path.exists(os_release_path):
        return ''
    try:
        with open(os_release_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                line = line.strip()
                if line.startswith('ID='):
                    return line.split('=', 1)[1].strip().strip('"').strip("'").lower()
    except OSError:
        pass
    return ''


def detect_escalator(which=shutil.which, exists=os.path.exists, euid=None):
    if euid is None:
        euid = os.geteuid() if hasattr(os, 'geteuid') else 1000
    if euid == 0:
        return {'name': 'root', 'bin': None}
    doas_bin = which('doas')
    if doas_bin and (exists('/etc/doas.conf') or exists('/usr/local/etc/doas.conf')):
        return {'name': 'doas', 'bin': doas_bin}
    sudo_bin = which('sudo')
    if sudo_bin and (exists('/etc/sudoers') or exists('/etc/sudoers.d')):
        return {'name': 'sudo', 'bin': sudo_bin}
    for name in ('doas', 'sudo', 'run0', 'pkexec', 'dzdo', 'please', 'pfexec', 'su'):
        b = which(name)
        if b:
            return {'name': name, 'bin': b}
    return {'name': None, 'bin': None}


PRIV_PATH_PREFIX = 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH; export PATH; '


def build_privileged_cmd(argv, esc=None):
    if esc is None:
        esc = detect_escalator()
    name = esc.get('name')
    if name == 'root':
        return list(argv)
    if not name or not esc.get('bin'):
        return None
    if name == 'su':
        return [esc['bin'], 'root', '-c', PRIV_PATH_PREFIX + format_cmd(argv)]
    return [esc['bin']] + list(argv)


def build_privileged_shell_cmd(script, esc=None):
    if esc is None:
        esc = detect_escalator()
    name = esc.get('name')
    if name == 'root':
        return ['/bin/sh', '-c', script]
    if not name or not esc.get('bin'):
        return None
    if name == 'su':
        return [esc['bin'], 'root', '-c', PRIV_PATH_PREFIX + script]
    return [esc['bin'], '/bin/sh', '-c', script]


def detect_package_manager(which=shutil.which, exists=os.path.exists, distro_id=None):
    if distro_id is None:
        distro_id = detect_distro_id()

    if exists('/run/ostree-booted') and which('rpm-ostree'):
        return {
            'name': 'rpm-ostree',
            'bin': which('rpm-ostree'),
            'auto_install': False,
            'needs_root': True,
            'packages': {
                'android_tools': ['android-tools'],
                'python3': ['python3'],
                'python_venv': [],
                'python_pip': ['python3-pip'],
                'python_dev': ['python3-devel'],
                'build_base': ['gcc', 'gcc-c++', 'make', 'cmake', 'pkgconf-pkg-config'],
                'android_build_deps': [
                    'gcc', 'gcc-c++', 'make', 'cmake', 'pkgconf-pkg-config', 'golang', 'perl',
                    'protobuf-devel', 'protobuf-compiler', 'brotli-devel', 'libzstd-devel',
                    'lz4-devel', 'pcre2-devel', 'fmt-devel', 'zlib-devel', 'libusb1-devel',
                ],
            },
            'install_cmd': lambda pkgs: ['rpm-ostree', 'install'] + list(pkgs),
            'shell_install': False,
        }

    specs = [
        (
            'apt-get',
            'apt',
            True,
            True,
            {
                'android_tools': ['adb', 'fastboot'],
                'python3': ['python3'],
                'python_venv': ['python3-venv'],
                'python_pip': ['python3-pip'],
                'python_dev': ['python3-dev'],
                'build_base': ['build-essential', 'cmake', 'pkg-config'],
                'android_build_deps': [
                    'build-essential', 'cmake', 'pkg-config', 'golang-go', 'perl',
                    'libprotobuf-dev', 'protobuf-compiler', 'libbrotli-dev', 'libzstd-dev',
                    'liblz4-dev', 'libpcre2-dev', 'libfmt-dev', 'zlib1g-dev', 'libusb-1.0-0-dev',
                ],
            },
            lambda pkgs: 'apt-get update && apt-get install -y ' + format_cmd(pkgs),
            True,
        ),
        (
            'pacman',
            'pacman',
            True,
            True,
            {
                'android_tools': ['android-tools'],
                'python3': ['python'],
                'python_venv': [],
                'python_pip': ['python-pip'],
                'python_dev': [],
                'build_base': ['base-devel', 'cmake', 'pkgconf'],
                'android_build_deps': [
                    'base-devel', 'cmake', 'pkgconf', 'go', 'perl', 'protobuf',
                    'brotli', 'zstd', 'lz4', 'pcre2', 'fmt', 'zlib', 'libusb',
                ],
            },
            lambda pkgs: ['pacman', '-S', '--needed'] + list(pkgs),
            False,
        ),
        (
            'dnf',
            'dnf',
            True,
            True,
            {
                'android_tools': ['android-tools'],
                'python3': ['python3'],
                'python_venv': [],
                'python_pip': ['python3-pip'],
                'python_dev': ['python3-devel'],
                'build_base': ['gcc', 'gcc-c++', 'make', 'cmake', 'pkgconf-pkg-config'],
                'android_build_deps': [
                    'gcc', 'gcc-c++', 'make', 'cmake', 'pkgconf-pkg-config', 'golang', 'perl',
                    'protobuf-devel', 'protobuf-compiler', 'brotli-devel', 'libzstd-devel',
                    'lz4-devel', 'pcre2-devel', 'fmt-devel', 'zlib-devel', 'libusb1-devel',
                ],
            },
            lambda pkgs: ['dnf', 'install', '-y'] + list(pkgs),
            False,
        ),
        (
            'yum',
            'yum',
            True,
            True,
            {
                'android_tools': ['android-tools'],
                'python3': ['python3'],
                'python_venv': [],
                'python_pip': ['python3-pip'],
                'python_dev': ['python3-devel'],
                'build_base': ['gcc', 'gcc-c++', 'make', 'cmake', 'pkgconfig'],
                'android_build_deps': [
                    'gcc', 'gcc-c++', 'make', 'cmake', 'pkgconfig', 'golang', 'perl',
                    'protobuf-devel', 'protobuf-compiler', 'brotli-devel', 'libzstd-devel',
                    'lz4-devel', 'pcre2-devel', 'fmt-devel', 'zlib-devel', 'libusb1-devel',
                ],
            },
            lambda pkgs: ['yum', 'install', '-y'] + list(pkgs),
            False,
        ),
        (
            'zypper',
            'zypper',
            True,
            True,
            {
                'android_tools': ['android-tools'],
                'python3': ['python3'],
                'python_venv': [],
                'python_pip': ['python3-pip'],
                'python_dev': ['python3-devel'],
                'build_base': ['gcc', 'gcc-c++', 'make', 'cmake', 'pkg-config'],
                'android_build_deps': [
                    'gcc', 'gcc-c++', 'make', 'cmake', 'pkg-config', 'go', 'perl',
                    'protobuf-devel', 'libbrotli-devel', 'libzstd-devel', 'liblz4-devel',
                    'pcre2-devel', 'fmt-devel', 'zlib-devel', 'libusb-1_0-devel',
                ],
            },
            lambda pkgs: ['zypper', 'install', '-y'] + list(pkgs),
            False,
        ),
        (
            'emerge',
            'emerge',
            True,
            True,
            {
                'android_tools': ['dev-util/android-tools'],
                'python3': ['dev-lang/python'],
                'python_venv': [],
                'python_pip': ['dev-python/pip'],
                'python_dev': [],
                'build_base': ['dev-build/cmake', 'virtual/pkgconfig'],
                'android_build_deps': [
                    'dev-build/cmake', 'virtual/pkgconfig', 'dev-lang/go', 'dev-lang/perl',
                    'dev-libs/protobuf', 'app-arch/brotli', 'app-arch/zstd', 'app-arch/lz4',
                    'dev-libs/libpcre2', 'dev-libs/libfmt', 'sys-libs/zlib', 'virtual/libusb',
                ],
            },
            lambda pkgs: ['emerge', '--ask=n', '--noreplace'] + list(pkgs),
            False,
        ),
        (
            'xbps-install',
            'xbps',
            True,
            True,
            {
                'android_tools': ['android-tools'],
                'python3': ['python3'],
                'python_venv': [],
                'python_pip': ['python3-pip'],
                'python_dev': ['python3-devel'],
                'build_base': ['base-devel', 'cmake', 'pkg-config'],
                'android_build_deps': [
                    'base-devel', 'cmake', 'pkg-config', 'go', 'perl', 'protobuf-devel',
                    'brotli-devel', 'zstd-devel', 'lz4-devel', 'pcre2-devel', 'fmt-devel',
                    'zlib-devel', 'libusb-devel',
                ],
            },
            lambda pkgs: ['xbps-install', '-Sy'] + list(pkgs),
            False,
        ),
        (
            'apk',
            'apk',
            True,
            True,
            (
                {
                    'android_tools': ['android-tools'],
                    'python3': ['python'],
                    'python_venv': [],
                    'python_pip': ['python-pip'],
                    'python_dev': ['python-devel'],
                    'build_base': ['base-devel', 'cmake', 'pkgconf'],
                    'android_build_deps': [
                        'base-devel', 'cmake', 'pkgconf', 'go', 'perl', 'protobuf-devel',
                        'brotli-devel', 'zstd-devel', 'lz4-devel', 'pcre2-devel', 'fmt-devel',
                        'zlib-ng-compat-devel', 'libusb-devel',
                    ],
                }
                if distro_id == 'chimera'
                else {
                    'android_tools': ['android-tools'],
                    'python3': ['python3'],
                    'python_venv': [],
                    'python_pip': ['py3-pip'],
                    'python_dev': ['python3-dev'],
                    'build_base': ['build-base', 'cmake', 'pkgconf'],
                    'android_build_deps': [
                        'build-base', 'cmake', 'pkgconf', 'go', 'perl', 'protobuf-dev',
                        'brotli-dev', 'zstd-dev', 'lz4-dev', 'pcre2-dev', 'fmt-dev',
                        'zlib-dev', 'libusb-dev',
                    ],
                }
            ),
            lambda pkgs: ['apk', 'add'] + list(pkgs),
            False,
        ),
        (
            'eopkg',
            'eopkg',
            True,
            True,
            {
                'android_tools': ['android-tools'],
                'python3': ['python3'],
                'python_venv': [],
                'python_pip': ['pip'],
                'python_dev': ['python3-devel'],
                'build_base': ['cmake', 'pkg-config'],
                'android_build_deps': [
                    'cmake', 'pkg-config', 'golang', 'perl', 'protobuf-devel',
                    'brotli-devel', 'zstd-devel', 'lz4-devel', 'pcre2-devel',
                    'fmt-devel', 'zlib-devel', 'libusb-devel',
                ],
            },
            lambda pkgs: ['eopkg', 'install', '-y'] + list(pkgs),
            False,
        ),
        (
            'urpmi',
            'urpmi',
            True,
            True,
            {
                'android_tools': ['android-tools'],
                'python3': ['python3'],
                'python_venv': [],
                'python_pip': ['python3-pip'],
                'python_dev': ['python3-devel'],
                'build_base': ['gcc', 'gcc-c++', 'make', 'cmake', 'pkgconfig'],
                'android_build_deps': ['gcc', 'gcc-c++', 'make', 'cmake', 'pkgconfig', 'golang', 'perl'],
            },
            lambda pkgs: ['urpmi', '--auto'] + list(pkgs),
            False,
        ),
        (
            'swupd',
            'swupd',
            True,
            True,
            {
                'android_tools': ['android-tools'],
                'python3': ['python3-basic'],
                'python_venv': [],
                'python_pip': ['python3-basic'],
                'python_dev': ['c-basic'],
                'build_base': ['c-basic', 'dev-utils'],
                'android_build_deps': ['c-basic', 'dev-utils', 'go-basic'],
            },
            lambda pkgs: ['swupd', 'bundle-add'] + list(pkgs),
            False,
        ),
        (
            'nix-shell',
            'nix',
            False,
            False,
            {
                'android_tools': ['android-tools'],
                'python3': ['python3'],
                'python_venv': [],
                'python_pip': ['python3Packages.pip'],
                'python_dev': [],
                'build_base': ['cmake', 'gnumake', 'gcc', 'pkg-config'],
                'android_build_deps': ['android-tools'],
            },
            lambda pkgs: ['nix-shell', '-p'] + list(pkgs),
            False,
        ),
        (
            'guix',
            'guix',
            False,
            False,
            {
                'android_tools': ['adb', 'fastboot'],
                'python3': ['python'],
                'python_venv': [],
                'python_pip': ['python-pip'],
                'python_dev': [],
                'build_base': ['gcc-toolchain', 'cmake', 'gnu-make', 'pkg-config'],
                'android_build_deps': ['adb', 'fastboot'],
            },
            lambda pkgs: ['guix', 'shell'] + list(pkgs),
            False,
        ),
    ]

    for binary, name, auto_install, needs_root, pkgs, cmd_fn, shell_install in specs:
        b = which(binary)
        if b:
            return {
                'name': name,
                'bin': b,
                'auto_install': auto_install,
                'needs_root': needs_root,
                'packages': pkgs,
                'install_cmd': cmd_fn,
                'shell_install': shell_install,
            }
    return None


def pm_install_command(pm, roles, esc=None):
    if not pm:
        return None, None
    pkgs = []
    for role in roles:
        for p in pm['packages'].get(role, []):
            if p not in pkgs:
                pkgs.append(p)
    if not pkgs:
        return None, None
    raw = pm['install_cmd'](pkgs)
    if pm['needs_root']:
        if pm['shell_install']:
            cmd = build_privileged_shell_cmd(raw, esc)
        else:
            cmd = build_privileged_cmd(raw, esc)
        if cmd is None:
            return None, raw if isinstance(raw, str) else format_cmd(raw)
        return cmd, format_cmd(cmd)
    if isinstance(raw, str):
        return ['/bin/sh', '-c', raw], raw
    return raw, format_cmd(raw)


def detect_device_manager(which=shutil.which, isdir=os.path.isdir, exists=os.path.exists):
    if isdir('/etc/udev/rules.d') or which('udevadm'):
        return 'udev'
    if exists('/etc/mdev.conf') or which('mdev') or which('mdevd'):
        return 'mdev'
    return 'devtmpfs'


def detect_seat_uaccess(isdir=os.path.isdir):
    return isdir('/run/systemd/seats')


def resolve_host_tool(name, res_root=None, data_dir=None, which=shutil.which):
    env_key = 'Q3_' + name.upper()
    env_val = os.environ.get(env_key)
    if env_val and os.path.isfile(env_val):
        return env_val

    if is_windows():
        if res_root:
            p = os.path.join(res_root, 'assets', 'bin', name + '.exe')
            if os.path.isfile(p):
                return p
        return which(name)

    cands = []
    if res_root:
        cands.append(os.path.join(res_root, 'assets', 'bin', 'linux', name))
        cands.append(os.path.join(res_root, 'assets', 'bin', name))
    cands.append(os.path.join(platform_tools_dir(data_dir), name))
    w = which(name)
    if w:
        cands.append(w)
    home = os.path.expanduser('~')
    cands.extend([
        os.path.join('/usr/local/bin', name),
        os.path.join('/usr/bin', name),
        os.path.join(home, '.local', 'bin', name),
        os.path.join(home, 'Android', 'Sdk', 'platform-tools', name),
        os.path.join(home, 'Android', 'platform-tools', name),
    ])
    seen = set()
    for p in cands:
        if not p:
            continue
        ap = os.path.abspath(p)
        if ap in seen:
            continue
        seen.add(ap)
        if os.path.isfile(ap) and os.access(ap, os.X_OK) and not is_pe_binary(ap):
            return ap
    return None


def check_adb_binary(path):
    if not path or not os.path.isfile(path):
        return False, 'adb binary not found'
    if not is_windows() and (not os.access(path, os.X_OK) or is_pe_binary(path)):
        return False, '%s is not an executable Linux binary' % path
    rc, out, err = _run_quick([path, '--version'], timeout=10)
    txt = (out + '\n' + err).strip()
    if rc != 0:
        return False, 'adb --version failed (rc=%s): %s' % (rc, txt[-240:])
    first = txt.splitlines()[0] if txt else 'adb'
    return True, first


def check_fastboot_binary(path):
    if not path or not os.path.isfile(path):
        return False, 'fastboot binary not found', False
    if not is_windows() and (not os.access(path, os.X_OK) or is_pe_binary(path)):
        return False, '%s is not an executable Linux binary' % path, False
    rc, out, err = _run_quick([path, '--version'], timeout=10)
    txt = (out + '\n' + err).strip()
    if rc != 0:
        return False, 'fastboot --version failed (rc=%s): %s' % (rc, txt[-240:]), False
    ver = txt.splitlines()[0] if txt else 'fastboot'
    hrc, hout, herr = _run_quick([path, '--help'], timeout=10)
    htxt = hout + '\n' + herr
    has_verity = '--disable-verity' in htxt
    has_verify = '--disable-verification' in htxt
    if hrc not in (0, 1) or not (has_verity and has_verify):
        missing = [f for f, ok in (('--disable-verity', has_verity), ('--disable-verification', has_verify)) if not ok]
        return False, '%s lacks required flag(s): %s' % (ver, ', '.join(missing)), False
    return True, ver, True


def current_user_context():
    euid = os.geteuid() if hasattr(os, 'geteuid') else 1000
    username = ''
    if pwd is not None:
        try:
            username = pwd.getpwuid(euid).pw_name
        except KeyError:
            pass
    if not username:
        username = os.environ.get('USER', '')
    active_gids = set()
    if hasattr(os, 'getgroups'):
        try:
            active_gids.update(os.getgroups())
        except OSError:
            pass
    if hasattr(os, 'getgid'):
        active_gids.add(os.getgid())
    member_groups = set()
    if grp is not None and username:
        try:
            for g in grp.getgrall():
                if username in g.gr_mem or g.gr_gid in active_gids:
                    member_groups.add(g.gr_name)
        except OSError:
            pass
    return {
        'euid': euid,
        'username': username,
        'active_gids': active_gids,
        'member_groups': member_groups,
    }


def _group_gid(name):
    if grp is None:
        return None
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


def find_connected_usb_devices(vids=QUEST_USB_VIDS, sys_usb='/sys/bus/usb/devices', dev_usb='/dev/bus/usb'):
    found = []
    if not os.path.isdir(sys_usb):
        return found
    want = {v.lower() for v in vids}
    try:
        entries = sorted(os.listdir(sys_usb))
    except OSError:
        return found
    for entry in entries:
        d = os.path.join(sys_usb, entry)
        vfile = os.path.join(d, 'idVendor')
        if not os.path.isfile(vfile):
            continue
        try:
            with open(vfile, 'r', encoding='ascii', errors='ignore') as f:
                vid = f.read().strip().lower()
            if vid not in want:
                continue
            with open(os.path.join(d, 'idProduct'), 'r', encoding='ascii', errors='ignore') as f:
                pid = f.read().strip().lower()
            with open(os.path.join(d, 'busnum'), 'r', encoding='ascii') as f:
                bus = int(f.read().strip())
            with open(os.path.join(d, 'devnum'), 'r', encoding='ascii') as f:
                dev = int(f.read().strip())
        except (OSError, ValueError):
            continue
        node = os.path.join(dev_usb, '%03d' % bus, '%03d' % dev)
        rw = os.path.exists(node) and os.access(node, os.R_OK | os.W_OK)
        found.append({'vid': vid, 'pid': pid, 'devnode': node, 'rw': rw})
    return found


def _iter_udev_lines(path):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            buf = ''
            for raw in f:
                s = raw.strip()
                if not s or s.startswith('#'):
                    continue
                if s.endswith('\\'):
                    buf += s[:-1] + ' '
                    continue
                if buf:
                    s = buf + s
                    buf = ''
                yield s
            if buf:
                yield buf
    except OSError:
        return


def _line_grants_access(line, user_ctx, uaccess_active, group_gid_fn, mode_re, owner_re, group_re, uaccess_re):
    granted = False
    pending_groups = set()
    uaccess_inactive = False
    mm = mode_re.search(line)
    if mm and int(mm.group(1)[2]) >= 6:
        granted = True
    mo = owner_re.search(line)
    if mo and user_ctx.get('username') and mo.group(1) == user_ctx['username']:
        if not mm or int(mm.group(1)[0]) >= 6:
            granted = True
    mg = group_re.search(line)
    if mg:
        gname = mg.group(1)
        gid = group_gid_fn(gname)
        if gid is not None and gid in user_ctx.get('active_gids', set()):
            if not mm or int(mm.group(1)[1]) >= 6:
                granted = True
        elif gname in user_ctx.get('member_groups', set()):
            pending_groups.add(gname)
    if uaccess_re.search(line):
        if uaccess_active:
            granted = True
        else:
            uaccess_inactive = True
    return granted, pending_groups, uaccess_inactive


def check_udev_rules(
    vids=QUEST_USB_VIDS,
    rule_dirs=('/etc/udev/rules.d', '/run/udev/rules.d', '/usr/lib/udev/rules.d', '/lib/udev/rules.d'),
    user_ctx=None,
    uaccess_active=None,
    group_gid_fn=_group_gid,
):
    if user_ctx is None:
        user_ctx = current_user_context()
    if uaccess_active is None:
        uaccess_active = detect_seat_uaccess()
    want = {v.lower() for v in vids}
    covered = set()
    matched_files = set()
    pending_groups = set()
    uaccess_only_vids = set()

    vid_re = re.compile(r'ATTRS?\{idVendor\}\s*==\s*"([0-9a-fA-F]{4})"')
    vid_ne_re = re.compile(r'ATTRS?\{idVendor\}\s*!=\s*"([0-9a-fA-F]{4})"\s*,\s*GOTO\s*=\s*"([^"]+)"')
    label_re = re.compile(r'LABEL\s*=\s*"([^"]+)"')
    pid_re = re.compile(r'ATTRS?\{idProduct\}\s*==\s*"([0-9a-fA-F]{4})"')
    subsys_eq_re = re.compile(r'SUBSYSTEMS?\s*==\s*"([^"]+)"')
    subsys_ne_re = re.compile(r'SUBSYSTEMS?\s*!=\s*"([^"]+)"\s*,\s*GOTO\s*=\s*"([^"]+)"')
    kernel_non_usb_re = re.compile(r'KERNEL\s*==\s*"(?:hidraw|tty|input|video|sound|net|block)[^"]*"')
    action_remove_re = re.compile(r'ACTION\s*==\s*"remove"')
    goto_adb_re = re.compile(r'GOTO\s*=\s*"(user|adb|adbfast|adbmtp|adbptp|adbrndis|adbcdc|adbuvc|adbmass|adbmidi|adbaud|android_usb_rule_match)"')
    mode_re = re.compile(r'MODE\s*:?=\s*"?0?([0-7]{3})"?')
    owner_re = re.compile(r'OWNER\s*:?=\s*"([^"]+)"')
    group_re = re.compile(r'GROUP\s*:?=\s*"([^"]+)"')
    uaccess_re = re.compile(r'TAG\s*\+?=\s*"uaccess"')

    def _line_targets_non_usb(rule_line):
        if action_remove_re.search(rule_line) or kernel_non_usb_re.search(rule_line):
            return True
        for ss in subsys_eq_re.findall(rule_line):
            if ss.lower() != 'usb':
                return True
        return False

    seen_dirs = set()
    for rdir in rule_dirs:
        if not os.path.isdir(rdir):
            continue
        rreal = os.path.realpath(rdir)
        if rreal in seen_dirs:
            continue
        seen_dirs.add(rreal)
        try:
            files = sorted(f for f in os.listdir(rdir) if f.endswith('.rules'))
        except OSError:
            continue
        for fname in files:
            fpath = os.path.join(rdir, fname)
            lines = list(_iter_udev_lines(fpath))
            adb_user_grants = False
            adb_user_pending = set()
            adb_user_uaccess_inactive = False
            for line in lines:
                if 'ENV{adb_user}=="yes"' in line:
                    g, pg, ui = _line_grants_access(
                        line, user_ctx, uaccess_active, group_gid_fn,
                        mode_re, owner_re, group_re, uaccess_re,
                    )
                    if g:
                        adb_user_grants = True
                    adb_user_pending.update(pg)
                    if ui:
                        adb_user_uaccess_inactive = True

            cur_block_vid = None
            cur_block_end_label = None
            skip_end_label = None
            for line in lines:
                ml = label_re.search(line)
                if ml:
                    lbl = ml.group(1)
                    if skip_end_label and lbl == skip_end_label:
                        skip_end_label = None
                        continue
                    if cur_block_end_label and lbl == cur_block_end_label:
                        cur_block_vid = None
                        cur_block_end_label = None
                        continue
                if skip_end_label:
                    continue
                msne = subsys_ne_re.search(line)
                if msne and msne.group(1).lower() != 'usb':
                    skip_end_label = msne.group(2)
                    continue
                mne = vid_ne_re.search(line)
                if mne:
                    cand_vid = mne.group(1).lower()
                    cur_block_vid = cand_vid if cand_vid in want else None
                    cur_block_end_label = mne.group(2) if cur_block_vid else None
                    continue
                if cur_block_vid:
                    if pid_re.search(line) or _line_targets_non_usb(line):
                        continue
                    if 'ENV{adb_user}="yes"' in line or goto_adb_re.search(line):
                        matched_files.add(fpath)
                        if adb_user_grants:
                            covered.add(cur_block_vid)
                        else:
                            pending_groups.update(adb_user_pending)
                            if adb_user_uaccess_inactive:
                                uaccess_only_vids.add(cur_block_vid)
                    else:
                        g, pg, ui = _line_grants_access(
                            line, user_ctx, uaccess_active, group_gid_fn,
                            mode_re, owner_re, group_re, uaccess_re,
                        )
                        if g or pg or ui:
                            matched_files.add(fpath)
                            if g:
                                covered.add(cur_block_vid)
                            else:
                                pending_groups.update(pg)
                                if ui:
                                    uaccess_only_vids.add(cur_block_vid)
                    continue
                if pid_re.search(line) or _line_targets_non_usb(line):
                    continue
                m = vid_re.search(line)
                if not m:
                    continue
                vid = m.group(1).lower()
                if vid not in want:
                    continue
                matched_files.add(fpath)
                if goto_adb_re.search(line) or 'ENV{adb_user}="yes"' in line:
                    if adb_user_grants:
                        covered.add(vid)
                    else:
                        pending_groups.update(adb_user_pending)
                        if adb_user_uaccess_inactive:
                            uaccess_only_vids.add(vid)
                    continue
                g, pg, ui = _line_grants_access(
                    line, user_ctx, uaccess_active, group_gid_fn,
                    mode_re, owner_re, group_re, uaccess_re,
                )
                if g:
                    covered.add(vid)
                else:
                    pending_groups.update(pg)
                    if ui:
                        uaccess_only_vids.add(vid)

    missing = [v for v in vids if v.lower() not in covered]
    return {
        'covered': sorted(covered),
        'missing': missing,
        'pending_groups': sorted(pending_groups),
        'uaccess_inactive_vids': sorted(v for v in uaccess_only_vids if v not in covered),
        'rule_files': sorted(matched_files),
    }


def generate_udev_rules(username=None, group_gid_fn=_group_gid):
    valid_user = bool(username and username != 'root' and re.fullmatch(r'[A-Za-z0-9_.-]+', username))
    group = None
    for cand in ('plugdev', 'adbusers', 'android'):
        if group_gid_fn(cand) is not None:
            group = cand
            break
    lines = []
    for vid in QUEST_USB_VIDS:
        parts = ['SUBSYSTEM=="usb"', 'ATTR{idVendor}=="%s"' % vid]
        if valid_user:
            parts.append('OWNER="%s"' % username)
            if group:
                parts.append('GROUP="%s"' % group)
            parts.append('MODE="0660"')
        else:
            if group:
                parts.append('GROUP="%s"' % group)
            parts.append('MODE="0666"')
        parts.append('TAG+="uaccess"')
        lines.append(', '.join(parts))
    return '\n'.join(lines) + '\n'


def build_udev_install_script(rules_text, rule_path=UDEV_RULE_PATH):
    qpath = shlex.quote(rule_path)
    qtmp = shlex.quote(rule_path + '.tmp')
    rule_lines = [l for l in rules_text.splitlines() if l.strip()]
    printf_args = ' '.join(shlex.quote(l) for l in rule_lines)
    lines = [
        'set -e',
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH; export PATH',
        'mkdir -p %s' % shlex.quote(os.path.dirname(rule_path)),
        'printf "%%s\\n" %s > %s' % (printf_args, qtmp),
        'chmod 644 %s' % qtmp,
        'mv -f %s %s' % (qtmp, qpath),
        'if command -v udevadm >/dev/null 2>&1; then '
        'udevadm control --reload-rules && '
        'udevadm trigger --subsystem-match=usb --attr-match=idVendor=2833 && '
        'udevadm trigger --subsystem-match=usb --attr-match=idVendor=18d1 && '
        'udevadm settle --timeout=5; fi',
    ]
    return '; '.join(lines)


def check_python_deps(res_root=None):
    missing_stdlib = []
    for mod in REQUIRED_STDLIB:
        try:
            importlib.import_module(mod)
        except Exception:
            missing_stdlib.append(mod)

    unicorn_ok = False
    unicorn_msg = ''
    try:
        import unicorn
        from unicorn import arm64_const
        _ = arm64_const.UC_ARM64_REG_X0
        uc = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        del uc
        unicorn_ok = True
        unicorn_msg = 'unicorn %s (ARM64 OK)' % getattr(unicorn, '__version__', '?')
    except Exception as e:
        unicorn_msg = str(e)

    lief_ok = False
    lief_msg = ''
    try:
        import lief
        try:
            lief.logging.disable()
        except Exception:
            pass
        seg_load = lief.ELF.Segment.TYPE.LOAD
        if res_root:
            km_path = os.path.join(res_root, 'tw', 'bootchain_5314', 'keymaster_b.img')
            if os.path.isfile(km_path):
                elf = lief.parse(km_path)
                if elf is None or not any(s.type == seg_load for s in elf.segments):
                    raise RuntimeError('lief failed to parse keymaster_b.img LOAD segments')
        lief_ok = True
        lief_msg = 'lief %s (ELF OK)' % getattr(lief, '__version__', '?')
    except Exception as e:
        lief_msg = str(e)

    return {
        'stdlib_missing': missing_stdlib,
        'unicorn_ok': unicorn_ok,
        'unicorn_msg': unicorn_msg,
        'lief_ok': lief_ok,
        'lief_msg': lief_msg,
    }


def check_source_build_tools(for_android_tools=False, which=shutil.which):
    missing_tools = []
    missing_libs = []

    if not any(which(c) for c in ('cc', 'gcc', 'clang')):
        missing_tools.append('C compiler (gcc or clang)')
    if not any(which(c) for c in ('c++', 'g++', 'clang++')):
        missing_tools.append('C++ compiler (g++ or clang++)')
    if not which('cmake'):
        missing_tools.append('cmake')
    if not (which('make') or which('ninja')):
        missing_tools.append('make or ninja')
    pkgcfg = which('pkg-config') or which('pkgconf')
    if not pkgcfg:
        missing_tools.append('pkg-config')

    if not for_android_tools:
        inc = sysconfig.get_path('include') or ''
        if not (inc and os.path.isfile(os.path.join(inc, 'Python.h'))):
            missing_libs.append('Python.h (python3 development headers)')
    else:
        for t in ('go', 'perl', 'protoc'):
            if not which(t):
                missing_tools.append(t)
        if pkgcfg:
            for lib in ANDROID_BUILD_PKGS:
                rc, _, _ = _run_quick([pkgcfg, '--exists', lib], timeout=5)
                if rc != 0:
                    missing_libs.append(lib)
        else:
            missing_libs.extend(ANDROID_BUILD_PKGS)

    return {
        'ok': not missing_tools and not missing_libs,
        'missing_tools': missing_tools,
        'missing_libs': missing_libs,
    }


def check_disk_space(data_dir):
    errs = []
    for label, path, need in (
        ('data directory', data_dir, MIN_DATA_BYTES),
        ('temp directory', tempfile.gettempdir(), MIN_TMP_BYTES),
    ):
        try:
            os.makedirs(path, exist_ok=True)
            probe = os.path.join(path, '.q3_write_test_%d' % os.getpid())
            with open(probe, 'wb') as f:
                f.write(b'ok')
            os.remove(probe)
            free = shutil.disk_usage(path).free
            if free < need:
                errs.append('%s (%s) has only %d MB free (need >= %d MB)' % (label, path, free >> 20, need >> 20))
        except OSError as e:
            errs.append('%s (%s) is not writable: %s' % (label, path, e))
    return errs


def check_loopback_and_port(port=PORT, adb_path=None):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(('127.0.0.1', 0))
        finally:
            s.close()
    except OSError as e:
        return False, 'IPv4 loopback (127.0.0.1) unavailable: %s' % e

    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if not is_windows():
            s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s2.bind(('127.0.0.1', port))
        return True, '127.0.0.1:%d available' % port
    except OSError as e:
        if adb_path:
            rc, out, _ = _run_quick([adb_path, 'forward', '--list'], timeout=8)
            if rc == 0 and ('tcp:%d' % port) in out:
                return True, '127.0.0.1:%d held by existing adb forward (reusable)' % port
        return False, 'TCP port 127.0.0.1:%d is already in use by another process (%s)' % (port, e)
    finally:
        s2.close()


def check_bundled_assets(res_root):
    missing = []
    req = [
        'assets/tiramisu/libtiramisu.so',
        'assets/tiramisu/tiramisu-root',
        'assets/tiramisu/ksud',
        'assets/tiramisu/kernelsu-quest.ko',
        'assets/tiramisu/SukiSU_Nova.apk',
        'assets/device/rb_bl',
        'assets/device/rpmb_dump',
        'assets/device/cc_passthrough',
        'assets/syspatch.json',
        'assets/images/manifest.json',
        'tw/bootchain_5314/keymaster_b.img',
        'tw/bootchain_5314/tz_b.img',
        'tw/km_words.json',
        'tw/libqsee_words.json',
        'tw/tz_libs_syms.json',
        'tw/template_kb_cache.bin',
    ]
    for rel in req:
        p = os.path.join(res_root, rel)
        if not (os.path.isfile(p) and os.path.getsize(p) > 0):
            missing.append(rel)
    man_path = os.path.join(res_root, 'assets', 'images', 'manifest.json')
    if os.path.isfile(man_path):
        try:
            with open(man_path, 'r', encoding='utf-8') as f:
                man = json.load(f)
            for build, ent in man.get('boot', {}).items():
                p = os.path.join(res_root, 'assets', 'images', ent['zlib'])
                if not (os.path.isfile(p) and os.path.getsize(p) > 0):
                    missing.append('assets/images/' + ent['zlib'])
            for build, vb in man.get('vbmeta', {}).items():
                for key in ('vbmeta', 'vbmeta_system'):
                    p = os.path.join(res_root, 'assets', 'images', vb[key]['file'])
                    if not (os.path.isfile(p) and os.path.getsize(p) > 0):
                        missing.append('assets/images/' + vb[key]['file'])
        except Exception as e:
            missing.append('assets/images/manifest.json (%s)' % e)
    return missing


def audit_environment(res_root, data_dir=None, check_usb=True):
    data = data_dir or default_app_data_dir()
    arch = detect_arch()
    libc = detect_libc()
    distro = detect_distro_id()
    pm = detect_package_manager(distro_id=distro)
    esc = detect_escalator()
    dev_mgr = detect_device_manager()
    uaccess = detect_seat_uaccess()
    uctx = current_user_context()

    items = []

    def add(item_id, severity, message, fix_kind=None):
        items.append({'id': item_id, 'severity': severity, 'message': message, 'fix_kind': fix_kind})

    py = check_python_deps(res_root)
    if py['stdlib_missing']:
        add('stdlib', 'error', 'Missing Python stdlib modules: %s' % ', '.join(py['stdlib_missing']), 'python_stdlib')
    else:
        add('stdlib', 'ok', 'Python %s stdlib complete' % platform.python_version())

    if py['unicorn_ok']:
        add('unicorn', 'ok', py['unicorn_msg'])
    else:
        add('unicorn', 'error', 'unicorn (ARM64) unavailable: %s' % py['unicorn_msg'], 'python_deps')

    if py['lief_ok']:
        add('lief', 'ok', py['lief_msg'])
    else:
        add('lief', 'error', 'lief (ELF Segment.TYPE.LOAD) unavailable: %s' % py['lief_msg'], 'python_deps')

    adb_path = resolve_host_tool('adb', res_root=res_root, data_dir=data)
    adb_ok, adb_msg = check_adb_binary(adb_path)
    if adb_ok:
        add('adb', 'ok', '%s (%s)' % (adb_msg, adb_path))
    else:
        add('adb', 'error', adb_msg, 'android_tools')

    fb_path = resolve_host_tool('fastboot', res_root=res_root, data_dir=data)
    fb_ok, fb_msg, fb_flags = check_fastboot_binary(fb_path)
    if fb_ok:
        add('fastboot', 'ok', '%s (%s, --disable-verity/--disable-verification OK)' % (fb_msg, fb_path))
    else:
        fix = 'android_tools_modern' if (fb_path and not fb_flags) else 'android_tools'
        add('fastboot', 'error', fb_msg, fix)

    missing_assets = check_bundled_assets(res_root)
    if missing_assets:
        add('assets', 'error', 'Missing bundled asset(s): %s' % ', '.join(missing_assets[:8]))
    else:
        add('assets', 'ok', 'Bundled Tiramisu, device helpers, tw data, syspatch, and images present')

    disk_errs = check_disk_space(data)
    if disk_errs:
        add('disk', 'error', '; '.join(disk_errs))
    else:
        add('disk', 'ok', 'Data dir (%s) and temp dir writable with sufficient space' % data)

    net_ok, net_msg = check_loopback_and_port(PORT, adb_path=adb_path if adb_ok else None)
    add('loopback', 'ok' if net_ok else 'error', net_msg)

    if is_linux():
        if not os.path.isdir('/dev/bus/usb'):
            add('usb_bus', 'error' if check_usb else 'warn', '/dev/bus/usb not found (USB passthrough unavailable)')
        elif uctx['euid'] == 0:
            add('usb_perm', 'ok', 'Running as root (direct USB access)')
        else:
            connected = find_connected_usb_devices()
            denied_nodes = [d for d in connected if not d['rw']]
            if denied_nodes:
                desc = ', '.join('%s:%s (%s)' % (d['vid'], d['pid'], d['devnode']) for d in denied_nodes)
                add(
                    'usb_live',
                    'error' if check_usb else 'warn',
                    'Connected Quest/fastboot USB device lacks read/write permission: %s' % desc,
                    'udev' if dev_mgr == 'udev' else 'usb_elevate',
                )
            if dev_mgr == 'udev':
                ucheck = check_udev_rules(user_ctx=uctx, uaccess_active=uaccess)
                if not ucheck['missing']:
                    add('usb_perm', 'ok', 'udev rules grant access to Quest 3 ADB (2833) and fastboot (18d1)')
                else:
                    parts = ['udev rules missing effective access for USB VID(s): %s' % ', '.join(ucheck['missing'])]
                    if ucheck['pending_groups']:
                        parts.append(
                            'group(s) %s not active in current session yet' % ', '.join(ucheck['pending_groups'])
                        )
                    if ucheck['uaccess_inactive_vids']:
                        parts.append('existing rule relies on uaccess without active logind/elogind')
                    add('usb_perm', 'error' if check_usb else 'warn', '; '.join(parts), 'udev')
            elif dev_mgr == 'mdev':
                add(
                    'usb_perm',
                    'error' if check_usb else 'warn',
                    'mdev detected without root; ensure /etc/mdev.conf grants 2833/18d1 access or run via %s'
                    % (esc['name'] or 'root'),
                    'usb_elevate',
                )
            else:
                add(
                    'usb_perm',
                    'error' if check_usb else 'warn',
                    'No udev/mdev daemon detected; run via %s so fastboot USB reconnect stays accessible'
                    % (esc['name'] or 'root'),
                    'usb_elevate',
                )

    ok = all(i['severity'] != 'error' for i in items)
    return {
        'ok': ok,
        'env': {
            'arch': arch,
            'libc': libc,
            'distro': distro or 'unknown',
            'pm': pm,
            'escalator': esc,
            'dev_mgr': dev_mgr,
            'uaccess_active': uaccess,
            'euid': uctx['euid'],
            'username': uctx['username'],
        },
        'items': items,
        'adb_path': adb_path,
        'fastboot_path': fb_path,
    }


def download_file(url, dst, log=print):
    log('    Downloading %s ...' % url)
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Quest3Unlocker/1.0'})
        with urllib.request.urlopen(req, timeout=60) as resp, open(dst, 'wb') as out:
            shutil.copyfileobj(resp, out)
        return
    except Exception as e:
        curl = shutil.which('curl')
        wget = shutil.which('wget')
        if curl:
            rc, _, err = _run_quick([curl, '-fSL', '-o', dst, url], timeout=300)
            if rc == 0:
                return
            raise RuntimeError('download failed (urllib: %s; curl: %s)' % (e, err.strip()[-200:]))
        if wget:
            rc, _, err = _run_quick([wget, '-qO', dst, url], timeout=300)
            if rc == 0:
                return
            raise RuntimeError('download failed (urllib: %s; wget: %s)' % (e, err.strip()[-200:]))
        raise RuntimeError('download failed (%s) and neither curl nor wget is available' % e)


def _safe_extract_tar(tar, dest):
    dest_real = os.path.realpath(dest)
    for member in tar.getmembers():
        target = os.path.realpath(os.path.join(dest_real, member.name))
        if not (target == dest_real or target.startswith(dest_real + os.sep)):
            raise RuntimeError('unsafe tar member path: %s' % member.name)
    if sys.version_info >= (3, 12):
        tar.extractall(dest, filter='data')
    else:
        tar.extractall(dest)


def install_platform_tools_binary(data_dir=None, log=print):
    target_dir = platform_tools_dir(data_dir)
    tmp = tempfile.mkdtemp(prefix='q3_pt_')
    try:
        zpath = os.path.join(tmp, 'platform-tools.zip')
        download_file(PLATFORM_TOOLS_URL, zpath, log=log)
        stage = os.path.join(tmp, 'stage')
        os.makedirs(stage, exist_ok=True)
        stage_real = os.path.realpath(stage)
        lib_rels = []
        with zipfile.ZipFile(zpath, 'r') as zf:
            names = set(zf.namelist())
            for tool in ('adb', 'fastboot'):
                member = 'platform-tools/' + tool
                if member not in names:
                    raise RuntimeError('archive missing %s' % member)
                out_p = os.path.join(stage, tool)
                with zf.open(member) as src, open(out_p, 'wb') as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(out_p, 0o755)
            for info in zf.infolist():
                if info.is_dir() or not info.filename.startswith('platform-tools/lib64/'):
                    continue
                rel = info.filename[len('platform-tools/'):]
                out_p = os.path.realpath(os.path.join(stage_real, rel))
                if not out_p.startswith(stage_real + os.sep):
                    raise RuntimeError('unsafe zip member path: %s' % info.filename)
                os.makedirs(os.path.dirname(out_p), exist_ok=True)
                with zf.open(info) as src, open(out_p, 'wb') as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(out_p, 0o755)
                lib_rels.append(rel)
        adb_ok, adb_msg = check_adb_binary(os.path.join(stage, 'adb'))
        fb_ok, fb_msg, _ = check_fastboot_binary(os.path.join(stage, 'fastboot'))
        if not adb_ok:
            raise RuntimeError('downloaded adb failed verification: %s' % adb_msg)
        if not fb_ok:
            raise RuntimeError('downloaded fastboot failed verification: %s' % fb_msg)
        os.makedirs(target_dir, exist_ok=True)
        for rel in lib_rels:
            dst_p = os.path.join(target_dir, rel)
            os.makedirs(os.path.dirname(dst_p), exist_ok=True)
            part = dst_p + '.part'
            shutil.copy2(os.path.join(stage, rel), part)
            os.chmod(part, 0o755)
            os.replace(part, dst_p)
        for tool in ('adb', 'fastboot'):
            dst_p = os.path.join(target_dir, tool)
            part = dst_p + '.part'
            shutil.copy2(os.path.join(stage, tool), part)
            os.chmod(part, 0o755)
            os.replace(part, dst_p)
        log('[+] Installed verified Android Platform-Tools into %s' % target_dir)
        return target_dir
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def build_android_tools_from_source(data_dir=None, log=print):
    chk = check_source_build_tools(for_android_tools=True)
    if not chk['ok']:
        parts = []
        if chk['missing_tools']:
            parts.append('tools: ' + ', '.join(chk['missing_tools']))
        if chk['missing_libs']:
            parts.append('libraries/headers: ' + ', '.join(chk['missing_libs']))
        raise RuntimeError('Cannot build android-tools from source; missing %s' % '; '.join(parts))

    target_dir = platform_tools_dir(data_dir)
    tmp = tempfile.mkdtemp(prefix='q3_at_src_')
    try:
        txz = os.path.join(tmp, 'android-tools.tar.xz')
        download_file(ANDROID_TOOLS_SRC_URL, txz, log=log)
        log('    Extracting android-tools %s source...' % ANDROID_TOOLS_VER)
        with tarfile.open(txz, 'r:xz') as tf:
            _safe_extract_tar(tf, tmp)
        src_dir = os.path.join(tmp, 'android-tools-%s' % ANDROID_TOOLS_VER)
        if not os.path.isdir(src_dir):
            dirs = [os.path.join(tmp, d) for d in os.listdir(tmp) if os.path.isdir(os.path.join(tmp, d))]
            if not dirs:
                raise RuntimeError('extracted source directory not found')
            src_dir = dirs[0]
        bld = os.path.join(src_dir, 'build')
        gen = ['-G', 'Ninja'] if shutil.which('ninja') else []
        jobs = str(os.cpu_count() or 2)
        log('    Configuring CMake build (adb + fastboot)...')
        subprocess.check_call(
            ['cmake', '-S', src_dir, '-B', bld, '-DCMAKE_BUILD_TYPE=Release', '-DANDROID_TOOLS_USE_BUNDLED_LIBUSB=ON']
            + gen
        )
        log('    Compiling adb and fastboot from source (jobs=%s)...' % jobs)
        subprocess.check_call(['cmake', '--build', bld, '--target', 'adb', 'fastboot', '--parallel', jobs])

        built = {}
        for root, _, files in os.walk(bld):
            for name in ('adb', 'fastboot'):
                if name in files and name not in built:
                    cand = os.path.join(root, name)
                    if os.access(cand, os.X_OK) and not os.path.isdir(cand):
                        built[name] = cand
        if 'adb' not in built or 'fastboot' not in built:
            raise RuntimeError('source build finished but adb/fastboot binaries were not found in %s' % bld)

        adb_ok, adb_msg = check_adb_binary(built['adb'])
        fb_ok, fb_msg, _ = check_fastboot_binary(built['fastboot'])
        if not adb_ok:
            raise RuntimeError('built adb failed verification: %s' % adb_msg)
        if not fb_ok:
            raise RuntimeError('built fastboot failed verification: %s' % fb_msg)

        os.makedirs(target_dir, exist_ok=True)
        for name in ('adb', 'fastboot'):
            dst_p = os.path.join(target_dir, name)
            part = dst_p + '.part'
            shutil.copy2(built[name], part)
            os.chmod(part, 0o755)
            os.replace(part, dst_p)
        log('[+] Built and verified adb + fastboot from source into %s' % target_dir)
        return target_dir
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _verify_python_interpreter(py_exe, res_root):
    code = (
        'import os, sys, unicorn, lief; '
        'from unicorn import arm64_const; '
        '_ = arm64_const.UC_ARM64_REG_X0; '
        'unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM); '
        'km = os.path.join(sys.argv[1], "tw", "bootchain_5314", "keymaster_b.img"); '
        'elf = lief.parse(km); '
        'assert elf is not None and any(s.type == lief.ELF.Segment.TYPE.LOAD for s in elf.segments)'
    )
    rc, _, err = _run_quick([py_exe, '-c', code, res_root], timeout=30)
    return rc == 0, err.strip()


def install_python_deps(res_root, data_dir=None, from_source=False, log=print):
    data = data_dir or default_app_data_dir()
    arch = detect_arch()
    libc = detect_libc()
    need_source = from_source or libc != 'glibc' or arch not in ('x86_64', 'aarch64')
    if need_source:
        chk = check_source_build_tools(for_android_tools=False)
        if not chk['ok']:
            parts = []
            if chk['missing_tools']:
                parts.append('tools: ' + ', '.join(chk['missing_tools']))
            if chk['missing_libs']:
                parts.append('headers: ' + ', '.join(chk['missing_libs']))
            raise RuntimeError('Building unicorn/lief from source requires %s' % '; '.join(parts))

    if sys.version_info < (3, 9):
        raise RuntimeError('Python >= 3.9 is required to install unicorn and lief (current: %s)' % platform.python_version())

    pip_args = ['install', '--upgrade']
    if from_source:
        pip_args += ['--no-binary', ':all:']
    pip_args += list(PINNED_PY_DEPS)

    venv_dir = preferred_venv_dir(res_root, data)
    vpy = os.path.join(venv_dir, 'bin', 'python')
    venv_ok = False
    created_venv = False
    try:
        if not os.path.isfile(vpy):
            created_venv = not os.path.exists(venv_dir)
            log('[*] Creating Python virtual environment at %s ...' % venv_dir)
            rc_v, _, _ = _run_quick([sys.executable, '-m', 'venv', venv_dir], timeout=120)
            if rc_v != 0 or not os.path.isfile(vpy):
                if created_venv and os.path.isdir(venv_dir):
                    shutil.rmtree(venv_dir, ignore_errors=True)
                subprocess.check_call([sys.executable, '-m', 'venv', '--without-pip', venv_dir])
        rc_pip, _, _ = _run_quick([vpy, '-m', 'pip', '--version'], timeout=15)
        if rc_pip != 0:
            rc_ep, _, _ = _run_quick([vpy, '-m', 'ensurepip', '--upgrade'], timeout=60)
            if rc_ep != 0:
                tmp_gp = tempfile.mkdtemp(prefix='q3_gp_')
                try:
                    gp = os.path.join(tmp_gp, 'get-pip.py')
                    download_file(GET_PIP_URL, gp, log=log)
                    subprocess.check_call([vpy, gp])
                finally:
                    shutil.rmtree(tmp_gp, ignore_errors=True)
        log('[*] Installing %s into %s ...' % (', '.join(PINNED_PY_DEPS), venv_dir))
        subprocess.check_call([vpy, '-m', 'pip'] + pip_args)
        ok, err = _verify_python_interpreter(vpy, res_root)
        if not ok:
            raise RuntimeError('installed unicorn/lief failed smoke test: %s' % err[-300:])
        venv_ok = True
        log('[+] Python dependencies verified in %s' % venv_dir)
        return vpy
    except Exception as venv_err:
        if created_venv and os.path.isdir(venv_dir) and not venv_ok:
            shutil.rmtree(venv_dir, ignore_errors=True)
        log('[!] venv setup unavailable (%s); trying user-local pylibs target...' % venv_err)

    target = pylibs_dir(data)
    os.makedirs(target, exist_ok=True)
    rc_pip, _, _ = _run_quick([sys.executable, '-m', 'pip', '--version'], timeout=15)
    pip_cmd = [sys.executable, '-m', 'pip']
    tmp_gp = None
    try:
        if rc_pip != 0:
            tmp_gp = tempfile.mkdtemp(prefix='q3_gp_')
            gp = os.path.join(tmp_gp, 'get-pip.py')
            download_file(GET_PIP_URL, gp, log=log)
            pip_home = os.path.join(tmp_gp, 'pipdir')
            subprocess.check_call([sys.executable, gp, '--target', pip_home, '--no-warn-script-location'])
            env = dict(os.environ)
            env['PYTHONPATH'] = pip_home + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
            subprocess.check_call([sys.executable, '-m', 'pip'] + pip_args + ['--target', target], env=env)
        else:
            subprocess.check_call(pip_cmd + pip_args + ['--target', target])
    finally:
        if tmp_gp:
            shutil.rmtree(tmp_gp, ignore_errors=True)

    if target not in sys.path:
        sys.path.insert(0, target)
    py = check_python_deps(res_root)
    if not (py['unicorn_ok'] and py['lief_ok']):
        raise RuntimeError('unicorn/lief verification failed after --target install (%s / %s)'
                           % (py['unicorn_msg'], py['lief_msg']))
    log('[+] Python dependencies verified in %s' % target)
    return sys.executable


def _ask_yes_no(prompt, default=True, auto_yes=False):
    if auto_yes:
        return True
    if not sys.stdin or not sys.stdin.isatty():
        return False
    suffix = ' [Y/n]: ' if default else ' [y/N]: '
    try:
        ans = input(prompt + suffix).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    if not ans:
        return default
    return ans in ('y', 'yes')


def print_audit_report(report, log=print):
    env = report['env']
    if is_linux():
        pm_name = env['pm']['name'] if env['pm'] else 'none (source mode)'
        esc_name = env['escalator']['name'] or 'none'
        log('[*] Linux host: arch=%s libc=%s distro=%s pm=%s priv=%s devmgr=%s'
            % (env['arch'], env['libc'], env['distro'], pm_name, esc_name, env['dev_mgr']))
    else:
        log('[*] Host: os=%s arch=%s' % (platform.system(), env['arch']))
    for item in report['items']:
        tag = {'ok': 'ok', 'warn': '--', 'error': '!!'}[item['severity']]
        log('    [%s] %s: %s' % (tag, item['id'], item['message']))


def _suggest_fixes(report, data_dir, from_source=False, log=print):
    env = report['env']
    pm = env['pm']
    esc = env['escalator']
    kinds = {i['fix_kind'] for i in report['items'] if i['severity'] == 'error' and i['fix_kind']}
    if not kinds:
        return
    log('')
    log('[*] Suggested fixes:')
    if 'android_tools' in kinds or 'android_tools_modern' in kinds:
        if pm and not from_source and 'android_tools_modern' not in kinds:
            _, cmd_str = pm_install_command(pm, ['android_tools'], esc)
            if cmd_str:
                log('    - Android tools (package manager): %s' % cmd_str)
        if env['arch'] == 'x86_64' and env['libc'] == 'glibc' and not from_source:
            log('    - Android tools (official user-local, no root): download %s -> %s'
                % (PLATFORM_TOOLS_URL, platform_tools_dir(data_dir)))
        log('    - Android tools (from source): build %s -> %s'
            % (ANDROID_TOOLS_SRC_URL, platform_tools_dir(data_dir)))
    if 'python_deps' in kinds:
        if pm:
            _, cmd_str = pm_install_command(pm, ['python_venv', 'python_pip'], esc)
            if cmd_str:
                log('    - Python venv/pip (if missing): %s' % cmd_str)
        log('    - Python deps: install %s into local venv' % ', '.join(PINNED_PY_DEPS))
    if 'udev' in kinds:
        rules = generate_udev_rules(env['username'])
        script = build_udev_install_script(rules)
        priv = build_privileged_shell_cmd(script, esc)
        if priv:
            log('    - Linux USB udev rules: %s' % format_cmd(priv))
        else:
            log('    - Linux USB udev rules (run as root): write %s with VIDs 2833 & 18d1 and reload udev' % UDEV_RULE_PATH)
    if 'usb_elevate' in kinds:
        if esc.get('name') and esc['name'] != 'root':
            log('    - Non-udev USB access: run with %s (e.g. %s ./quest3-unlocker.sh)' % (esc['name'], esc['name']))
        else:
            log('    - Non-udev USB access: run as root or configure %s rules for USB VIDs 2833 & 18d1' % env['dev_mgr'])


def _run_setup_cmd(cmd, label, allow_retry=True, auto_yes=False, log=print):
    while True:
        try:
            rc = subprocess.call(cmd)
        except OSError as e:
            log('[!] %s could not be started: %s' % (label, e))
            return False
        if rc == 0:
            return True
        log('[!] %s failed (exit code %d).' % (label, rc))
        if not allow_retry or auto_yes or not (sys.stdin and sys.stdin.isatty()):
            return False
        if not _ask_yes_no('Retry %s?' % label, default=True, auto_yes=False):
            return False


def run_setup(res_root, data_dir=None, auto_yes=False, from_source=False, log=print):
    data = data_dir or default_app_data_dir()
    report = audit_environment(res_root, data_dir=data, check_usb=True)
    print_audit_report(report, log=log)
    if report['ok']:
        log('[+] All Linux dependencies and host checks passed.')
        return {'ok': True, 'venv_python': None}

    _suggest_fixes(report, data, from_source=from_source, log=log)
    env = report['env']
    pm = env['pm']
    esc = env['escalator']
    kinds = {i['fix_kind'] for i in report['items'] if i['severity'] == 'error' and i['fix_kind']}
    venv_py = None
    changed = False

    if 'android_tools' in kinds or 'android_tools_modern' in kinds:
        log('')
        installed = False
        use_pm = bool(pm and pm['auto_install'] and not from_source and 'android_tools_modern' not in kinds)
        if use_pm:
            cmd, cmd_str = pm_install_command(pm, ['android_tools'], esc)
            if cmd and _ask_yes_no('Install adb & fastboot via %s (%s)?' % (pm['name'], cmd_str), default=True, auto_yes=auto_yes):
                log('[*] Running: %s' % cmd_str)
                if _run_setup_cmd(cmd, 'installing adb/fastboot via %s' % pm['name'], allow_retry=True, auto_yes=auto_yes, log=log):
                    changed = True
                    adb_p = resolve_host_tool('adb', res_root=res_root, data_dir=data)
                    fb_p = resolve_host_tool('fastboot', res_root=res_root, data_dir=data)
                    adb_ok, _ = check_adb_binary(adb_p)
                    fb_ok, _, _ = check_fastboot_binary(fb_p)
                    installed = adb_ok and fb_ok
                    if not installed:
                        log('[!] Distro android-tools package did not provide modern adb/fastboot; falling back to upstream.')
        if not installed:
            can_prebuilt = (env['arch'] == 'x86_64' and env['libc'] == 'glibc' and not from_source)
            if can_prebuilt:
                if _ask_yes_no('Download official Google Platform-Tools (adb + fastboot) into %s (no root)?'
                               % platform_tools_dir(data), default=True, auto_yes=auto_yes):
                    install_platform_tools_binary(data, log=log)
                    installed = True
                    changed = True
            if not installed:
                src_chk = check_source_build_tools(for_android_tools=True)
                if not src_chk['ok'] and pm and pm['auto_install']:
                    cmd, cmd_str = pm_install_command(pm, ['android_build_deps'], esc)
                    if cmd and _ask_yes_no('Install source build dependencies via %s (%s)?' % (pm['name'], cmd_str),
                                           default=True, auto_yes=auto_yes):
                        log('[*] Running: %s' % cmd_str)
                        if _run_setup_cmd(cmd, 'installing build dependencies via %s' % pm['name'], allow_retry=True, auto_yes=auto_yes, log=log):
                            changed = True
                if _ask_yes_no('Build adb & fastboot %s from source into %s?' % (ANDROID_TOOLS_VER, platform_tools_dir(data)),
                               default=True, auto_yes=auto_yes):
                    build_android_tools_from_source(data, log=log)
                    changed = True

    if 'python_deps' in kinds:
        log('')
        need_src = from_source or env['libc'] != 'glibc' or env['arch'] not in ('x86_64', 'aarch64')
        roles = []
        try:
            importlib.import_module('venv')
            importlib.import_module('ensurepip')
        except Exception:
            roles.append('python_venv')
        rc_pip, _, _ = _run_quick([sys.executable, '-m', 'pip', '--version'], timeout=10)
        if rc_pip != 0:
            roles.append('python_pip')
        if need_src:
            bchk = check_source_build_tools(for_android_tools=False)
            if not bchk['ok']:
                roles.extend(['python_dev', 'build_base'])
        if roles and pm and pm['auto_install']:
            cmd, cmd_str = pm_install_command(pm, roles, esc)
            if cmd and _ask_yes_no('Install Python build/venv prerequisites via %s (%s)?' % (pm['name'], cmd_str),
                                   default=True, auto_yes=auto_yes):
                log('[*] Running: %s' % cmd_str)
                if _run_setup_cmd(cmd, 'installing Python prerequisites via %s' % pm['name'], allow_retry=True, auto_yes=auto_yes, log=log):
                    changed = True
        if _ask_yes_no('Install %s into local virtual environment?' % ', '.join(PINNED_PY_DEPS),
                       default=True, auto_yes=auto_yes):
            venv_py = install_python_deps(res_root, data_dir=data, from_source=from_source, log=log)
            changed = True

    if 'udev' in kinds:
        log('')
        rules = generate_udev_rules(env['username'])
        script = build_udev_install_script(rules)
        priv = build_privileged_shell_cmd(script, esc)
        if priv:
            log('    Will write %s:' % UDEV_RULE_PATH)
            for line in rules.strip().splitlines():
                log('      %s' % line)
            if _ask_yes_no('Install Quest 3 udev rules and reload udev via %s?' % esc['name'],
                           default=True, auto_yes=auto_yes):
                log('[*] Running: %s' % format_cmd(priv))
                if _run_setup_cmd(priv, 'installing udev rules via %s' % esc['name'], allow_retry=True, auto_yes=auto_yes, log=log):
                    changed = True
                    adb_p = resolve_host_tool('adb', res_root=res_root, data_dir=data)
                    if adb_p:
                        _run_quick([adb_p, 'kill-server'], timeout=10)
                        check_adb_server(adb_p)
                    log('[+] udev rules installed and reloaded.')
        else:
            log('[!] No privilege escalator found to write %s; run as root.' % UDEV_RULE_PATH)

    if not changed:
        return {'ok': False, 'venv_python': venv_py}

    log('')
    log('[*] Re-checking Linux environment...')
    if venv_py and os.path.abspath(venv_py) != os.path.abspath(sys.executable):
        check_env = audit_environment(res_root, data_dir=data, check_usb=True)
        py_ok, _ = _verify_python_interpreter(venv_py, res_root)
        if py_ok:
            for item in check_env['items']:
                if item['id'] in ('unicorn', 'lief') and item['severity'] == 'error':
                    item['severity'] = 'ok'
                    item['message'] = 'verified in %s' % venv_py
            check_env['ok'] = all(i['severity'] != 'error' for i in check_env['items'])
        print_audit_report(check_env, log=log)
        return {'ok': check_env['ok'], 'venv_python': venv_py}

    final = audit_environment(res_root, data_dir=data, check_usb=True)
    print_audit_report(final, log=log)
    return {'ok': final['ok'], 'venv_python': venv_py}


def ensure_pylibs_on_path(data_dir=None):
    p = pylibs_dir(data_dir)
    if os.path.isdir(p) and p not in sys.path:
        sys.path.insert(0, p)


def check_adb_server(adb_path):
    if not adb_path:
        return False, 'adb binary not found'
    rc, out, err = _run_quick([adb_path, 'start-server'], timeout=20)
    if rc != 0:
        return False, 'adb start-server failed (rc=%s): %s' % (rc, (out + '\n' + err).strip()[-240:])
    return True, 'adb server ready'


def preflight_host(res_root, data_dir=None, log=print, interactive=False, auto_yes=False, from_source=False):
    data = data_dir or default_app_data_dir()
    report = audit_environment(res_root, data_dir=data, check_usb=True)
    if not report['ok']:
        print_audit_report(report, log=log)
        _suggest_fixes(report, data, from_source=from_source, log=log)
        fixable = any(i['severity'] == 'error' and i['fix_kind'] for i in report['items'])
        if is_linux() and interactive and fixable:
            if _ask_yes_no('Run guided Linux dependency setup now?', default=True, auto_yes=auto_yes):
                res = run_setup(res_root, data_dir=data, auto_yes=auto_yes, from_source=from_source, log=log)
                if not res['ok']:
                    return {'ok': False, 'venv_python': res['venv_python'], 'report': audit_environment(res_root, data_dir=data, check_usb=True)}
                if res['venv_python'] and os.path.abspath(res['venv_python']) != os.path.abspath(sys.executable):
                    return res
                report = audit_environment(res_root, data_dir=data, check_usb=True)
        if not report['ok']:
            return {'ok': False, 'venv_python': None, 'report': report}
    srv_ok, srv_msg = check_adb_server(report['adb_path'])
    if not srv_ok:
        log('[!!] adb_server: %s' % srv_msg)
        return {'ok': False, 'venv_python': None, 'report': report, 'error': srv_msg}
    if is_linux():
        log('[+] Linux host preflight passed (adb, fastboot, unicorn, lief, assets, disk, loopback, USB).')
    return {'ok': True, 'venv_python': None, 'report': report}


def maybe_reexec_venv(res_root, data_dir=None, argv=None):
    if not is_linux() or getattr(sys, 'frozen', False) or os.environ.get('Q3_REEXEC') == '1':
        return
    ensure_pylibs_on_path(data_dir)
    py = check_python_deps(res_root)
    if py['unicorn_ok'] and py['lief_ok']:
        return
    cur = os.path.abspath(sys.executable)
    for cand in find_venv_pythons(res_root, data_dir):
        if os.path.abspath(cand) == cur:
            continue
        ok, _ = _verify_python_interpreter(cand, res_root)
        if ok:
            env = dict(os.environ)
            env['Q3_REEXEC'] = '1'
            args = [cand] + (list(argv) if argv is not None else list(sys.argv))
            os.execve(cand, args, env)
