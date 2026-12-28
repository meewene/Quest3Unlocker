#!/usr/bin/env python3
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'src')
DIST = os.path.join(HERE, 'dist')
BUILD = os.path.join(HERE, 'build')


def main():
    try:
        import PyInstaller
        _ = PyInstaller
    except ImportError:
        raise SystemExit('PyInstaller is not installed. Run: %s -m pip install -r requirements-build.txt' % sys.executable)

    is_win = os.name == 'nt'
    sep = ';' if is_win else ':'
    for root, dirs, _ in os.walk(SRC):
        for d in list(dirs):
            if d == '__pycache__':
                shutil.rmtree(os.path.join(root, d), ignore_errors=True)
                dirs.remove(d)

    cmd = [
        sys.executable, '-m', 'PyInstaller',
        '--noconfirm', '--clean',
        '--onefile', '--console',
        '--name', 'Quest3Unlocker',
        '--distpath', DIST,
        '--workpath', BUILD,
        '--specpath', BUILD,
        '--paths', SRC,
        '--collect-all', 'unicorn',
        '--collect-all', 'lief',
        '--hidden-import', 'unicorn.arm64_const',
        '--exclude-module', 'tkinter',
        '--exclude-module', 'capstone',
        '--add-data', '%s%stw' % (os.path.join(SRC, 'tw'), sep),
    ]
    if is_win:
        cmd += [
            '--icon', os.path.join(SRC, 'assets', 'meta.ico'),
            '--add-data', '%s%sassets' % (os.path.join(SRC, 'assets'), sep),
        ]
    else:
        for rel in ('tiramisu', 'device', 'images', 'syspatch.json'):
            src_p = os.path.join(SRC, 'assets', rel)
            dst_p = 'assets' if os.path.isfile(src_p) else os.path.join('assets', rel)
            cmd += ['--add-data', '%s%s%s' % (src_p, sep, dst_p)]
        linux_bin = os.path.join(SRC, 'assets', 'bin', 'linux')
        if os.path.isdir(linux_bin):
            cmd += ['--add-data', '%s%s%s' % (linux_bin, sep, os.path.join('assets', 'bin', 'linux'))]

    cmd.append(os.path.join(SRC, 'main.py'))
    print('Running:', ' '.join(cmd), flush=True)
    subprocess.check_call(cmd)
    exe = os.path.join(DIST, 'Quest3Unlocker.exe' if is_win else 'Quest3Unlocker')
    if not os.path.exists(exe):
        raise SystemExit('build failed: %s not found' % exe)
    print('\nBuilt %s (%d bytes)' % (exe, os.path.getsize(exe)), flush=True)


if __name__ == '__main__':
    main()
