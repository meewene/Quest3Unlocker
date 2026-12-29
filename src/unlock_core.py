"""Device operations for Quest3Unlocker.

Covers adb/fastboot plumbing, Tiramisu temporary root, RPMB dump parsing,
the on-device 4-block /system patch, boot/vbmeta flashing and final checks.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

import linux_env
import rop_unlock

PORT = 39527
ACCEPTED_BUILDS = ('53145330037100520', '53145330044500520')
TIRAMISU_BUILDS = ('53145330037100520',)
SU_CANDIDATES = ('/system/bin/su', 'su', '/data/local/tmp/su')
MODEL_NAME = 'Quest 3'
DEVICE_CODENAME = 'eureka'
DISPLAY_ID = 'UP1A.231005.007.A1'


class UnlockError(RuntimeError):
    pass


def resource_root():
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        return sys._MEIPASS
    return os.path.dirname(os.path.abspath(__file__))


def app_data_dir(create=True):
    return linux_env.default_app_data_dir(create=create)


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            c = f.read(8 << 20)
            if not c:
                break
            h.update(c)
    return h.hexdigest()


def run_process(cmd, timeout=30.0, stdin_bytes=None):
    """Run a command capturing stdout/stderr via temp files.

    Using real files instead of pipes prevents Windows pipe-EOF hangs when a
    grandchild process (e.g. the adb server) inherits the handles.
    """
    tmpdir = tempfile.mkdtemp(prefix='q3proc_')
    p_in = os.path.join(tmpdir, 'in.bin')
    p_out = os.path.join(tmpdir, 'out.txt')
    p_err = os.path.join(tmpdir, 'err.txt')
    try:
        if stdin_bytes is None:
            in_f = open(os.devnull, 'rb')
        else:
            with open(p_in, 'wb') as f:
                f.write(stdin_bytes)
            in_f = open(p_in, 'rb')
        with open(p_out, 'wb') as out_f, open(p_err, 'wb') as err_f:
            try:
                proc = subprocess.Popen(cmd, stdin=in_f, stdout=out_f, stderr=err_f)
            except OSError as e:
                return -998, '', 'could not start %s: %s' % (cmd[0], e)
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
                rc = -999
        in_f.close()
        out = open(p_out, 'rb').read().decode('utf-8', 'replace')
        err = open(p_err, 'rb').read().decode('utf-8', 'replace')
        if rc == -999 and 'TIMEOUT' not in err:
            err = (err + '\nTIMEOUT after %.0fs' % timeout).strip()
        return rc, out, err
    finally:
        try:
            in_f.close()
        except Exception:
            pass
        shutil.rmtree(tmpdir, ignore_errors=True)


class QuestDevice:
    def __init__(self, log, resources=None, serial=None):
        self.log = log
        self.res = resources or resource_root()
        self.bin_dir = os.path.join(self.res, 'assets', 'bin')
        data_dir = app_data_dir()
        self.adb_exe = linux_env.resolve_host_tool('adb', res_root=self.res, data_dir=data_dir)
        self.fastboot_exe = linux_env.resolve_host_tool('fastboot', res_root=self.res, data_dir=data_dir)
        if not self.adb_exe:
            raise UnlockError('adb binary not found. Run with --setup to install Android Platform-Tools.')
        if not self.fastboot_exe:
            raise UnlockError('fastboot binary not found. Run with --setup to install Android Platform-Tools.')
        self.serial = serial
        self.root_mode = None
        self.su_path = 'su'
        self.su_cmd = ['su']
        self._cc_port = PORT
        self._last_syspatch_clean = False
        self._last_write_pre_dd = False
        self.work_dir = os.path.join(data_dir, 'work')
        os.makedirs(self.work_dir, exist_ok=True)

    # ------------------------------------------------------------------ adb
    def _run_adb(self, args, timeout=30, stdin_bytes=None):
        cmd = [self.adb_exe]
        if self.serial:
            cmd += ['-s', self.serial]
        cmd += list(args)
        return run_process(cmd, timeout=timeout, stdin_bytes=stdin_bytes)

    def list_adb(self):
        rc, out, err = run_process([self.adb_exe, 'devices'], timeout=15)
        entries = []
        for line in out.splitlines():
            line = line.strip()
            if not line or line.startswith('List of devices') or line.startswith('*'):
                continue
            parts = line.split(None, 1)
            if len(parts) >= 2:
                rest = parts[1].strip()
                rest_low = rest.lower()
                if 'no permissions' in rest_low or 'insufficient permissions' in rest_low:
                    state = 'no permissions'
                else:
                    state = rest.split()[0]
                entries.append((parts[0], state))
        return entries

    def shell_text(self, cmd, timeout=20):
        rc, out, err = self._run_adb(['shell', cmd], timeout=timeout)
        return rc, (out + err).strip()

    def getprop(self, name, timeout=10):
        rc, out, err = self._run_adb(['shell', 'getprop', name], timeout=timeout)
        return out.strip()

    def push(self, local, remote, timeout=90):
        rc, out, err = self._run_adb(['push', local, remote], timeout=timeout)
        txt = (out + err).strip()
        has_err = bool(re.search(r'(?im)^(?:adb(?:\.exe)?:\s*)?error:|\bfailed to copy\b', txt))
        if rc != 0 or has_err:
            raise UnlockError('adb push %s -> %s failed: %s' % (os.path.basename(local), remote, txt[-300:]))
        return txt

    def pull(self, remote, local, timeout=90):
        rc, out, err = self._run_adb(['pull', remote, local], timeout=timeout)
        return rc, out, err

    def wait_for_device(self, timeout=90):
        t0 = time.time()
        last_note = 0.0
        saw_unauth = False
        saw_no_perm = False
        while time.time() - t0 < timeout:
            entries = self.list_adb()
            if self.serial:
                ready = [s for s, st in entries if s == self.serial and st == 'device']
                unauth = [s for s, st in entries if s == self.serial and st == 'unauthorized']
                no_perm = [s for s, st in entries if s in (self.serial, '????????????') and st == 'no permissions']
            else:
                ready = [s for s, st in entries if st == 'device']
                unauth = [s for s, st in entries if st == 'unauthorized']
                no_perm = [s for s, st in entries if st == 'no permissions']
            if len(ready) == 1:
                self.serial = ready[0]
                return self.serial
            if len(ready) > 1:
                quests = []
                for s in ready:
                    _, out, _ = run_process([self.adb_exe, '-s', s, 'shell', 'getprop', 'ro.product.model'], timeout=10)
                    if out.strip() == MODEL_NAME:
                        quests.append(s)
                if len(quests) == 1:
                    self.serial = quests[0]
                    return self.serial
                if len(quests) > 1:
                    raise UnlockError('Multiple Quest 3 headsets connected (%s). Re-run with --serial <serial>.'
                                      % ', '.join(quests))
                raise UnlockError('Multiple adb devices connected (%s) and none reported model %r. '
                                  'Disconnect extra devices or pass --serial.' % (', '.join(ready), MODEL_NAME))
            if no_perm and not saw_no_perm:
                saw_no_perm = True
                self.log('[!] Headset is connected but Linux USB permissions deny access (adb: no permissions).')
                self.log('    Run "./quest3-unlocker.sh --setup" to install udev rules, then replug the headset.')
            if unauth and not saw_unauth:
                saw_unauth = True
                self.log('[!] Headset is connected but USB debugging is not authorized.')
                self.log('    Put on the headset and tap "Allow" on the "Allow USB debugging?" prompt.')
            now = time.time() - t0
            if now - last_note >= 15:
                last_note = now
                if not entries and not saw_unauth and not saw_no_perm:
                    self.log('[*] Waiting for a Quest 3 in USB debugging mode... (%.0fs)' % now)
                elif entries:
                    self.log('[*] Waiting for authorized adb device (states: %s)...' % ', '.join('%s:%s' % e for e in entries))
            time.sleep(2)
        if saw_no_perm:
            raise UnlockError(
                'ADB device is connected but denied by Linux USB permissions (no permissions). '
                'Run "./quest3-unlocker.sh --setup" to install udev rules for VIDs 2833/18d1, '
                'replug the headset, and try again.')
        if self.serial:
            raise UnlockError('Authorized adb device %r not found within %ds.' % (self.serial, timeout))
        raise UnlockError(
            'No authorized adb device found. Connect the Quest 3 via USB, put on the '
            'headset and accept the "Allow USB debugging" prompt, then run again.')

    # ----------------------------------------------------------------- fastboot
    def _list_fastboot_status(self):
        rc, out, err = run_process([self.fastboot_exe, 'devices'], timeout=15)
        entries = []
        no_perm = False
        for line in err.splitlines():
            s = line.strip()
            low = s.lower()
            if 'no permissions' in low or 'insufficient permissions' in low or s.startswith('????????????'):
                no_perm = True
        for line in out.splitlines():
            s = line.strip()
            if not s:
                continue
            low = s.lower()
            if 'no permissions' in low or 'insufficient permissions' in low or s.startswith('????????????'):
                no_perm = True
                continue
            has_tab = '\t' in s
            if has_tab:
                serial, desc = s.split('\t', 1)
                serial = serial.strip()
                desc = desc.strip()
            else:
                parts = s.split(None, 1)
                if len(parts) < 2:
                    continue
                serial, desc = parts[0], parts[1].strip()
            if not serial or any(c.isspace() for c in serial) or serial.endswith(':'):
                continue
            desc_low = desc.lower()
            if has_tab:
                if desc and 'error:' not in desc_low and 'failed' not in desc_low and 'usage:' not in desc_low:
                    entries.append((serial, desc))
            elif 'fastboot' in desc_low or 'bootloader' in desc_low:
                entries.append((serial, desc))
        return entries, no_perm

    def list_fastboot(self):
        entries, _ = self._list_fastboot_status()
        return entries

    def fastboot_serial_present(self):
        return any(s == self.serial for s, _ in self.list_fastboot())

    def wait_for_fastboot_device(self, timeout=90):
        t0 = time.time()
        last_note = 0.0
        no_perm_since = None
        while time.time() - t0 < timeout:
            entries, no_perm = self._list_fastboot_status()
            if self.serial:
                if any(s == self.serial for s, _ in entries):
                    time.sleep(0.5)
                    return self.serial
            elif len(entries) == 1:
                self.serial = entries[0][0]
                time.sleep(0.5)
                return self.serial
            elif len(entries) > 1:
                serials = ', '.join(s for s, _ in entries)
                raise UnlockError('Multiple fastboot devices connected (%s). Re-run with --serial <serial>.' % serials)
            if no_perm:
                if no_perm_since is None:
                    no_perm_since = time.time()
                    self.log('[!] Fastboot device detected but Linux USB permissions deny access (no permissions).')
                elif time.time() - no_perm_since >= 4:
                    raise UnlockError(
                        'Quest 3 is in fastboot mode, but Linux USB permissions deny fastboot access. '
                        'Run "./quest3-unlocker.sh --setup" to install udev rules for VIDs 2833/18d1, '
                        'then re-run with --resume-fastboot.')
            else:
                no_perm_since = None
            now = time.time() - t0
            if now - last_note >= 15:
                last_note = now
                self.log('[*] Waiting for a Quest 3 in fastboot mode... (%.0fs)' % now)
            time.sleep(1)
        hint = ('check Windows fastboot USB drivers.'
                if linux_env.is_windows()
                else 'verify Linux USB/udev permissions (run --setup) and cable connection.')
        raise UnlockError('No fastboot device found within %ds. Connect the Quest 3 in fastboot mode and %s'
                          % (timeout, hint))

    def fastboot_getvar(self, name, timeout=20):
        rc, out, err = self.fb(['getvar', name], timeout=timeout)
        txt = ((out or '') + '\n' + (err or '')).replace('\r\n', '\n').replace('\r', '\n')
        m = re.search(r'(?m)^%s:[ \t]*([^\n]+?)[ \t]*$' % re.escape(name), txt)
        return m.group(1).strip() if m else ''

    def pending_flash_path(self):
        return os.path.join(self.work_dir, 'pending_flash.json')

    def save_pending_flash(self, slot, build, stage='syspatch_verified', need_wipe=False):
        path = self.pending_flash_path()
        part = path + '.part'
        with open(part, 'w', encoding='utf-8') as f:
            json.dump({
                'serial': self.serial,
                'slot': slot,
                'build': build,
                'stage': stage,
                'need_wipe': bool(need_wipe),
            }, f)
        os.replace(part, path)

    def load_pending_flash(self):
        path = self.pending_flash_path()
        if not os.path.exists(path):
            return None
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def clear_pending_flash(self):
        path = self.pending_flash_path()
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass

    def fb(self, args, timeout=60):
        cmd = [self.fastboot_exe, '-s', self.serial] + list(args)
        return run_process(cmd, timeout=timeout)

    def wait_fastboot(self, timeout=90):
        t0 = time.time()
        no_perm_since = None
        while time.time() - t0 < timeout:
            entries, no_perm = self._list_fastboot_status()
            if any(s == self.serial for s, _ in entries):
                time.sleep(0.5)
                return True
            if no_perm:
                if no_perm_since is None:
                    no_perm_since = time.time()
                    self.log('[!] Fastboot device detected but Linux USB permissions deny access (no permissions).')
                elif time.time() - no_perm_since >= 4:
                    raise UnlockError(
                        'Headset entered fastboot mode, but Linux USB permissions deny fastboot access. '
                        'Run "./quest3-unlocker.sh --setup" to install udev rules for VIDs 2833/18d1, '
                        'then re-run with --resume-fastboot.')
            else:
                no_perm_since = None
            time.sleep(1)
        return False

    # --------------------------------------------------------------- root
    @staticmethod
    def _has_uid0(out):
        return bool(re.search(r'\buid=0\(', out or ''))

    def detect_root(self):
        self.root_mode = None
        rc, out, err = self._run_adb(['shell', 'id'], timeout=8)
        if self._has_uid0(out):
            self.root_mode = 'shell'
            return True
        probe = b'id\nexit\n'
        for cand in SU_CANDIDATES:
            rc, out, err = self._run_adb(['shell', cand], timeout=8, stdin_bytes=probe)
            if self._has_uid0(out):
                self.root_mode = 'su'
                self.su_path = cand
                self.su_cmd = [cand]
                return True
            sh_cmd = '%s -c /system/bin/sh' % cand
            rc2, out2, err2 = self._run_adb(['shell', sh_cmd], timeout=8, stdin_bytes=probe)
            if self._has_uid0(out2):
                self.root_mode = 'su'
                self.su_path = cand
                self.su_cmd = [sh_cmd]
                return True
        return False

    def run_root_script(self, script, timeout=60):
        """Feed a script to a root shell on stdin (root adbd or `adb shell su`)."""
        if not self.root_mode:
            raise UnlockError('root not established')
        payload = (script.rstrip('\n') + '\necho __Q3_EXIT__=$?\nexit\n').encode('utf-8')
        if self.root_mode == 'shell':
            return self._run_adb(['shell'], timeout=timeout, stdin_bytes=payload)
        return self._run_adb(['shell'] + list(self.su_cmd), timeout=timeout, stdin_bytes=payload)

    def root_capture(self, cmd, timeout=90):
        nonce = os.urandom(6).hex()
        out_remote = '/data/local/tmp/q3_out_%s.txt' % nonce
        rc_remote = '/data/local/tmp/q3_rc_%s.txt' % nonce
        script = ('(\n' + cmd + '\n) > %s 2>&1\n'
                  'echo $? > %s\n'
                  'chmod 666 %s %s 2>/dev/null\n'
                  % (out_remote, rc_remote, out_remote, rc_remote))
        s_rc, s_out, s_err = self.run_root_script(script, timeout=timeout)
        if s_rc == -999:
            self._run_adb(['shell', 'rm -f %s %s' % (out_remote, rc_remote)], timeout=10)
            raise UnlockError('root command timed out after %.0fs (err=%r)' % (timeout, s_err[-300:]))
        rc2, out, err = self._run_adb(
            ['shell', 'if [ -f %s ]; then cat %s 2>/dev/null; echo; echo __Q3_RC__; cat %s 2>/dev/null; '
                       'else echo __Q3_MISSING__; fi; rm -f %s %s'
                       % (rc_remote, out_remote, rc_remote, out_remote, rc_remote)],
            timeout=30)
        out = out.replace('\r\n', '\n').replace('\r', '\n')
        if '__Q3_MISSING__' in out:
            raise UnlockError('root command failed to run (adb rc=%s out=%r err=%r)'
                              % (s_rc, s_out[-300:], s_err[-300:]))
        body, sep, tail = out.rpartition('__Q3_RC__')
        if not sep:
            raise UnlockError('root command produced no result (adb rc=%s out=%r err=%r)'
                              % (s_rc, out[-400:], (err or s_err)[-400:]))
        code = None
        for line in reversed(tail.splitlines()):
            line = line.strip()
            if line and line.lstrip('-').isdigit():
                code = int(line)
                break
        if code is None:
            raise UnlockError('root command returned no exit status (adb rc=%s out=%r err=%r)'
                              % (s_rc, s_out[-300:], s_err[-300:]))
        return code, body.strip('\n')

    def push_device_tools(self):
        dev_dir = os.path.join(self.res, 'assets', 'device')
        prep = 'pkill -x cc_passthrough 2>/dev/null || true; rm -f /data/local/tmp/rb_bl /data/local/tmp/rpmb_dump /data/local/tmp/cc_passthrough'
        if self.root_mode:
            try:
                self.root_capture(prep, timeout=15)
            except Exception:
                self.shell_text(prep, timeout=15)
        else:
            self.shell_text(prep, timeout=15)
        for name, remote in (('rb_bl', '/data/local/tmp/rb_bl'),
                             ('rpmb_dump', '/data/local/tmp/rpmb_dump'),
                             ('cc_passthrough', '/data/local/tmp/cc_passthrough')):
            self.push(os.path.join(dev_dir, name), remote, timeout=90)
        rc, out = self.shell_text('chmod 755 /data/local/tmp/rb_bl /data/local/tmp/rpmb_dump /data/local/tmp/cc_passthrough', timeout=15)
        if rc != 0:
            raise UnlockError('chmod device tools failed (rc=%s out=%r)' % (rc, out[-200:]))

    def push_tiramisu_bundle(self):
        tira = os.path.join(self.res, 'assets', 'tiramisu')
        self.shell_text('pkill -x tiramisu_exp 2>/dev/null || true; rm -f /data/local/tmp/tiramisu_exp; mkdir -p /data/local/tmp/.tiramisu', timeout=15)
        for local, remote in (
            (os.path.join(tira, 'libtiramisu.so'), '/data/local/tmp/tiramisu_exp'),
            (os.path.join(tira, 'tiramisu-root'), '/data/local/tmp/.tiramisu/tiramisu-root'),
            (os.path.join(tira, 'ksud'), '/data/local/tmp/.tiramisu/ksud'),
            (os.path.join(tira, 'kernelsu-quest.ko'), '/data/local/tmp/.tiramisu/kernelsu-quest.ko'),
            (os.path.join(tira, 'SukiSU_Nova.apk'), '/data/local/tmp/.tiramisu/SukiSU_Nova.apk'),
        ):
            self.push(local, remote, timeout=180)
        rc, out = self.shell_text('chmod 755 /data/local/tmp/tiramisu_exp /data/local/tmp/.tiramisu/*', timeout=15)
        if rc != 0:
            raise UnlockError('chmod tiramisu bundle failed (rc=%s out=%r)' % (rc, out[-200:]))
        self.push_device_tools()

    def ensure_root(self, timeout=150, build=None):
        if self.detect_root():
            self.log('[+] Root already available (%s).'
                     % ('persistent root adb shell' if self.root_mode == 'shell' else self.su_path))
            self.push_device_tools()
            return
        if build is not None and build not in TIRAMISU_BUILDS:
            raise UnlockError(
                'No root is currently available and bundled Tiramisu only supports build %s '
                '(detected %s). Sideload %s or establish root first.'
                % (', '.join(TIRAMISU_BUILDS), build, TIRAMISU_BUILDS[0]))
        self.log('[*] No root yet - deploying Tiramisu temporary root (takes ~30-90s)...')
        self.push_tiramisu_bundle()
        self.shell_text('setsid /data/local/tmp/tiramisu_exp > /data/local/tmp/tira_now.log 2>&1 < /dev/null &', timeout=15)
        self.log('    Tiramisu launched; waiting for root...')
        t0 = time.time()
        last_note = 0.0
        dead_since = None
        while time.time() - t0 < timeout:
            time.sleep(3)
            if self.detect_root():
                self.log('[+] Tiramisu root ready after %.0fs (%s).'
                         % (time.time() - t0, 'root adb shell' if self.root_mode == 'shell' else self.su_path))
                time.sleep(3)
                self.push_device_tools()
                return
            now = time.time() - t0
            if now >= 10:
                prc, pout = self.shell_text('pidof tiramisu_exp tiramisu-root 2>/dev/null', timeout=8)
                if prc != 0 and not pout.strip():
                    if dead_since is None:
                        dead_since = time.time()
                    elif time.time() - dead_since >= 12:
                        break
                else:
                    dead_since = None
            if now - last_note >= 15:
                last_note = now
                self.log('    still waiting for root... (%.0fs)' % now)
        rc, tail = self.shell_text('cat /data/local/tmp/tira_now.log 2>/dev/null | tail -30')
        raise UnlockError('Tiramisu did not produce root within %ds. Log tail:\n%s' % (timeout, tail[-1500:]))

    # --------------------------------------------------------------- RPMB
    def el1_rpmb_dump(self):
        local = os.path.join(self.work_dir, 'rpmb_dump.bin')
        if os.path.exists(local):
            os.remove(local)
        code, out = self.root_capture(
            'set -e\n'
            'echo 0 > /proc/sys/kernel/kptr_restrict\n'
            'rm -f /data/local/tmp/rpmb_dump.bin\n'
            'chmod 755 /data/local/tmp/rpmb_dump\n'
            '/data/local/tmp/rpmb_dump 8192\n'
            'chmod 644 /data/local/tmp/rpmb_dump.bin', timeout=90)
        if code != 0:
            raise UnlockError('rpmb_dump failed (rc=%s out=%r)' % (code, out[-300:]))
        try:
            rc, o, e = self.pull('/data/local/tmp/rpmb_dump.bin', local, timeout=60)
            if rc != 0 or not os.path.exists(local):
                raise UnlockError('pulling rpmb_dump.bin failed (rc=%s err=%r)'
                                  % (rc, (o + e)[-300:]))
            with open(local, 'rb') as f:
                b = f.read()
        finally:
            try:
                if os.path.exists(local):
                    os.remove(local)
            except OSError:
                pass
        if len(b) != 2097152:
            raise UnlockError('bad RPMB dump size %d (expected 2097152); helper output: %r'
                              % (len(b), out[-300:]))
        return b

    @staticmethod
    def parse_ovr0(rpmb):
        magic = rpmb[0x1800:0x1804]
        length = struct.unpack_from('<I', rpmb, 0x1804)[0]
        flags = struct.unpack_from('<I', rpmb, 0x1808)[0]
        if magic != b'OVR0' or length != 0xA28:
            raise UnlockError('unexpected RPMB OVR0 sector header: magic=%r len=%#x' % (magic, length))
        return flags

    def start_cc_passthrough(self, port=PORT, timeout=60):
        self._cc_port = port
        _, flist, _ = run_process([self.adb_exe, 'forward', '--list'], timeout=10)
        target_tok = 'tcp:%d' % port
        for line in flist.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == target_tok:
                run_process([self.adb_exe, '-s', parts[0], 'forward', '--remove', target_tok], timeout=10)
        f_rc, f_out, f_err = self._run_adb(['forward', target_tok, target_tok], timeout=15)
        if f_rc != 0:
            raise UnlockError('adb forward tcp:%d failed (rc=%s): %s'
                              % (port, f_rc, (f_out + f_err).strip()[-300:]))
        script = ('chmod 755 /data/local/tmp/cc_passthrough\n'
                  'pkill -x cc_passthrough\n'
                  'sleep 0.5\n'
                  'setsid /data/local/tmp/cc_passthrough %d > /data/local/tmp/cc_pt_stdout.log 2>&1 < /dev/null &\n' % port)
        self.run_root_script(script, timeout=20)
        t0 = time.time()
        last = None
        while time.time() - t0 < timeout:
            tcp = None
            try:
                tcp = rop_unlock.TcpIkm(port=port)
                lb = tcp.op1_leak()
                q = struct.unpack('<32Q', lb)
                cm_base = q[15] - 0x30c14
                self.log('[+] Keymaster bridge ready: cm_base=%#x srv=%#x' % (cm_base, q[19]))
                return tcp
            except Exception as e:
                last = e
                if tcp is not None:
                    try:
                        tcp.close()
                    except Exception:
                        pass
                time.sleep(1.0)
        try:
            _, logtxt = self.root_capture(
                'tail -20 /data/local/tmp/cc_pt_stdout.log /data/local/tmp/cc_pt.log 2>/dev/null || true',
                timeout=15)
        except Exception:
            logtxt = ''
        self.stop_cc_passthrough()
        raise UnlockError('cc_passthrough bridge did not come up (%s). Helper log: %r'
                          % (last, logtxt[-400:]))

    def stop_cc_passthrough(self):
        try:
            self.root_capture('pkill -x cc_passthrough || true', timeout=15)
        except Exception:
            pass
        try:
            self._run_adb(['forward', '--remove', 'tcp:%d' % self._cc_port], timeout=10)
        except Exception:
            pass

    # ------------------------------------------------------------ syspatch
    def _dm_table(self):
        code, out = self.root_capture(
            'for d in /sys/block/dm-*; do\n'
            '  n=$(cat $d/dm/name 2>/dev/null)\n'
            '  s=$(cat $d/size 2>/dev/null)\n'
            '  sl=$(ls $d/slaves 2>/dev/null | tr "\\n" ",")\n'
            '  echo "Q3DM $(basename $d)|$n|$s|$sl"\n'
            'done')
        if code != 0:
            raise UnlockError('could not enumerate device-mapper devices (rc=%s out=%r)' % (code, out[-300:]))
        dm = {}
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith('Q3DM '):
                continue
            parts = line[5:].split('|')
            if len(parts) != 4:
                continue
            name, size, slaves = parts[1], parts[2], parts[3]
            try:
                size_b = int(size) * 512
            except ValueError:
                size_b = -1
            dm[parts[0]] = {'name': name, 'size': size_b,
                            'slaves': [s for s in slaves.split(',') if s]}
        return dm

    @staticmethod
    def _parse_gpt_boot_slots(raw, lbs):
        if lbs not in (512, 4096) or len(raw) < lbs * 2:
            return None
        hdr = raw[lbs:lbs + 92]
        if len(hdr) < 92 or hdr[:8] != b'EFI PART':
            return None
        hdr_size, hdr_crc = struct.unpack_from('<II', hdr, 12)
        if hdr_size < 92 or hdr_size > lbs or lbs + hdr_size > len(raw):
            return None
        hdr_chk = bytearray(raw[lbs:lbs + hdr_size])
        hdr_chk[16:20] = b'\x00\x00\x00\x00'
        if (zlib.crc32(hdr_chk) & 0xffffffff) != hdr_crc:
            return None
        part_lba, num_entries, entry_size, entries_crc = struct.unpack_from('<QIII', hdr, 72)
        table_off = part_lba * lbs
        table_len = num_entries * entry_size
        if entry_size < 128 or num_entries == 0 or table_off + table_len > len(raw):
            return None
        if (zlib.crc32(raw[table_off:table_off + table_len]) & 0xffffffff) != entries_crc:
            return None
        slots = {}
        for i in range(num_entries):
            ent = raw[table_off + i * entry_size:table_off + (i + 1) * entry_size]
            if ent[:16] == b'\x00' * 16:
                continue
            name = ent[56:128].decode('utf-16le', 'ignore').split('\x00', 1)[0]
            if name in ('boot_a', 'boot_b'):
                fb = ent[54]
                slots[name[-1]] = {
                    'priority': fb & 0x03,
                    'active': bool(fb & 0x04),
                    'tries': (fb >> 3) & 0x07,
                    'successful': bool(fb & 0x40),
                    'unbootable': bool(fb & 0x80),
                    'raw': fb,
                }
        return slots if ('a' in slots and 'b' in slots) else None

    def _check_gpt_slot_attrs(self, slot):
        code, out = self.root_capture(
            'ba=$(readlink -f /dev/block/by-name/boot_a 2>/dev/null || true)\n'
            'if [ -n "$ba" ]; then\n'
            '  bn=$(basename "$ba")\n'
            '  sys_p=$(readlink -f "/sys/class/block/$bn" 2>/dev/null || true)\n'
            '  if [ -n "$sys_p" ]; then\n'
            '    disk=$(basename "$(dirname "$sys_p")")\n'
            '    if [ -b "/dev/block/$disk" ]; then\n'
            '      lbs=$(blockdev --getss "/dev/block/$disk" 2>/dev/null || cat "/sys/block/$disk/queue/logical_block_size" 2>/dev/null || echo 4096)\n'
            '      echo "Q3_GPT_DISK=$disk"\n'
            '      echo "Q3_GPT_LBS=$lbs"\n'
            '      echo "Q3_GPT_B64_START"\n'
            '      dd if="/dev/block/$disk" bs=4096 count=32 2>/dev/null | base64\n'
            '      echo "Q3_GPT_B64_END"\n'
            '    fi\n'
            '  fi\n'
            'fi', timeout=25)
        if code != 0:
            self.log('    [!] Warning: could not read GPT boot slot attributes (rc=%s); skipping GPT slot check.' % code)
            return
        m_b64 = re.search(r'(?ms)^Q3_GPT_B64_START\n(.*?)^Q3_GPT_B64_END$', out)
        m_lbs = re.search(r'(?m)^Q3_GPT_LBS=(\d+)$', out)
        if not m_b64 or not m_lbs:
            self.log('    [!] Warning: GPT boot slot header unavailable on device; skipping GPT slot check.')
            return
        try:
            raw = base64.b64decode(''.join(m_b64.group(1).split()))
            lbs = int(m_lbs.group(1))
        except Exception as e:
            self.log('    [!] Warning: could not decode GPT boot slot header (%s); skipping GPT slot check.' % e)
            return
        slots = self._parse_gpt_boot_slots(raw, lbs)
        if not slots:
            self.log('    [!] Warning: could not parse CRC-verified boot_a/boot_b GPT entries; skipping GPT slot check.')
            return
        sa, sb = slots['a'], slots['b']
        self.log('    GPT slot attrs: a=(active=%d prio=%d tries=%d succ=%d unboot=%d) '
                 'b=(active=%d prio=%d tries=%d succ=%d unboot=%d)'
                 % (int(sa['active']), sa['priority'], sa['tries'], int(sa['successful']), int(sa['unbootable']),
                    int(sb['active']), sb['priority'], sb['tries'], int(sb['successful']), int(sb['unbootable'])))
        cur = slots[slot]
        other_slot = 'b' if slot == 'a' else 'a'
        other = slots[other_slot]
        if cur['unbootable']:
            raise UnlockError('GPT marks current slot %s as unbootable. Refusing to continue.' % slot)
        if (other['active'] and not cur['active']) or (
            not cur['active'] and other['priority'] > cur['priority']
            and not other['unbootable'] and (other['successful'] or other['tries'] > 0)
        ):
            raise UnlockError(
                'A pending OTA update has already switched the next-boot GPT active slot to %s '
                '(currently running slot %s). Reboot or cancel the pending update before running.'
                % (other_slot, slot))
        if not cur['successful']:
            raise UnlockError(
                'Current slot %s is not marked boot-successful in GPT yet (tries_remaining=%d, '
                'e.g. right after an OTA or sideload). Wait 1-2 minutes for boot verification '
                'to finish and reboot once before running.' % (slot, cur['tries']))

    def check_ota_and_slots(self, slot):
        code, out = self.root_capture(
            'sc=$(command -v snapshotctl 2>/dev/null || true)\n'
            'if [ -n "$sc" ]; then\n'
            '  echo "Q3_SNAP_START"\n'
            '  "$sc" dump 2>&1 || true\n'
            '  echo "Q3_SNAP_END"\n'
            'fi\n'
            'dc=$(command -v dmctl 2>/dev/null || true)\n'
            'if [ -n "$dc" ]; then\n'
            '  echo "Q3_DM_START"\n'
            '  "$dc" table system_%s 2>&1 || true\n'
            '  echo "Q3_DM_END"\n'
            'fi\n'
            'ue=$(command -v update_engine_client 2>/dev/null || true)\n'
            'if [ -n "$ue" ]; then\n'
            '  echo "Q3_UE_START"\n'
            '  "$ue" --status 2>&1 || true\n'
            '  echo "Q3_UE_END"\n'
            'fi\n'
            'bc=$(command -v bootctl 2>/dev/null || true)\n'
            'if [ -n "$bc" ]; then\n'
            '  cur=$("$bc" get-current-slot 2>/dev/null || true)\n'
            '  act=$("$bc" get-active-boot-slot 2>/dev/null || true)\n'
            '  echo "Q3_CUR=$cur"\n'
            '  echo "Q3_ACT=$act"\n'
            '  if [ "$cur" = "0" ] || [ "$cur" = "1" ]; then\n'
            '    "$bc" is-slot-marked-successful "$cur" >/dev/null 2>&1\n'
            '    echo "Q3_SUCC=$?"\n'
            '  fi\n'
            'fi' % slot, timeout=25)
        if code != 0:
            raise UnlockError('OTA/slot preflight command failed (rc=%s out=%r)' % (code, out[-300:]))

        def section(tag):
            m = re.search(r'(?ms)^Q3_%s_START\n(.*?)^Q3_%s_END$' % (tag, tag), out)
            return m.group(1) if m else None

        snap = section('SNAP')
        if snap is not None:
            m_state = re.search(r'(?im)^Update state:\s*(.+?)\s*$', snap)
            if not m_state:
                raise UnlockError(
                    'snapshotctl dump did not report Update state (out=%r). '
                    'Refusing to continue without verified Virtual A/B state.' % snap.strip()[-240:])
            if m_state.group(1).lower() != 'none':
                raise UnlockError(
                    'Virtual A/B OTA snapshot is active (Update state: %s). '
                    'Wait for update verification/merge to finish and reboot before running.'
                    % m_state.group(1))
            m_slot = re.search(r'(?im)^Current slot:\s*(_?[ab])\s*$', snap)
            if m_slot and m_slot.group(1).lstrip('_') != slot:
                raise UnlockError(
                    'snapshotctl current slot (%s) disagrees with ro.boot.slot_suffix (_%s). '
                    'Refusing to continue.' % (m_slot.group(1), slot))

        dm_tbl = section('DM')
        if dm_tbl is not None:
            targets = re.findall(r'(?m)^\s*\d+-\d+:\s*([A-Za-z0-9_-]+)', dm_tbl)
            if not targets:
                raise UnlockError(
                    'dmctl table system_%s returned no device-mapper targets (out=%r). '
                    'Refusing to continue.' % (slot, dm_tbl.strip()[-240:]))
            non_linear = sorted({t for t in targets if t != 'linear'})
            if non_linear:
                raise UnlockError(
                    'system_%s uses non-linear device-mapper target(s) (%s). '
                    'Wait for any Virtual A/B OTA snapshot merge to finish and reboot before running.'
                    % (slot, ', '.join(non_linear)))

        ue_out = section('UE')
        if ue_out:
            m_op = re.search(r'(?m)^CURRENT_OP=(\S+)', ue_out)
            if m_op and m_op.group(1) != 'UPDATE_STATUS_IDLE':
                raise UnlockError(
                    'update_engine reports an active or pending OTA state (%s). '
                    'Wait for it to finish or reboot before running.' % m_op.group(1))

        vals = {}
        for line in out.splitlines():
            if line.startswith('Q3_') and '=' in line:
                k, v = line.split('=', 1)
                vals[k.strip()] = v.strip()
        slot_idx = '0' if slot == 'a' else '1'
        cur = vals.get('Q3_CUR', '')
        act = vals.get('Q3_ACT', '')
        succ = vals.get('Q3_SUCC', '')
        if cur in ('0', '1') and cur != slot_idx:
            raise UnlockError('bootctl current slot (%s) disagrees with ro.boot.slot_suffix (_%s). '
                              'Refusing to continue.' % (cur, slot))
        if act in ('0', '1') and act != slot_idx:
            other = 'a' if act == '0' else 'b'
            raise UnlockError('A pending OTA update has already switched the next-boot active slot to %s '
                              '(currently running slot %s). Reboot or cancel the pending update before running.'
                              % (other, slot))
        if succ and succ not in ('0', '64'):
            raise UnlockError('Current slot %s is not marked boot-successful yet (e.g. right after an OTA or sideload). '
                              'Wait 1-2 minutes for boot verification to finish, then re-run.' % slot)
        if not act or not succ or succ == '64':
            self._check_gpt_slot_attrs(slot)

    def find_system_device(self, slot, image_size):
        dm = self._dm_table()

        def is_dm(name):
            return name in dm

        def is_linear_candidate(d):
            i = dm[d]
            return i['size'] == image_size and bool(i['slaves']) and not any(is_dm(s) for s in i['slaves'])

        def dm_descendants(root):
            stack = list(dm[root]['slaves'])
            seen = set()
            out = []
            while stack:
                s = stack.pop(0)
                if s in seen:
                    continue
                seen.add(s)
                if s in dm:
                    out.append(s)
                    stack.extend(dm[s]['slaves'])
            return out

        want = 'system_%s' % slot
        exact = [d for d, i in dm.items() if i['name'] == want]
        cands = exact + [d for d, i in dm.items()
                         if i['name'].startswith(want) and d not in exact
                         and 'cow' not in i['name'].lower()
                         and 'snapshot' not in i['name'].lower()
                         and not i['name'].lower().endswith('-base')]
        for d in cands:
            for s in dm_descendants(d):
                sname = dm[s]['name'].lower()
                if 'cow' in sname or 'snapshot' in sname:
                    raise UnlockError('Virtual A/B OTA snapshot slave %s is active under %s. '
                                      'Wait for the update merge to finish and reboot before running.'
                                      % (dm[s]['name'], want))
        pick = None
        for d in cands:
            if is_linear_candidate(d):
                pick = d
                break
        if pick is None:
            for d in cands:
                for s in dm_descendants(d):
                    if is_linear_candidate(s):
                        pick = s
                        break
                if pick:
                    break
        if pick is None:
            names = ', '.join('%s=%s' % (d, i['name']) for d, i in sorted(dm.items()))
            raise UnlockError('could not find a writable linear system_%s block device of size %d (dm devices: %s)'
                              % (slot, image_size, names))
        picked_name = dm[pick]['name']
        if picked_name != want and re.fullmatch(r'[A-Za-z0-9_.-]+', picked_name):
            dc_rc, dc_out = self.root_capture(
                'dc=$(command -v dmctl 2>/dev/null || true)\n'
                'if [ -n "$dc" ]; then echo Q3_HAS_DMCTL=1; "$dc" table %s 2>&1 || true; fi' % picked_name,
                timeout=15)
            if dc_rc == 0 and 'Q3_HAS_DMCTL=1' in dc_out:
                targets = re.findall(r'(?m)^\s*\d+-\d+:\s*([A-Za-z0-9_-]+)', dc_out)
                non_linear = sorted({t for t in targets if t != 'linear'})
                if not targets or non_linear:
                    raise UnlockError(
                        'picked device %s (%s) is not a linear dm target (targets=%r).'
                        % (pick, picked_name, targets))
        return '/dev/block/' + pick

    def _read_block_hashes(self, dev, bs, blocks):
        res = []
        tmp = '/data/local/tmp/q3_blk_%s.bin' % os.urandom(4).hex()
        for b in blocks:
            c, o = self.root_capture(
                'set -e\n'
                'trap \'rm -f %s\' EXIT\n'
                'dd if=%s of=%s bs=%d skip=%d count=1 2>/dev/null\n'
                'sz=$(wc -c < %s)\n'
                '[ "$sz" -eq %d ]\n'
                'sha256sum %s' % (tmp, dev, tmp, bs, b['block'], tmp, bs, tmp), timeout=30)
            mm = re.search(r'\b([0-9a-f]{64})\b', o.lower())
            if c != 0 or not mm:
                raise UnlockError('failed to read system block %d (rc=%s out=%r)'
                                  % (b['block'], c, o[-200:]))
            res.append(mm.group(1))
        return res

    def _full_hash(self, dev, prefix=''):
        c, o = self.root_capture(prefix + 'sha256sum %s' % dev, timeout=300)
        mm = re.search(r'\b([0-9a-f]{64})\b', o.lower())
        if c != 0 or not mm:
            raise UnlockError('could not read system partition %s (rc=%s out=%r)' % (dev, c, o[-300:]))
        return mm.group(1)

    def _write_syspatch_blocks(self, dev, bs, target_blocks, field):
        blob = b''.join(base64.b64decode(b[field]) for b in target_blocks)
        want_len = len(blob)
        want_sha = hashlib.sha256(blob).hexdigest()
        nonce = os.urandom(4).hex()
        local = os.path.join(self.work_dir, 'q3_syspatch_%s.bin' % nonce)
        remote = '/data/local/tmp/q3_syspatch_%s.bin' % nonce
        self._last_write_pre_dd = True
        with open(local, 'wb') as f:
            f.write(blob)
        try:
            self.push(local, remote, timeout=30)
            cmds = [
                'sz=$(wc -c < %s 2>/dev/null) || { echo "pushed blob size check failed"; exit 4; }' % remote,
                '[ "$sz" -eq %d ] || { echo "pushed blob size mismatch ($sz != %d)"; exit 4; }' % (want_len, want_len),
                'sha_line=$(sha256sum %s 2>/dev/null) || { echo "pushed blob sha256 check failed"; exit 4; }' % remote,
                'set -- $sha_line; [ "$1" = "%s" ] || { echo "pushed blob sha256 mismatch ($1 != %s)"; exit 4; }' % (want_sha, want_sha),
                'blockdev --setrw %s || { echo "blockdev --setrw failed"; exit 3; }' % dev,
                'ro=$(blockdev --getro %s 2>/dev/null) || { echo "blockdev --getro failed"; exit 3; }' % dev,
                '[ "$ro" = "0" ] || { echo "device still read-only"; exit 3; }',
            ]
            for i, b in enumerate(target_blocks):
                cmds.append('dd if=%s of=%s bs=%d skip=%d seek=%d count=1 conv=notrunc 2>&1'
                            % (remote, dev, bs, i, b['block']))
            cmds.append('sync')
            self._last_write_pre_dd = False
            code, out = self.root_capture('set -e\n' + '\n'.join(cmds), timeout=60)
            return code, out
        finally:
            try:
                self.root_capture('rm -f %s' % remote, timeout=15)
            except Exception:
                pass
            try:
                if os.path.exists(local):
                    os.remove(local)
            except OSError:
                pass

    def preflight_syspatch(self, slot, build):
        with open(os.path.join(self.res, 'assets', 'syspatch.json')) as f:
            data = json.load(f)
        if build not in data['builds']:
            raise UnlockError('no syspatch data bundled for build %r' % build)
        sp = data['builds'][build]
        bs = data['block_size']
        image_size = data['image_size']
        blocks = sp['blocks']
        dev = self.find_system_device(slot, image_size)
        self.log('[*] System device for slot %s (build %s): %s' % (slot, build, dev))

        pre_hash = self._full_hash(dev)
        cur = self._read_block_hashes(dev, bs, blocks)
        states = []
        for b, h in zip(blocks, cur):
            if h == b['before_sha256']:
                states.append('before')
            elif h == b['after_sha256']:
                states.append('after')
            else:
                raise UnlockError('system block %d has unexpected contents (%s...) - not the 5314 '
                                  'stock layout. Refusing to patch.' % (b['block'], h[:16]))

        if pre_hash == sp['final_sha256']:
            if any(s != 'after' for s in states):
                raise UnlockError('system full hash matches final but patch blocks differ')
            self.log('[=] /system (slot %s) is already patched (SHA-256 %s... = final).' % (slot, pre_hash[:16]))
            return {'status': 'already', 'dev': dev, 'bs': bs, 'blocks': blocks, 'sp': sp, 'need': []}
        if all(s == 'after' for s in states):
            self.log('[=] /system (slot %s): all 4 boot-fix blocks already contain the patched bytes '
                     '(whole-image SHA-256 %s... differs from the reference final %s...; other unrelated '
                     'system modifications are present). Skipping the system patch.'
                     % (slot, pre_hash[:16], sp['final_sha256'][:16]))
            return {'status': 'already', 'dev': dev, 'bs': bs, 'blocks': blocks, 'sp': sp, 'need': []}
        if any(s == 'after' for s in states) and any(s == 'before' for s in states):
            need = [b for b, s in zip(blocks, states) if s == 'before']
            done = len(blocks) - len(need)
            self.log('[!] Detected interrupted /system patch (%d/%d blocks already patched); '
                     'will finish remaining %d block(s) and verify full SHA-256.'
                     % (done, len(blocks), len(need)))
            return {'status': 'partial', 'dev': dev, 'bs': bs, 'blocks': blocks, 'sp': sp, 'need': need}
        if pre_hash != sp['stock_sha256']:
            raise UnlockError(
                'system_%s on the headset does not match the expected 5314 stock image '
                '(sha256 %s...; expected stock %s... or patched %s...). Refusing to patch.'
                % (slot, pre_hash[:16], sp['stock_sha256'][:16], sp['final_sha256'][:16]))
        if any(s != 'before' for s in states):
            raise UnlockError('system full hash is stock but patch blocks are inconsistent - refusing to write')
        self.log('    Stock system SHA-256 matches expected (%s...); %d block(s) ready to patch.'
                 % (pre_hash[:16], len(blocks)))
        return {'status': 'need', 'dev': dev, 'bs': bs, 'blocks': blocks, 'sp': sp, 'need': list(blocks)}

    def apply_syspatch(self, slot, build, preflight=None):
        self._last_syspatch_clean = False
        plan = preflight if preflight is not None else self.preflight_syspatch(slot, build)
        if plan['status'] == 'already':
            self._last_syspatch_clean = True
            return 'already'
        dev = plan['dev']
        bs = plan['bs']
        blocks = plan['blocks']
        sp = plan['sp']
        need = plan['need']
        was_stock = (plan['status'] == 'need')
        self.log('    Applying %d block(s) to %s...' % (len(need), dev))

        def rollback():
            try:
                rc_rb, out_rb = self._write_syspatch_blocks(dev, bs, need, 'before_b64')
                if rc_rb == 0:
                    rb_cur = self._read_block_hashes(dev, bs, need)
                    if all(h == b['before_sha256'] for b, h in zip(need, rb_cur)):
                        self.log('    [!] Rolled back and verified %d /system block(s) to pre-write bytes.' % len(need))
                        if was_stock:
                            self._last_syspatch_clean = True
                        return True
                    self.log('    [!] Rollback readback mismatch; /system may be in a partial state.')
                    return False
                self.log('    [!] Rollback of /system blocks failed (rc=%s out=%r)' % (rc_rb, out_rb[-200:]))
            except Exception as e:
                self.log('    [!] Rollback of /system blocks raised: %s' % e)
            return False

        try:
            code, out = self._write_syspatch_blocks(dev, bs, need, 'after_b64')
        except UnlockError:
            if was_stock and self._last_write_pre_dd:
                self._last_syspatch_clean = True
            raise
        if code != 0:
            if code in (3, 4):
                if was_stock:
                    self._last_syspatch_clean = True
            else:
                rollback()
            raise UnlockError('writing system patch blocks failed (rc=%s out=%r)' % (code, out[-400:]))
        self.log('    wrote %d block(s) to %s; verifying readback...' % (len(need), dev))

        cur2 = self._read_block_hashes(dev, bs, blocks)
        for b, h in zip(blocks, cur2):
            if h != b['after_sha256']:
                rollback()
                raise UnlockError('system block %d readback mismatch after write (%s... != %s...)'
                                  % (b['block'], h[:16], b['after_sha256'][:16]))
        post_hash = self._full_hash(dev, 'sync\n')
        if post_hash != sp['final_sha256']:
            rollback()
            raise UnlockError('system full SHA-256 after patch is %s..., expected %s...'
                              % (post_hash[:16], sp['final_sha256'][:16]))
        self.log('[+] /system (slot %s) patched and verified: SHA-256 %s... = final.' % (slot, post_hash[:16]))
        return 'patched'

    def prepare_boot_image(self, build):
        with open(os.path.join(self.res, 'assets', 'images', 'manifest.json')) as f:
            man = json.load(f)
        if build not in man['boot']:
            raise UnlockError('no bundled boot image for build %r' % build)
        ent = man['boot'][build]
        src = os.path.join(self.res, 'assets', 'images', ent['zlib'])
        out_dir = os.path.join(self.work_dir, 'images')
        os.makedirs(out_dir, exist_ok=True)
        out = os.path.join(out_dir, 'boot_%s_p2.img' % build)
        if os.path.exists(out) and os.path.getsize(out) == ent['size'] and file_sha256(out) == ent['sha256']:
            self.log('[=] Using cached patched boot image for build %s.' % build)
            return out
        self.log('[*] Extracting patched boot image for build %s (35 MB -> 96 MB)...' % build)
        h = hashlib.sha256()
        total = 0
        d = zlib.decompressobj()
        part = out + '.part'
        try:
            with open(src, 'rb') as fi, open(part, 'wb') as fo:
                while True:
                    c = fi.read(1 << 20)
                    if not c:
                        break
                    dec = d.decompress(c)
                    if dec:
                        fo.write(dec)
                        h.update(dec)
                        total += len(dec)
                dec = d.flush()
                if dec:
                    fo.write(dec)
                    h.update(dec)
                    total += len(dec)
            if total != ent['size'] or h.hexdigest() != ent['sha256']:
                raise UnlockError('bundled boot image for build %s failed its integrity check' % build)
            os.replace(part, out)
        except Exception:
            try:
                if os.path.exists(part):
                    os.remove(part)
            except OSError:
                pass
            raise
        return out

    def reboot_to_bootloader(self, timeout=90):
        self.log('[*] Rebooting to bootloader via rb_bl (safe SYS_reboot path)...')
        rb_rc, rb_out, rb_err = self.run_root_script(
            'sync\n'
            'chmod 755 /data/local/tmp/rb_bl\n'
            '/data/local/tmp/rb_bl bootloader', timeout=15)
        if '__Q3_EXIT__=' in (rb_out or ''):
            rb_msg = ((rb_out or '') + ' ' + (rb_err or '')).strip()[-300:]
            raise UnlockError('rb_bl returned without rebooting to bootloader (rc=%s out=%r)' % (rb_rc, rb_msg))
        if not self.wait_fastboot(timeout):
            rb_msg = (rb_out + ' ' + rb_err).strip()[-200:]
            extra = (' (rb_bl rc=%s out=%r)' % (rb_rc, rb_msg)) if rb_msg else ''
            hint = ('on Windows, verify the fastboot USB driver is installed'
                    if linux_env.is_windows()
                    else 'on Linux, verify USB/udev permissions for VIDs 2833/18d1 via --setup')
            raise UnlockError('headset did not enter fastboot mode within %ds%s (%s, then re-run with --resume-fastboot)'
                              % (timeout, extra, hint))
        self.root_mode = None
        self.log('[+] Headset is in fastboot mode (serial %s).' % self.serial)

    def _fb_checked(self, res, label, require_okay=True, require_substr=None):
        rc, out, err = res
        txt = ((out or '') + '\n' + (err or '')).replace('\r\n', '\n').replace('\r', '\n').strip()
        has_failed = bool(re.search(r'(?m)^FAILED\b|\bFAILED\s*\(', txt))
        has_err = bool(re.search(r'(?im)^(?:fastboot(?:\.exe)?:\s*)?error:', txt))
        has_okay = bool(re.search(r'(?m)^OKAY\b|\bOKAY\s*(?:\[|$)', txt))
        has_sub = (not require_substr) or (require_substr in txt)
        ok = (rc == 0 and not has_failed and not has_err and (not require_okay or has_okay) and has_sub)
        self.log('    [fastboot] %s -> %s' % (label, 'OK' if ok else 'FAILED'))
        for line in txt.splitlines():
            s = line.strip()
            if s:
                self.log('      %s' % s)
        if not ok:
            if rc == 0 and not has_failed and not has_err and (not require_okay or has_okay) and not has_sub:
                raise UnlockError('fastboot %s did not report %r: %s' % (label, require_substr, txt[-500:]))
            raise UnlockError('fastboot %s failed (rc=%s): %s' % (label, rc, txt[-500:]))
        return txt

    def verify_vbmeta_images(self, build):
        images_dir = os.path.join(self.res, 'assets', 'images')
        with open(os.path.join(images_dir, 'manifest.json')) as f:
            man = json.load(f)
        if build not in man['vbmeta']:
            raise UnlockError('no bundled vbmeta images for build %r' % build)
        vb = man['vbmeta'][build]
        paths = {}
        for key in ('vbmeta', 'vbmeta_system'):
            ent = vb[key]
            path = os.path.join(images_dir, ent['file'])
            if not os.path.exists(path):
                raise UnlockError('missing bundled %s image for build %s' % (key, build))
            with open(path, 'rb') as f:
                data = f.read()
            if len(data) != 65536 or data[:4] != b'AVB0':
                raise UnlockError('bundled %s image for build %s has invalid AVB0 header' % (key, build))
            flags = int.from_bytes(data[120:124], 'big')
            if flags != 0:
                raise UnlockError('bundled %s image for build %s has unexpected flags %#x' % (key, build, flags))
            if hashlib.sha256(data).hexdigest() != ent['sha256']:
                raise UnlockError('bundled %s image for build %s failed its integrity check' % (key, build))
            paths[key] = path
        return paths

    def flash_boot_fix(self, slot, build, need_wipe=False):
        if self.fastboot_getvar('is-userspace').lower() == 'yes':
            raise UnlockError('headset is in userspace fastbootd instead of bootloader fastboot; '
                              'reboot to bootloader and retry with --resume-fastboot.')
        unlocked = self.fastboot_getvar('unlocked')
        if unlocked != 'yes':
            raise UnlockError('fastboot reports bootloader NOT unlocked (unlocked=%r); refusing to flash.'
                              % unlocked)
        self.log('    [fastboot] unlocked: yes')
        cur_slot = self.fastboot_getvar('current-slot').lstrip('_')
        if cur_slot != slot:
            raise UnlockError('fastboot active slot mismatch (expected %s, got %r)' % (slot, cur_slot))
        self.log('    [fastboot] current-slot: %s' % slot)
        fb_product = self.fastboot_getvar('product')
        slot_succ = self.fastboot_getvar('slot-successful:%s' % slot)
        slot_retry = self.fastboot_getvar('slot-retry-count:%s' % slot)
        slot_unboot = self.fastboot_getvar('slot-unbootable:%s' % slot)
        reboot_cnt = self.fastboot_getvar('unlocked-reboot-count')
        self.log('    [fastboot] product=%r slot-successful=%r slot-retry-count=%r slot-unbootable=%r'
                 % (fb_product, slot_succ, slot_retry, slot_unboot))
        if fb_product != DEVICE_CODENAME:
            raise UnlockError('Unsupported fastboot device product: expected %r, got %r; refusing to flash.'
                              % (DEVICE_CODENAME, fb_product))
        if reboot_cnt:
            self.log('    [fastboot] unlocked-reboot-count: %s' % reboot_cnt)
            if reboot_cnt.lower() != 'unlimited':
                self.log('    [!] Warning: bootloader reports unlocked-reboot-count=%r; '
                         'this ABL may auto-relock after remaining boots.' % reboot_cnt)
        if slot_unboot.lower() == 'yes':
            raise UnlockError('fastboot reports slot %s is marked unbootable; refusing to flash.' % slot)

        self._fb_checked(self.fb(['erase', 'misc'], timeout=30), 'erase misc')

        vb_paths = self.verify_vbmeta_images(build)
        boot_img = self.prepare_boot_image(build)
        self._fb_checked(self.fb(['--disable-verity', '--disable-verification',
                                  'flash', 'vbmeta_%s' % slot,
                                  vb_paths['vbmeta']], timeout=60),
                         'flash vbmeta_%s (disable-verity/verification)' % slot,
                         require_substr='Rewriting vbmeta struct at offset: 0')
        self._fb_checked(self.fb(['flash', 'vbmeta_system_%s' % slot,
                                  vb_paths['vbmeta_system']], timeout=60),
                         'flash vbmeta_system_%s' % slot)
        self._fb_checked(self.fb(['flash', 'boot_%s' % slot, boot_img], timeout=240),
                         'flash boot_%s' % slot)
        if need_wipe:
            self.log('[*] Wiping metadata, userdata, and vision (required for first-time unlock)...')
            self._fb_checked(self.fb(['erase', 'metadata'], timeout=60), 'erase metadata')
            self._fb_checked(self.fb(['erase', 'userdata'], timeout=120), 'erase userdata')
            self._fb_checked(self.fb(['erase', 'vision'], timeout=60), 'erase vision')
        self.log('[*] Flashing complete; rebooting to Android...')
        rc, out, err = self.fb(['reboot'], timeout=30)
        txt = ((out or '') + '\n' + (err or '')).replace('\r\n', '\n').replace('\r', '\n').strip()
        if rc != 0 or re.search(r'(?m)^FAILED\b|\bFAILED\s*\(', txt):
            time.sleep(1.0)
            if self.fastboot_serial_present():
                rc2, out2, err2 = self.fb(['reboot'], timeout=30)
                txt2 = ((out2 or '') + '\n' + (err2 or '')).replace('\r\n', '\n').replace('\r', '\n').strip()
                if (rc2 != 0 or re.search(r'(?m)^FAILED\b|\bFAILED\s*\(', txt2)) and self.fastboot_serial_present():
                    raise UnlockError('fastboot reboot failed (rc=%s): %s' % (rc2, txt2[-300:]))

    # ------------------------------------------------------------- checks
    def boot_fix_already_applied(self, slot, build, syspatch_status):
        """True when the headset already runs the fully patched state (re-run)."""
        if syspatch_status != 'already':
            self.log('    [check] system patch not yet in final state -> boot/vbmeta flash needed')
            return False
        locked = self.getprop('ro.boot.flash.locked')
        vbcolor = self.getprop('ro.boot.verifiedbootstate')
        cur_slot = self.getprop('ro.boot.slot_suffix')
        if locked != '0' or vbcolor != 'orange' or cur_slot != '_%s' % slot:
            self.log('    [check] boot state differs (flash.locked=%r verifiedbootstate=%r slot=%r) '
                     '-> boot/vbmeta flash needed' % (locked, vbcolor, cur_slot))
            return False
        with open(os.path.join(self.res, 'assets', 'images', 'manifest.json')) as f:
            man = json.load(f)
        if build not in man['boot']:
            raise UnlockError('no bundled boot image for build %r' % build)
        want_boot = man['boot'][build]['sha256']
        code, out = self.root_capture('sha256sum /dev/block/by-name/boot_%s' % slot, timeout=120)
        m = re.search(r'\b([0-9a-f]{64})\b', out.lower())
        if code != 0 or not m or m.group(1) != want_boot:
            self.log('    [check] boot_%s is not the bundled patched boot image -> boot/vbmeta flash needed' % slot)
            return False
        # Top-level vbmeta must disable verity + verification (bits 0 and 1).
        # vbmeta_system may be stock (flags 0, as in the proven slot-A layout) or
        # also carry the disable flags (proven slot-B layout).
        rules = (('vbmeta_%s' % slot, lambda f: (f & 3) == 3),
                 ('vbmeta_system_%s' % slot, lambda f: f == 0 or (f & 3) == 3))
        for part, ok_flags in rules:
            code, out = self.root_capture(
                'dd if=/dev/block/by-name/%s bs=1 skip=120 count=4 2>/dev/null | od -An -tu1' % part)
            try:
                vals = [int(x) for x in out.split()]
            except ValueError:
                vals = []
            if code != 0 or len(vals) != 4:
                self.log('    [check] could not read %s AVB flags -> boot/vbmeta flash needed' % part)
                return False
            flags = (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
            if not ok_flags(flags):
                self.log('    [check] %s AVB flags=%#x not in the expected unlocked layout '
                         '-> boot/vbmeta flash needed' % (part, flags))
                return False
        return True

    def wait_for_android_boot(self, timeout=300):
        t0 = time.time()
        booted = False
        last_st = ''
        recovery_since = None
        no_perm_since = None
        saw_fastboot_gone = False
        fastboot_since = None
        while time.time() - t0 < timeout:
            el = time.time() - t0
            if self.fastboot_serial_present():
                if saw_fastboot_gone:
                    raise UnlockError('headset rebooted back into fastboot instead of Android (%.0fs)' % el)
                if fastboot_since is None:
                    fastboot_since = time.time()
                elif time.time() - fastboot_since > 15:
                    raise UnlockError('headset remained in fastboot instead of rebooting to Android (%.0fs)' % el)
                time.sleep(1)
                continue
            saw_fastboot_gone = True
            fastboot_since = None
            entries = self.list_adb()
            st = None
            has_no_perm = False
            for s, state in entries:
                if s == self.serial:
                    st = state
                    if state == 'no permissions':
                        has_no_perm = True
                    break
                if s == '????????????' and state == 'no permissions':
                    has_no_perm = True
            if has_no_perm and st in (None, 'no permissions'):
                if no_perm_since is None:
                    no_perm_since = time.time()
                    self.log('    [!] ADB device detected but Linux USB permissions deny access (adb: no permissions).')
                elif time.time() - no_perm_since >= 10:
                    raise UnlockError(
                        'Headset booted into ADB mode, but Linux USB permissions deny ADB access (no permissions). '
                        'Run "./quest3-unlocker.sh --setup" to install udev rules for VIDs 2833/18d1, '
                        'replug the headset, and verify the unlocked state.')
            else:
                no_perm_since = None
            if st == 'recovery':
                if recovery_since is None:
                    recovery_since = time.time()
                    self.log('    [!] headset is in recovery mode (%.0fs); waiting briefly...' % el)
                elif time.time() - recovery_since > 15:
                    raise UnlockError('headset booted into recovery instead of Android - the boot fix '
                                      'was not accepted or encrypted data still uses locked-state KeyMint keys. '
                                      'If this was a first-time unlock, enter fastboot and re-run with '
                                      '--resume-fastboot --wipe; otherwise inspect the log.')
            else:
                recovery_since = None
            if st == 'device':
                rc, out, err = self._run_adb(['shell', 'getprop sys.boot_completed'], timeout=10)
                if out.strip() == '1':
                    booted = True
                    break
            elif st and st != last_st:
                self.log('    adb state: %s (%.0fs)' % (st, el))
            last_st = st or ''
            time.sleep(3)
        if not booted:
            st = None
            for s, state in self.list_adb():
                if s == self.serial:
                    st = state
            raise UnlockError('Android did not finish booting within %ds (adb state: %s).' % (timeout, st))
        self.log('[+] sys.boot_completed=1 after %.0fs; waiting 25s to confirm stability...'
                 % (time.time() - t0))
        time.sleep(25)

    def is_root_now(self):
        rc, out, err = self._run_adb(['shell', 'id'], timeout=15)
        if self._has_uid0(out):
            return True
        for cand in SU_CANDIDATES:
            rc, out, err = self._run_adb(['shell', '%s -c id 2>&1' % cand], timeout=15)
            if self._has_uid0(out):
                return True
        return False

    def verify_final_state(self, slot, build=None, wait_ce=True):
        root_ok = self.is_root_now()
        props = (
            ('boot_completed', 'getprop sys.boot_completed'),
            ('slot_suffix', 'getprop ro.boot.slot_suffix'),
            ('build', 'getprop ro.build.version.incremental'),
            ('flash_locked', 'getprop ro.boot.flash.locked'),
            ('vb_state', 'getprop ro.boot.vbmeta.device_state'),
            ('vb_color', 'getprop ro.boot.verifiedbootstate'),
            ('ro_secure', 'getprop ro.secure'),
            ('ro_debuggable', 'getprop ro.debuggable'),
            ('enforce', 'getenforce'),
            ('crypto_state', 'getprop ro.crypto.state'),
            ('crypto_type', 'getprop ro.crypto.type'),
            ('ce_available', 'getprop sys.user.0.ce_available'),
            ('cmdline', 'cat /proc/cmdline'),
            ('mounts', "cut -d' ' -f2 /proc/mounts"),
        )
        script = '; '.join(
            'printf "__Q3_%s__=%%s\\n" "$(%s 2>/dev/null | tr "\\r\\n" "  ")"' % (k, cmd)
            for k, cmd in props)
        rc, out, err = self._run_adb(['shell', script], timeout=20)
        vals = {}
        for line in out.replace('\r', '').splitlines():
            if line.startswith('__Q3_') and '__=' in line:
                k, v = line.split('__=', 1)
                vals[k[5:]] = v.strip()
        vb_state = vals.get('vb_state', '')
        got_build = vals.get('build', '')
        mounts = set(vals.get('mounts', '').split())
        build_ok = (got_build == build) if build is not None else (got_build in ACCEPTED_BUILDS)
        build_label = (('build = %s (got %s)' % (build, got_build))
                       if build is not None else ('build supported (%s)' % got_build))
        checks = [
            ('root shell available (adb shell uid=0 or su)', root_ok),
            ('sys.boot_completed=1', vals.get('boot_completed') == '1'),
            ('active slot = _%s (got %s)' % (slot, vals.get('slot_suffix', '')),
             vals.get('slot_suffix') == '_%s' % slot),
            (build_label, build_ok),
            ('ro.boot.flash.locked=0', vals.get('flash_locked') == '0'),
            ('ro.boot.verifiedbootstate=orange', vals.get('vb_color') == 'orange'),
            ('vbmeta device state unlocked (got %r)' % (vb_state or 'n/a'), vb_state in ('', 'unlocked')),
            ('ro.secure=0', vals.get('ro_secure') == '0'),
            ('ro.debuggable=1', vals.get('ro_debuggable') == '1'),
            ('SELinux permissive (got %s)' % vals.get('enforce', ''),
             vals.get('enforce', '').lower() == 'permissive'),
            ('ro.crypto.state=encrypted (got %s)' % vals.get('crypto_state', ''),
             vals.get('crypto_state') == 'encrypted'),
            ('/metadata, /data, and /vision mounted',
             {'/metadata', '/data', '/vision'}.issubset(mounts)),
            ('kernel cmdline enforcing=0', 'enforcing=0' in vals.get('cmdline', '')),
        ]
        ok = rc == 0
        for name, passed in checks:
            self.log('    [%s] %s' % ('OK' if passed else '!!', name))
            ok = ok and passed
        ce_ok = vals.get('ce_available') == 'true'
        if not ce_ok and wait_ce:
            t0 = time.time()
            while time.time() - t0 < 45:
                time.sleep(3)
                rc, o2, _ = self._run_adb(['shell', 'getprop sys.user.0.ce_available'], timeout=10)
                if o2.strip() == 'true':
                    ce_ok = True
                    break
        if ce_ok:
            self.log('    [OK] sys.user.0.ce_available=true (user storage decrypted)')
        else:
            self.log('    [--] sys.user.0.ce_available is not true yet - unlock the headset screen and '
                     'confirm apps/storage work (informational only).')
        return ok, checks

    # ------------------------------------------------------------ cleanup
    def cleanup(self, preserve_root=False):
        local_rpmb = os.path.join(self.work_dir, 'rpmb_dump.bin')
        try:
            if os.path.exists(local_rpmb):
                os.remove(local_rpmb)
        except OSError:
            pass
        try:
            self._run_adb(['forward', '--remove', 'tcp:%d' % self._cc_port], timeout=10)
        except Exception:
            pass
        if not self.root_mode:
            return
        if preserve_root:
            script = (
                'pkill -x cc_passthrough 2>/dev/null\n'
                'rm -f /data/local/tmp/rpmb_dump.bin /data/local/tmp/q3_syspatch*.bin '
                '/data/local/tmp/q3_out*.txt /data/local/tmp/q3_rc*.txt '
                '/data/local/tmp/q3_blk_*.bin /data/local/tmp/q3_misc_*.bin\n'
                'sync\n')
        else:
            script = (
                'pkill -x cc_passthrough 2>/dev/null\n'
                'rm -f /data/local/tmp/tiramisu_exp /data/local/tmp/tira_now.log '
                '/data/local/tmp/tiramisu_once.log /data/local/tmp/cc_pt_stdout.log '
                '/data/local/tmp/cc_pt.log /data/local/tmp/cc_pt_state.json '
                '/data/local/tmp/cc_passthrough /data/local/tmp/rb_bl /data/local/tmp/rpmb_dump '
                '/data/local/tmp/rpmb_dump.bin /data/local/tmp/q3_syspatch*.bin '
                '/data/local/tmp/su /data/local/tmp/q3_out*.txt /data/local/tmp/q3_rc*.txt '
                '/data/local/tmp/q3_blk_*.bin /data/local/tmp/q3_misc_*.bin\n'
                'rm -rf /data/local/tmp/.tiramisu /data/local/tmp/.tiramisu*\n'
                'sync\n')
        try:
            self.run_root_script(script, timeout=30)
        except Exception:
            pass
