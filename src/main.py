#!/usr/bin/env python3
"""Quest3Unlocker - one-click bootloader unlock + Android boot fix for Meta Quest 3 (build 5314)."""
import argparse
import datetime
import os
import subprocess
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import linux_env
import rop_unlock
import selftest
import unlock_core
from unlock_core import UnlockError, QuestDevice, app_data_dir, resource_root

BANNER = r"""
  ___                  _   _____ _   _           _            _
 / _ \ _   _  ___  ___| |_|___ /| | |_ __   __| | ___ _ __ | | _____ _ __
| | | | | | |/ _ \/ __| __| |_ \| | | '_ \ / _` |/ _ \ '_ \| |/ / _ \ '__|
| |_| | |_| |  __/\__ \ |_ ___) | |_| | | | (_| |  __/ | | |   <  __/ |
 \__\_\\__,_|\___||___/\__|____/|_(_)_| |_|\__,_|\___|_| |_|_|\_\___|_|
        Quest 3 bootloader unlock + Android boot fix (build 5314)
"""


class Logger:
    def __init__(self):
        try:
            log_dir = os.path.join(app_data_dir(), 'logs')
            os.makedirs(log_dir, exist_ok=True)
        except OSError:
            log_dir = tempfile.gettempdir()
        self.path = os.path.join(log_dir, 'unlock-%s.log'
                                 % datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
        self._f = open(self.path, 'a', encoding='utf-8')

    def __call__(self, msg=''):
        line = str(msg)
        print(line, flush=True)
        try:
            self._f.write(line + '\n')
            self._f.flush()
        except Exception:
            pass

    def close(self):
        try:
            self._f.close()
        except Exception:
            pass


def pause_if_needed(args):
    if args.no_pause:
        return
    try:
        if sys.stdin and sys.stdin.isatty():
            input('\nPress Enter to close...')
    except Exception:
        pass


def confirm_or_exit(args, log):
    if args.yes:
        return True
    if not sys.stdin or not sys.stdin.isatty():
        return False
    print()
    print('This tool will:')
    print('  1. deploy Tiramisu temporary root (kernel exploit) on the connected Quest 3')
    print('  2. unlock the bootloader + critical unlock (RPMB OVR0 0x1c -> 0x1f via keymaster64 ROP)')
    print('  3. patch 4 blocks of the active /system partition (root + FBE boot fix)')
    print('  4. flash patched boot + vbmeta with verity/verification disabled for the active slot')
    print('  5. on a first-time unlock (currently locked bootloader), wipe metadata, userdata,')
    print('     and vision (factory reset) so Android can create fresh unlocked encryption keys')
    print('  6. reboot and verify the rooted, unlocked state')
    print()
    print('WARNING: First-time unlocking ERASES ALL USER DATA AND APPS on the headset')
    print('         (already-unlocked headsets are not wiped). Back up anything important first.')
    print('Only for Meta Quest 3 on build 53145330037100520 or 53145330044500520.')
    print('Keep the headset connected over USB and do not unplug it until the tool finishes.')
    print()
    try:
        ans = input('Type YES to continue: ').strip()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans.upper() == 'YES'


def run_fastboot_resume(dev, log, args, saved=None, state=None):
    if state is None:
        state = {}
    serial = dev.wait_for_fastboot_device(timeout=args.wait)
    log('[*] Resuming in fastboot mode on device: %s' % serial)
    if dev.fastboot_getvar('is-userspace').lower() == 'yes':
        raise UnlockError('Headset is in userspace fastbootd instead of bootloader fastboot; '
                          'reboot to bootloader and retry with --resume-fastboot.')
    fb_product = dev.fastboot_getvar('product')
    if fb_product != unlock_core.DEVICE_CODENAME:
        raise UnlockError('Unsupported fastboot device product: expected %r, got %r; refusing to flash.'
                          % (unlock_core.DEVICE_CODENAME, fb_product))
    unlocked = dev.fastboot_getvar('unlocked')
    if unlocked != 'yes':
        raise UnlockError('fastboot reports bootloader NOT unlocked (unlocked=%r); refusing to flash.' % unlocked)
    cur_slot = dev.fastboot_getvar('current-slot').lstrip('_')
    if cur_slot not in ('a', 'b'):
        raise UnlockError('could not determine fastboot current-slot (got %r).' % cur_slot)
    if dev.fastboot_getvar('slot-unbootable:%s' % cur_slot).lower() == 'yes':
        raise UnlockError('fastboot reports slot %s is marked unbootable; refusing to flash.' % cur_slot)
    saved_matches = (saved is not None and saved.get('serial') == serial and saved.get('slot') == cur_slot
                     and saved.get('build') in unlock_core.ACCEPTED_BUILDS)
    if saved_matches and saved.get('stage') == 'syspatch_in_progress':
        raise UnlockError('Saved state indicates /system patching was interrupted before verification finished. '
                          'Refusing to flash boot/vbmeta onto an unverified /system; boot Android if possible '
                          'and re-run without --resume-fastboot.')
    if args.build:
        if saved_matches and args.build != saved['build']:
            raise UnlockError('--build %s conflicts with saved pending flash build %s for slot %s; '
                              'refusing to flash mismatched images.' % (args.build, saved['build'], cur_slot))
        build = args.build
    elif saved_matches:
        build = saved['build']
    else:
        raise UnlockError('Headset is in fastboot (slot %s), but no matching pending flash record was found. '
                          'Re-run with --resume-fastboot --build <build> (%s).'
                          % (cur_slot, ' or '.join(unlock_core.ACCEPTED_BUILDS)))
    if args.wipe:
        need_wipe = True
    elif saved_matches:
        need_wipe = bool(saved.get('need_wipe', False))
    else:
        need_wipe = False
    state['need_wipe'] = need_wipe
    log('[*] Fastboot resume target: slot %s, build %s, wipe=%s' % (cur_slot, build, need_wipe))
    if not need_wipe and (not saved_matches or 'need_wipe' not in saved):
        log('[*] Note: not wiping user data (pass --wipe if resuming a first-time locked -> unlocked transition).')
    dev.verify_vbmeta_images(build)
    dev.prepare_boot_image(build)
    dev.flash_boot_fix(cur_slot, build, need_wipe=need_wipe)
    state['flash_done'] = True
    log('[*] Waiting for Android to boot (first boot can take 1-3 minutes)...')
    dev.wait_for_android_boot(timeout=300)
    log('[*] Verifying final state...')
    ok, _ = dev.verify_final_state(cur_slot, build)
    if not ok:
        raise UnlockError('Headset booted but final state verification failed; see [!!] lines above.')
    dev.clear_pending_flash()
    dev.root_mode = None
    dev.detect_root()
    dev.cleanup()
    return cur_slot


def run_unlock(dev, log, args, state=None):
    if state is None:
        state = {}
    saved = dev.load_pending_flash()
    if args.resume_fastboot:
        state['syspatch_done'] = True
        return run_fastboot_resume(dev, log, args, saved=saved, state=state)
    if (saved and (not dev.serial or dev.serial == saved.get('serial'))
            and not any(s == saved.get('serial') for s, _ in dev.list_adb())):
        fb_devs, fb_no_perm = dev._list_fastboot_status()
        if any(s == saved.get('serial') for s, _ in fb_devs):
            if saved.get('stage') == 'syspatch_in_progress':
                raise UnlockError(
                    'Headset is in fastboot, but /system patching was interrupted before verification completed. '
                    'Refusing to auto-flash boot/vbmeta onto a potentially incomplete /system.')
            dev.serial = saved['serial']
            state['syspatch_done'] = True
            log('[*] Detected headset in fastboot from an interrupted run; resuming flash...')
            return run_fastboot_resume(dev, log, args, saved=saved, state=state)
        if fb_no_perm:
            raise UnlockError(
                'Detected a fastboot device from an interrupted run, but Linux USB permissions deny access. '
                'Run "./quest3-unlocker.sh --setup" to install udev rules for VIDs 2833/18d1, '
                'then re-run with --resume-fastboot.')
    serial = dev.wait_for_device(timeout=args.wait)
    log('[*] Using adb device: %s' % serial)
    model = dev.getprop('ro.product.model')
    codename = dev.getprop('ro.product.device')
    build = dev.getprop('ro.build.version.incremental')
    display = dev.getprop('ro.build.display.id')
    slot_suffix = dev.getprop('ro.boot.slot_suffix')
    locked = dev.getprop('ro.boot.flash.locked')
    vb_state = dev.getprop('ro.boot.vbmeta.device_state')
    vb_color = dev.getprop('ro.boot.verifiedbootstate')
    booted = dev.getprop('sys.boot_completed')
    log('    model=%r device=%r build=%r display=%r' % (model, codename, build, display))
    log('    slot=%r boot_completed=%r flash.locked=%r vbmeta.state=%r verifiedbootstate=%r'
        % (slot_suffix, booted, locked, vb_state, vb_color))
    if model != unlock_core.MODEL_NAME:
        raise UnlockError('Unsupported device: expected %r, detected model %r. Nothing was changed.'
                          % (unlock_core.MODEL_NAME, model))
    if codename != unlock_core.DEVICE_CODENAME:
        raise UnlockError('Unsupported device codename: expected %r, detected %r. Nothing was changed.'
                          % (unlock_core.DEVICE_CODENAME, codename))
    if build not in unlock_core.ACCEPTED_BUILDS:
        raise UnlockError('Unsupported build %r. This tool only supports Quest 3 builds: %s. Nothing was changed.'
                          % (build, ', '.join(unlock_core.ACCEPTED_BUILDS)))
    if display != unlock_core.DISPLAY_ID:
        raise UnlockError('Unsupported display id: expected %r, detected %r. Nothing was changed.'
                          % (unlock_core.DISPLAY_ID, display))
    if slot_suffix not in ('_a', '_b'):
        raise UnlockError('Could not determine active slot (ro.boot.slot_suffix=%r). Nothing was changed.' % slot_suffix)
    if booted != '1':
        raise UnlockError('The headset is not fully booted into Android yet (sys.boot_completed=%r). '
                          'Unlock it, wait for the home screen, then re-run.' % booted)
    if locked not in ('0', '1'):
        raise UnlockError('Could not determine bootloader lock state (ro.boot.flash.locked=%r). '
                          'Nothing was changed.' % locked)
    if vb_color not in ('green', 'yellow', 'orange'):
        raise UnlockError('Unexpected verified boot state (ro.boot.verifiedbootstate=%r). '
                          'Nothing was changed.' % vb_color)
    slot = slot_suffix[1:]
    need_wipe = (locked != '0' or vb_color != 'orange')
    state['need_wipe'] = need_wipe
    log('[*] Target: Quest 3 slot %s, build %s' % (slot, build))
    if need_wipe:
        log('[*] First-time locked -> unlocked transition detected: metadata, userdata, and vision will be wiped in fastboot.')

    dev.ensure_root(build=build)

    log('')
    log('[*] Reading RPMB OVR0 unlock flags via EL1 helper...')
    rpmb_pre = dev.el1_rpmb_dump()
    flags = dev.parse_ovr0(rpmb_pre)
    log('    RPMB OVR0 flags = %#x' % flags)
    if flags not in (0x1c, 0x1d, 0x1f):
        raise UnlockError('Unexpected RPMB OVR0 flags %#x - refusing to modify this headset.' % flags)

    log('')
    log('[*] Running read-only preflight checks (OTA/slot, system, boot/vbmeta images)...')
    dev.check_ota_and_slots(slot)
    sp_plan = dev.preflight_syspatch(slot, build)
    already_patched = (flags == 0x1f and sp_plan['status'] == 'already'
                       and dev.boot_fix_already_applied(slot, build, 'already'))
    state['already_patched'] = already_patched
    if flags in (0x1d, 0x1f):
        state['rpmb_unlocked'] = True
    if not already_patched:
        dev.verify_vbmeta_images(build)
        dev.prepare_boot_image(build)

    log('')
    if flags == 0x1f:
        log('[=] Bootloader + critical unlock already set in RPMB (flags=0x1f) - skipping keymaster exploit.')
    else:
        rop_unlock.init_tw(os.path.join(dev.res, 'tw'))
        tcp = dev.start_cc_passthrough(unlock_core.PORT)
        try:
            hit = rop_unlock.do_stage0(tcp, log)
            state['rpmb_touching'] = True
            if flags == 0x1c:
                rop_unlock.perform_ovr_write(tcp, hit, 'normal', dev.el1_rpmb_dump, log)
                state['rpmb_unlocked'] = True
            rop_unlock.perform_ovr_write(tcp, hit, 'critical', dev.el1_rpmb_dump, log)
        finally:
            try:
                tcp.close()
            except Exception:
                pass
            dev.stop_cc_passthrough()
        rpmb_post = dev.el1_rpmb_dump()
        flags_post = dev.parse_ovr0(rpmb_post)
        log('    RPMB OVR0 flags after exploit = %#x' % flags_post)
        if flags_post != 0x1f:
            raise UnlockError('RPMB OVR0 flags are %#x after ROP writes (expected 0x1f). '
                              'Stopping before flashing.' % flags_post)
        state['rpmb_unlocked'] = True
        log('[+] Bootloader unlock + critical unlock written and verified (0x1f).')

    log('')
    if not already_patched and sp_plan['status'] != 'already':
        dev.save_pending_flash(slot, build, stage='syspatch_in_progress', need_wipe=need_wipe)
    log('[*] Applying /system boot fix (4-block patch)...')
    try:
        dev.apply_syspatch(slot, build, preflight=sp_plan)
    except Exception:
        if not already_patched and sp_plan['status'] != 'already' and getattr(dev, '_last_syspatch_clean', False):
            dev.clear_pending_flash()
        raise
    if not already_patched:
        dev.save_pending_flash(slot, build, stage='syspatch_verified', need_wipe=need_wipe)
        state['syspatch_done'] = True

    log('')
    if already_patched:
        log('[=] Headset is already running the fully patched state '
            '(unlock flags, /system patch, boot image and vbmeta flags all verified).')
        log('[*] Verifying final state on the current boot...')
        ok, _ = dev.verify_final_state(slot, build)
        if not ok:
            raise UnlockError('Headset looks patched but final state verification failed; see log above.')
        dev.clear_pending_flash()
        dev.cleanup()
        return slot

    dev.reboot_to_bootloader()
    dev.flash_boot_fix(slot, build, need_wipe=need_wipe)
    state['flash_done'] = True
    log('[*] Waiting for Android to boot (first boot can take 1-3 minutes)...')
    dev.wait_for_android_boot(timeout=300)
    log('[*] Verifying final state...')
    ok, _ = dev.verify_final_state(slot, build)
    if not ok:
        raise UnlockError('Headset booted but final state verification failed; see [!!] lines above.')
    dev.clear_pending_flash()
    dev.root_mode = None
    dev.detect_root()
    dev.cleanup()
    return slot


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog='Quest3Unlocker',
        description='Unlock Meta Quest 3 (build 5314) bootloader and apply the Android boot fix.')
    ap.add_argument('--check', action='store_true', help='run offline self-test (no headset needed)')
    ap.add_argument('--setup', action='store_true', help='check and install Linux host dependencies and udev rules')
    ap.add_argument('--from-source', action='store_true',
                    help='with --setup, build adb/fastboot and Python native deps from source')
    ap.add_argument('--yes', action='store_true', help='skip the confirmation prompt')
    ap.add_argument('--no-pause', action='store_true', help='do not wait for Enter before exiting')
    ap.add_argument('--wait', type=int, default=90,
                    help='seconds to wait for an authorized adb device (default 90)')
    ap.add_argument('--serial', default=None,
                    help='target a specific adb/fastboot device serial')
    ap.add_argument('--resume-fastboot', action='store_true',
                    help='resume flashing boot/vbmeta directly from fastboot mode')
    ap.add_argument('--wipe', action='store_true',
                    help='with --resume-fastboot, wipe metadata, userdata, and vision (required after first-time unlock)')
    ap.add_argument('--build', choices=unlock_core.ACCEPTED_BUILDS, default=None,
                    help='explicit build id when resuming in fastboot without saved state')
    args = ap.parse_args(argv)
    data_dir = app_data_dir(create=False)
    if argv is None:
        linux_env.maybe_reexec_venv(resource_root(), data_dir=data_dir)
    else:
        linux_env.ensure_pylibs_on_path(data_dir)

    if args.setup:
        print(BANNER)
        if not linux_env.is_linux():
            print('[*] --setup is only needed on Linux (Windows bundles adb/fastboot).')
            report = linux_env.audit_environment(resource_root(), data_dir=data_dir, check_usb=False)
            linux_env.print_audit_report(report, log=print)
            if report['ok']:
                print('\nHOST CHECK PASSED')
                rc = 0
            else:
                print('\nHOST CHECK FAILED: install Python dependencies with "python -m pip install -r requirements-build.txt" (when running from source) and resolve the [!!] items above.')
                rc = 1
            pause_if_needed(args)
            return rc
        try:
            res = linux_env.run_setup(
                resource_root(),
                data_dir=data_dir,
                auto_yes=args.yes,
                from_source=args.from_source,
                log=print,
            )
            if res['ok']:
                print('\nSETUP COMPLETE')
                rc = 0
            else:
                print('\nSETUP INCOMPLETE: resolve the [!!] items above and re-run --setup')
                rc = 1
        except KeyboardInterrupt:
            print('\n[!] Setup interrupted by user.')
            rc = 130
        except subprocess.CalledProcessError as e:
            print('\nSETUP FAILED: command exited with status %d' % e.returncode)
            rc = 1
        except RuntimeError as e:
            print('\nSETUP FAILED: %s' % e)
            rc = 1
        except Exception as e:
            traceback.print_exc()
            print('\nSETUP FAILED: %s' % e)
            rc = 1
        pause_if_needed(args)
        return rc

    if args.check:
        print(BANNER)
        try:
            selftest.run_check(print)
            print('\nSELF-TEST PASSED')
            rc = 0
        except Exception as e:
            traceback.print_exc()
            print('\nSELF-TEST FAILED: %s' % e)
            rc = 1
        pause_if_needed(args)
        return rc

    log = Logger()
    print(BANNER)
    log('Log file: %s' % log.path)
    log('')
    rc = 0
    dev = None
    state = {}

    def log_recovery_warning():
        if state.get('completed') or state.get('already_patched'):
            return
        if state.get('flash_done'):
            log('[!] IMPORTANT: boot/vbmeta flashing finished, but Android boot or final verification did not complete.')
            if state.get('need_wipe'):
                log('    Keep or enter fastboot mode and re-run with --resume-fastboot --wipe, or inspect the log.')
            else:
                log('    Inspect the log. If this headset was just unlocked for the first time without wiping,')
                log('    enter fastboot mode and re-run with --resume-fastboot --wipe.')
        elif state.get('syspatch_done'):
            log('[!] IMPORTANT: /system has already been patched while boot/vbmeta flashing did not finish.')
            if state.get('need_wipe'):
                log('    Keep or enter fastboot mode and re-run with --resume-fastboot (will finish flashing and wipe data).')
            else:
                log('    Keep or enter fastboot mode and re-run with --resume-fastboot.')
        elif state.get('rpmb_unlocked') or state.get('rpmb_touching'):
            log('[!] IMPORTANT: Bootloader unlock bits may already be written to RPMB while /system & boot are not done.')
            log('    Do NOT reboot the headset - keep it awake on USB and re-run immediately (temporary root preserved).')

    try:
        interactive = bool(sys.stdin and sys.stdin.isatty())
        pf = linux_env.preflight_host(
            resource_root(),
            data_dir=app_data_dir(),
            log=log,
            interactive=interactive,
            auto_yes=args.yes,
            from_source=args.from_source,
        )
        if pf['ok'] and pf.get('venv_python') and os.path.abspath(pf['venv_python']) != os.path.abspath(sys.executable):
            if argv is None and os.environ.get('Q3_REEXEC') != '1':
                log.close()
                env = dict(os.environ)
                env['Q3_REEXEC'] = '1'
                os.execve(pf['venv_python'], [pf['venv_python']] + list(sys.argv), env)
        if not pf['ok']:
            raise UnlockError('Host dependency preflight failed; resolve the [!!] items above or run with --setup.')
        if not confirm_or_exit(args, log):
            if not args.yes and not (sys.stdin and sys.stdin.isatty()):
                log('[*] Non-interactive stdin without --yes; pass --yes to continue (nothing was changed).')
            else:
                log('[*] Cancelled (nothing was changed).')
            return 1
        log('')
        dev = QuestDevice(log, serial=args.serial)
        slot = run_unlock(dev, log, args, state=state)
        state['completed'] = True
        log('')
        log('=' * 72)
        log('  SUCCESS: Quest 3 unlocked + rooted + boot fix verified (slot %s).' % slot)
        log('=' * 72)
        log('  Bootloader unlocked, critical unlocked, SELinux permissive, /system patched,')
        log('  patched boot + vbmeta (verity/verification disabled) present and verified.')
        log('  Full log: %s' % log.path)
        rc = 0
    except UnlockError as e:
        log('')
        log('[!] ERROR: %s' % e)
        log_recovery_warning()
        log('    Nothing further was attempted. Full log: %s' % log.path)
        rc = 2
    except KeyboardInterrupt:
        log('')
        log('[!] Interrupted by user. Full log: %s' % log.path)
        log_recovery_warning()
        rc = 130
    except Exception as e:
        log('')
        log('[!] UNEXPECTED ERROR: %s' % e)
        log(traceback.format_exc())
        log_recovery_warning()
        log('    Full log: %s' % log.path)
        rc = 3
    finally:
        if rc != 0 and dev is not None and dev.root_mode and dev.serial:
            try:
                if any(s == dev.serial and st == 'device' for s, st in dev.list_adb()):
                    dev.cleanup(preserve_root=True)
            except Exception:
                pass
        log.close()
    pause_if_needed(args)
    return rc


if __name__ == '__main__':
    sys.exit(main())
