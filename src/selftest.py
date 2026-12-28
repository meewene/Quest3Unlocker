"""Offline self-test of everything that ships inside the unlocker bundle."""
import base64
import hashlib
import json
import os
import struct
import sys
import zlib

import linux_env
import rop_unlock
import unlock_core


def _require(cond, msg):
    if not cond:
        raise AssertionError(msg)


def run_check(log=print):
    res = unlock_core.resource_root()
    ok = 0

    if linux_env.is_windows():
        for name in ('adb.exe', 'fastboot.exe', 'AdbWinApi.dll', 'AdbWinUsbApi.dll', 'libwinpthread-1.dll'):
            p = os.path.join(res, 'assets', 'bin', name)
            _require(os.path.exists(p) and os.path.getsize(p) > 0, 'missing bin asset ' + name)
        ok += 1
        log('[ok] adb/fastboot binaries present')
    else:
        data_dir = unlock_core.app_data_dir(create=False)
        adb_p = linux_env.resolve_host_tool('adb', res_root=res, data_dir=data_dir)
        fb_p = linux_env.resolve_host_tool('fastboot', res_root=res, data_dir=data_dir)
        adb_ok, adb_msg = linux_env.check_adb_binary(adb_p)
        _require(adb_ok, 'Linux adb check failed: %s (run --setup)' % adb_msg)
        fb_ok, fb_msg, _ = linux_env.check_fastboot_binary(fb_p)
        _require(fb_ok, 'Linux fastboot check failed: %s (run --setup)' % fb_msg)
        ok += 1
        log('[ok] adb/fastboot binaries verified (%s, %s)' % (adb_p, fb_p))
        if linux_env.is_linux():
            report = linux_env.audit_environment(res, data_dir=data_dir, check_usb=False)
            env = report['env']
            pm_name = env['pm']['name'] if env['pm'] else 'none (source mode)'
            esc_name = env['escalator']['name'] or 'none'
            log('[--] Linux host: arch=%s libc=%s distro=%s pm=%s priv=%s devmgr=%s'
                % (env['arch'], env['libc'], env['distro'], pm_name, esc_name, env['dev_mgr']))
            for item in report['items']:
                if item['severity'] == 'warn':
                    log('[--] %s: %s (run --setup before unlocking)' % (item['id'], item['message']))

    for name in ('libtiramisu.so', 'tiramisu-root', 'ksud', 'kernelsu-quest.ko', 'SukiSU_Nova.apk'):
        p = os.path.join(res, 'assets', 'tiramisu', name)
        _require(os.path.exists(p) and os.path.getsize(p) > 0, 'missing tiramisu asset ' + name)
    for name in ('rb_bl', 'rpmb_dump', 'cc_passthrough'):
        p = os.path.join(res, 'assets', 'device', name)
        _require(os.path.exists(p) and os.path.getsize(p) > 0, 'missing device tool ' + name)
    ok += 1
    log('[ok] Tiramisu + device helper binaries present')

    # 2. tw runtime data
    tw = os.path.join(res, 'tw')
    for rel in ('bootchain_5314/keymaster_b.img', 'bootchain_5314/tz_b.img',
                'km_words.json', 'libqsee_words.json', 'tz_libs_syms.json'):
        p = os.path.join(tw, rel)
        _require(os.path.exists(p) and os.path.getsize(p) > 0, 'missing tw data ' + rel)
    ok += 1
    log('[ok] keymaster/libqsee runtime data present')

    # 3. syspatch.json structure + hashes
    sp_path = os.path.join(res, 'assets', 'syspatch.json')
    with open(sp_path) as f:
        sp = json.load(f)
    _require(sp['format'] == 'q3-syspatch-v2' and sp['block_size'] == 4096, 'bad syspatch format')
    _require(sp['image_size'] == 961753088, 'bad image size')
    builds = unlock_core.ACCEPTED_BUILDS
    _require(set(sp['builds']) == set(builds), 'syspatch builds mismatch ACCEPTED_BUILDS')
    seen_common = {}
    seen_prop_blocks = set()
    for i, build in enumerate(builds):
        s = sp['builds'][build]
        _require(len(s['blocks']) == 4, 'build %s: expected 4 blocks' % build)
        _require(len(s['stock_sha256']) == 64 and len(s['final_sha256']) == 64, 'bad build hashes')
        _require(s['stock_sha256'] != s['final_sha256'], 'stock==final for build ' + build)
        for b in s['blocks']:
            before = base64.b64decode(b['before_b64'])
            after = base64.b64decode(b['after_b64'])
            _require(len(before) == 4096 and len(after) == 4096, 'block size mismatch')
            _require(hashlib.sha256(before).hexdigest() == b['before_sha256'], 'before hash mismatch')
            _require(hashlib.sha256(after).hexdigest() == b['after_sha256'], 'after hash mismatch')
            _require(b['offset'] == b['block'] * 4096, 'offset mismatch')
            _require(before != after, 'no-op block %d' % b['block'])
            if b['block'] != 84951:
                if i == 0:
                    seen_common[b['block']] = (b['before_sha256'], b['after_sha256'])
                else:
                    _require(seen_common.get(b['block']) == (b['before_sha256'], b['after_sha256']),
                             'common block %d differs across builds' % b['block'])
            else:
                seen_prop_blocks.add(b['before_sha256'])
    _require(sorted(seen_common) == [76600, 76741, 76923], 'unexpected common blocks')
    _require(len(seen_prop_blocks) == len(builds), 'build.prop block 84951 not distinct across builds')
    ok += 1
    log('[ok] syspatch.json: 4 blocks per build, hashes/offsets consistent, common blocks identical')

    img_dir = os.path.join(res, 'assets', 'images')
    with open(os.path.join(img_dir, 'manifest.json')) as f:
        man = json.load(f)
    _require(set(man['boot']) == set(builds) and set(man['vbmeta']) == set(builds),
             'manifest builds mismatch ACCEPTED_BUILDS')
    for build in builds:
        for key in ('vbmeta', 'vbmeta_system'):
            ent = man['vbmeta'][build][key]
            data = open(os.path.join(img_dir, ent['file']), 'rb').read()
            _require(len(data) == 65536 and data[:4] == b'AVB0', 'bad vbmeta ' + ent['file'])
            _require(hashlib.sha256(data).hexdigest() == ent['sha256'], 'vbmeta hash mismatch')
            _require(int.from_bytes(data[120:124], 'big') == 0, 'stock vbmeta flags not 0')
        be = man['boot'][build]
        _require(be['size'] == 100663296, 'bad boot size')
        h = hashlib.sha256()
        total = 0
        d = zlib.decompressobj()
        with open(os.path.join(img_dir, be['zlib']), 'rb') as fi:
            while True:
                c = fi.read(4 << 20)
                if not c:
                    break
                dec = d.decompress(c)
                h.update(dec)
                total += len(dec)
            dec = d.flush()
            h.update(dec)
            total += len(dec)
        _require(total == be['size'] and h.hexdigest() == be['sha256'], 'boot zlib integrity mismatch for build ' + build)
    ok += 1
    log('[ok] vbmeta images (AVB0, stock flags 0) + boot zlib images (SHA-256 round-trip)')

    # 5. keymaster ROP builders offline (using bundled template keyblob)
    rop_unlock.init_tw(tw)
    import km_uc
    import libqsee_rt
    import rop_compose
    import lq_rop_engine
    import lq_stage0_chain
    import ovr_rop_chains
    import bb_exploit
    import cross_chain
    import leak_lib
    from km_exp import cbor_uint, cbor_map, cbor_bstr, make_int_arr_cbor
    from cborraw import arr_items_raw, map_pairs_raw, bstr_payload, cbor_arr_raw, cbor_map_raw
    _require(bool(bb_exploit.GCM_PARAMS) and callable(cross_chain.burst_chars_single) and callable(leak_lib.full_body),
             'tw helper module check failed')
    km_uc_bytes = rop_unlock.km_file_va(0x1acbc, 16)
    _require(len(km_uc_bytes) == 16 and km_uc_bytes != b'\x00' * 16, 'km_file_va failed')

    kb = open(os.path.join(tw, 'template_kb_cache.bin'), 'rb').read()
    hit = {'P0': 0x7f00001000, 'P1': 0x7f00003800, 'srv': 0x7f00010000,
           'km_base': 0x7f10000000, 'cm_base': 0x7f20000000}
    q_leak = {'S_after': 0x7f30000000, 'M_x29': 0x7f300000f0, 'x20': 1, 'x21': 2, 'x22': 3}
    sect = bytearray(0x200)
    sect[:4] = b'OVR0'
    struct.pack_into('<I', sect, 4, 0xA28)
    sect[8] = 0x1c
    sect_new = bytearray(sect)
    sect_new[8] = 0x1d
    inb_r, end_r = ovr_rop_chains.build_ovr_inb('read', kb, hit['P0'], hit['P1'], hit['srv'],
                                               hit['km_base'], hit['cm_base'], q_leak['S_after'],
                                               q_leak=q_leak, exit_mode='mink')
    _require(len(inb_r) == 0x2800 and end_r < 0x1800, 'OVR read chain layout')
    inb_w, end_w = ovr_rop_chains.build_ovr_inb('write', kb, hit['P0'], hit['P1'], hit['srv'],
                                               hit['km_base'], hit['cm_base'], q_leak['S_after'],
                                               q_leak=q_leak, sector_new=bytes(sect_new),
                                               sector_orig=bytes(sect), exit_mode='mink')
    _require(len(inb_w) == 0x2800 and end_w < 0x1800, 'OVR write chain layout')
    _require(struct.unpack_from('<I', inb_w, 0)[0] == 0x2109, 'OVR write cmd header')

    # stage-0 request builder (same CBOR mutation as rop_unlock.do_stage0)
    items = list(arr_items_raw(kb))
    chars = bstr_payload(items[3])
    cm = map_pairs_raw(chars)
    tee_raw = next(v for k, _, v in cm if k == 1)
    sw_raw = next(v for k, _, v in cm if k == 0)
    base_tee_pairs = []
    for kv, kr, vb in map_pairs_raw(tee_raw):
        if isinstance(kv, int) and kv in (0x20000001, 0x200000cb):
            continue
        if kv == 0x10000002:
            vb = cbor_uint(0x999)
        base_tee_pairs.append((kr, vb))
    p0 = hit['P0']
    obj = p0 + 0x600
    v = obj ^ 0x38fd256eca764b19
    c = (0x2f8 - 0x200) // 4
    arr_a = make_int_arr_cbor([0] * 6 + [130, c & 0xffffffff, (c >> 32) & 0xffffffff])
    arr_b = make_int_arr_cbor([v & 0xffffffff, (v >> 32) & 0xffffffff])
    tp = list(base_tee_pairs)
    tp.append((cbor_uint(0x20000001), arr_a))
    tp.append((cbor_uint(0x200000cb), arr_b))
    new_chars = cbor_map_raw([(cbor_uint(1), cbor_map_raw(tp)), (cbor_uint(0), sw_raw)])
    its = list(items)
    its[3] = cbor_bstr(new_chars)
    cb = cbor_map([(cbor_uint(0x17), cbor_bstr(cbor_arr_raw(its)))])
    inb_s, clen = lq_stage0_chain.make_stage0_inb_with_body(cb, p0, hit['P1'], hit['srv'], q_leak,
                                                             hit['cm_base'], total_inb_len=0x2800,
                                                             obj_off=0x600, chain_off=0x1800,
                                                             frame_src_off=0x1000)
    _require(len(inb_s) == 0x2800 and 0 < clen < 0x800, 'stage-0 chain layout')
    ok += 1
    log('[ok] keymaster ROP builders: stage-0 + OVR read/write chains compose offline')

    log('[ok] self-test PASSED (%d groups)' % ok)
    return True
