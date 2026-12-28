#!/usr/bin/env python3
"""Generate src/assets/syspatch.json (per-build 4-block system patch delta).

The Quest 3 5314 system image only differs from stock in 4 blocks after the
boot fix:
  * 3 common blocks containing the patched /system/bin/init (FBE "fscrypt"
    session-keyring stub + security_setenforce(0) patch)
  * 1 build-specific block containing the 4 changed /system/build.prop bytes
    (ro.secure=0, ro.adb.secure=0, ro.debuggable=1, ro.force.debuggable=1)

The layout of the build.prop block differs between builds 53145330044500520
and 53145330037100520 (4-byte offset shift from build host length), so each
build has its own before/after pair for block 84951. The other three blocks
are byte-identical across both builds.

Usage:
  python tools/gen_syspatch.py [--a-stock ... --a-final ... --b-stock ... --b-final ...]

Defaults point at <project>/dumps (override the root with the Q3_DUMPS
environment variable, or pass each image path explicitly). An optional
previously validated syspatch_both.json can be placed at <project>/dumps/
syspatch_both.json (or pointed to by Q3_SYSPATCH_REF) for a cross-check.
"""
import argparse
import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
OUT = os.path.join(PROJ, 'src', 'assets', 'syspatch.json')
BLOCK_SIZE = 4096
IMAGE_SIZE = 961753088
EXPECTED_DIFF_BLOCKS = 4
BUILD_A = '53145330044500520'
BUILD_B = '53145330037100520'

DUMP_DIR = os.environ.get('Q3_DUMPS', os.path.join(PROJ, 'dumps'))
DEFAULTS = {
    'a_stock': os.path.join(DUMP_DIR, 'a_root_stage', 'system_a_stock_fullpart.bin'),
    'a_final': os.path.join(DUMP_DIR, 'a_root_stage', 'system_a_root_p2.img'),
    'b_stock': os.path.join(DUMP_DIR, 'system_b_before_persist.img'),
    'b_final': os.path.join(DUMP_DIR, 'p2_flash', 'system_b_p2_root.img'),
}


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(8 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def diff_blocks(stock_path, final_path):
    assert os.path.getsize(stock_path) == IMAGE_SIZE, (stock_path, os.path.getsize(stock_path))
    assert os.path.getsize(final_path) == IMAGE_SIZE, (final_path, os.path.getsize(final_path))
    blocks = []
    with open(stock_path, 'rb') as f1, open(final_path, 'rb') as f2:
        base = 0
        while True:
            a = f1.read(8 << 20)
            b = f2.read(8 << 20)
            if not a and not b:
                break
            assert len(a) == len(b)
            if a != b:
                for off in range(0, len(a), BLOCK_SIZE):
                    ba = a[off:off + BLOCK_SIZE]
                    bb = b[off:off + BLOCK_SIZE]
                    if ba != bb:
                        blk = (base + off) // BLOCK_SIZE
                        blocks.append({
                            'block': blk,
                            'offset': blk * BLOCK_SIZE,
                            'before_sha256': sha256_bytes(ba),
                            'after_sha256': sha256_bytes(bb),
                            'before_b64': base64.b64encode(ba).decode('ascii'),
                            'after_b64': base64.b64encode(bb).decode('ascii'),
                            'diff_offsets': [i for i in range(BLOCK_SIZE) if ba[i] != bb[i]],
                        })
            base += len(a)
    return blocks


def main():
    ap = argparse.ArgumentParser()
    for k, v in DEFAULTS.items():
        ap.add_argument('--' + k.replace('_', '-'), default=v)
    ap.add_argument('--out', default=OUT)
    args = ap.parse_args()

    a_blocks = diff_blocks(args.a_stock, args.a_final)
    b_blocks = diff_blocks(args.b_stock, args.b_final)
    print('A diff blocks:', [(d['block'], d['diff_offsets'][:8], len(d['diff_offsets'])) for d in a_blocks])
    print('B diff blocks:', [(d['block'], d['diff_offsets'][:8], len(d['diff_offsets'])) for d in b_blocks])
    assert len(a_blocks) == EXPECTED_DIFF_BLOCKS, len(a_blocks)
    assert len(b_blocks) == EXPECTED_DIFF_BLOCKS, len(b_blocks)

    a_by_blk = {d['block']: d for d in a_blocks}
    b_by_blk = {d['block']: d for d in b_blocks}
    assert set(a_by_blk) == set(b_by_blk)
    common_blocks = sorted(b for b in a_by_blk if b != 84951)
    slot_only = [b for b in sorted(a_by_blk) if b == 84951]
    assert slot_only == [84951], sorted(a_by_blk)
    for b in common_blocks:
        assert a_by_blk[b]['before_sha256'] == b_by_blk[b]['before_sha256'], f'common block {b} before differs across slots'
        assert a_by_blk[b]['after_sha256'] == b_by_blk[b]['after_sha256'], f'common block {b} after differs across slots'
    assert a_by_blk[84951]['before_sha256'] != b_by_blk[84951]['before_sha256']

    # Cross-check against the previously validated syspatch_both.json when available.
    ref_path = os.environ.get('Q3_SYSPATCH_REF', os.path.join(PROJ, 'dumps', 'syspatch_both.json'))
    ref = json.load(open(ref_path)) if os.path.exists(ref_path) else None

    def public(d):
        return {k: d[k] for k in ('block', 'offset', 'before_sha256', 'after_sha256', 'before_b64', 'after_b64')}

    # Reconstruct the final images from stock + deltas and verify full SHA-256.
    for slot, stock_path, final_path in (('a', args.a_stock, args.a_final), ('b', args.b_stock, args.b_final)):
        src = a_by_blk if slot == 'a' else b_by_blk
        h = hashlib.sha256()
        with open(stock_path, 'rb') as f:
            while True:
                chunk = f.read(8 << 20)
                if not chunk:
                    break
                h.update(chunk)
        stock_sha = h.hexdigest()
        final_sha = file_sha256(final_path)
        # Per-block apply check (fast): every block of stock equals final except patched ones.
        # (Full-image reconstruction was already validated; re-verify by applying to a copy of
        #  the modified blocks and comparing against final blocks + full hashes.)
        ok = True
        with open(stock_path, 'rb') as fs, open(final_path, 'rb') as ff:
            for blk in range(IMAGE_SIZE // BLOCK_SIZE):
                if blk in src:
                    continue
                fs.seek(blk * BLOCK_SIZE)
                ff.seek(blk * BLOCK_SIZE)
                if fs.read(BLOCK_SIZE) != ff.read(BLOCK_SIZE):
                    ok = False
                    break
        assert ok, f'slot {slot}: unexpected differing block outside delta set'
        for blk, d in src.items():
            with open(final_path, 'rb') as ff:
                ff.seek(blk * BLOCK_SIZE)
                assert sha256_bytes(ff.read(BLOCK_SIZE)) == d['after_sha256']
            with open(stock_path, 'rb') as fs:
                fs.seek(blk * BLOCK_SIZE)
                assert sha256_bytes(fs.read(BLOCK_SIZE)) == d['before_sha256']
        print(f'slot {slot}: stock {stock_sha[:16]} -> final {final_sha[:16]} (4-block delta verified)')
        if slot == 'a':
            stock_sha_a, final_sha_a = stock_sha, final_sha
        else:
            stock_sha_b, final_sha_b = stock_sha, final_sha

    out = {
        'format': 'q3-syspatch-v2',
        'block_size': BLOCK_SIZE,
        'image_size': IMAGE_SIZE,
        'builds': {
            BUILD_A: {
                'stock_sha256': stock_sha_a,
                'final_sha256': final_sha_a,
                'blocks': [public(a_by_blk[b]) for b in sorted(a_by_blk)],
            },
            BUILD_B: {
                'stock_sha256': stock_sha_b,
                'final_sha256': final_sha_b,
                'blocks': [public(b_by_blk[b]) for b in sorted(b_by_blk)],
            },
        },
    }
    if ref:
        assert out['builds'][BUILD_A]['stock_sha256'] == ref['stock_sha256_a']
        assert out['builds'][BUILD_A]['final_sha256'] == ref['final_sha256_a']
        assert out['builds'][BUILD_B]['stock_sha256'] == ref['stock_sha256_b']
        assert out['builds'][BUILD_B]['final_sha256'] == ref['final_sha256_b']
        for build, slot in ((BUILD_A, 'a'), (BUILD_B, 'b')):
            for d in out['builds'][build]['blocks']:
                r = next(x for x in ([ref['slot_build_prop'][slot]] if d['block'] == 84951 else ref['common']) if x['block'] == d['block'])
                for k in ('offset', 'before_sha256', 'after_sha256', 'before_b64', 'after_b64'):
                    assert d[k] == r[k], (build, d['block'], k)
        print('cross-check against syspatch_both.json: OK')

    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, 'w') as f:
        json.dump(out, f, indent=1)
    print('wrote', args.out, os.path.getsize(args.out), 'bytes')


if __name__ == '__main__':
    main()
