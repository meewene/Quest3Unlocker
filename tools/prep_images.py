#!/usr/bin/env python3
"""Prepare src/assets/images: zlib-compressed patched boot images + stock
vbmeta images + manifest.json (sizes and SHA-256 hashes verified).

Source images are read from the directory given by the Q3_DIAG environment
variable (default: <project>/dumps). Expected layout under that directory:

  a_root_stage/boot_a_p2.img
  p2_flash/boot_b_p2.img
  a_root_stage/vbmeta_a_stock_fullpart.bin
  a_root_stage/vbmeta_system_a_stock_fullpart.bin
  p2_flash/vbmeta_b_live.img
  p2_flash/vbmeta_system_b_live.img
"""
import hashlib
import json
import os
import shutil
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
OUT = os.path.join(PROJ, 'src', 'assets', 'images')
DIAG = os.environ.get('Q3_DIAG', os.path.join(PROJ, 'dumps'))

BOOT = {
    '53145330044500520': os.path.join(DIAG, 'a_root_stage', 'boot_a_p2.img'),
    '53145330037100520': os.path.join(DIAG, 'p2_flash', 'boot_b_p2.img'),
}
VBMETA = {
    '53145330044500520': {
        'vbmeta': os.path.join(DIAG, 'a_root_stage', 'vbmeta_a_stock_fullpart.bin'),
        'vbmeta_system': os.path.join(DIAG, 'a_root_stage', 'vbmeta_system_a_stock_fullpart.bin'),
    },
    '53145330037100520': {
        'vbmeta': os.path.join(DIAG, 'p2_flash', 'vbmeta_b_live.img'),
        'vbmeta_system': os.path.join(DIAG, 'p2_flash', 'vbmeta_system_b_live.img'),
    },
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            c = f.read(8 << 20)
            if not c:
                break
            h.update(c)
    return h.hexdigest()


def verify_boot_zlib(zpath, size, sha):
    if not (os.path.exists(zpath) and os.path.getsize(zpath) > 0):
        return False
    h = hashlib.sha256()
    total = 0
    d = zlib.decompressobj()
    try:
        with open(zpath, 'rb') as fi:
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
    except zlib.error:
        return False
    return total == size and h.hexdigest() == sha


def main():
    os.makedirs(OUT, exist_ok=True)
    manifest = {'boot': {}, 'vbmeta': {}}
    for build in ('53145330044500520', '53145330037100520'):
        src = BOOT[build]
        size = os.path.getsize(src)
        sha = sha256_file(src)
        zname = 'boot_%s_p2.img.zlib' % build
        zpath = os.path.join(OUT, zname)
        if not verify_boot_zlib(zpath, size, sha):
            print('compressing', src, '...', flush=True)
            comp = zlib.compressobj(9)
            with open(src, 'rb') as fi, open(zpath + '.part', 'wb') as fo:
                while True:
                    c = fi.read(4 << 20)
                    if not c:
                        break
                    fo.write(comp.compress(c))
                fo.write(comp.flush())
            os.replace(zpath + '.part', zpath)
            assert verify_boot_zlib(zpath, size, sha), ('boot zlib mismatch', build)
        manifest['boot'][build] = {'zlib': zname, 'size': size, 'sha256': sha,
                                   'zlib_size': os.path.getsize(zpath)}
        print('boot', build, size, sha[:16], '->', zname, os.path.getsize(zpath))

        vb = {}
        for key, src_vb in VBMETA[build].items():
            data = open(src_vb, 'rb').read()
            assert len(data) == 65536 and data[:4] == b'AVB0', (src_vb, len(data))
            flags = int.from_bytes(data[120:124], 'big')
            assert flags == 0, (src_vb, flags)
            dst_name = '%s_%s_stock.img' % (key, build)
            dst = os.path.join(OUT, dst_name)
            shutil.copyfile(src_vb, dst)
            assert sha256_file(dst) == hashlib.sha256(data).hexdigest()
            vb[key] = {'file': dst_name, 'sha256': hashlib.sha256(data).hexdigest(), 'flags': flags}
        manifest['vbmeta'][build] = vb
        print('vbmeta', build, vb)

    with open(os.path.join(OUT, 'manifest.json'), 'w') as f:
        json.dump(manifest, f, indent=1)
    print('wrote manifest.json')


if __name__ == '__main__':
    main()
