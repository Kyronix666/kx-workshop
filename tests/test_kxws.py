"""Tests of tools/kxws.py, offline: python -m unittest discover -s tests"""
import io, json, os, shutil, sys, tempfile, unittest, zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'tools'))
import kxws  # noqa: E402

def make_png(w=640, h=360, rgb=(200, 120, 90)):
    import struct, zlib
    row = b'\0' + bytes(rgb) * w
    chunk = lambda t, d: struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(row * h)) + chunk(b'IEND', b''))


PNG = make_png()


def make_zip(entries: dict, mod: dict | None = None, raw_names: list | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        if mod is not None:
            z.writestr('mod.json', json.dumps(mod))
        for k, v in entries.items():
            z.writestr(k, v)
        for n in raw_names or []:
            zi = zipfile.ZipInfo(n)
            z.writestr(zi, b'x')
    return buf.getvalue()


SETTINGS_MOD = {'id': 'bright-nights', 'name': 'Bright Nights', 'version': '1.0.0', 'type': 'settings',
                'description': 'Brighter ambient light at night.'}


def good_settings_zip(version='1.0.0'):
    return make_zip({'settings.txt': 'VICTORY_AMBIENT=1.2\nVICTORY_AMBIENT_AIR=1.8\n', 'preview.png': PNG},
                    SETTINGS_MOD | {'version': version})


class ZipChecks(unittest.TestCase):
    def refused(self, data, part):
        with self.assertRaises(kxws.Refused) as c:
            kxws.check_zip(data)
        self.assertIn(part, str(c.exception))

    def test_good_settings(self):
        info = kxws.check_zip(good_settings_zip())
        self.assertEqual(info['manifest']['id'], 'bright-nights')
        self.assertEqual(info['settings'], [('VICTORY_AMBIENT', '1.2'), ('VICTORY_AMBIENT_AIR', '1.8')])

    def test_not_zip(self):
        self.refused(b'MZ\x90\x00' + b'\0' * 100, 'not a ZIP')

    def test_traversal(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1'}, SETTINGS_MOD, ['../evil.txt']), 'leaves the mod folder')

    def test_absolute_and_drive(self):
        self.refused(make_zip({}, SETTINGS_MOD, ['/abs.txt']), 'leaves the mod folder')
        self.refused(make_zip({}, SETTINGS_MOD, ['C:/Windows/x.txt']), 'leaves the mod folder')

    def test_device_name(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1', 'con.txt': 'x'}, SETTINGS_MOD), 'not allowed')

    def test_exe_inside(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1', 'tool.exe': 'MZ'}, SETTINGS_MOD), 'may not hold')

    def test_script_inside(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1', 'run.ps1': 'x'}, SETTINGS_MOD), 'may not hold')

    def test_disguised_code(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1', 'readme.txt': 'MZ\x90\x00'}, SETTINGS_MOD),
                     'another name')

    def test_dll_in_settings_mod(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1', 'bin/x.dll': 'MZ'}, SETTINGS_MOD), 'may not hold')

    def test_no_manifest(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1'}), 'no mod.json')

    def test_bad_manifest(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1'}, SETTINGS_MOD | {'id': 'Bad Id!'}), '"id"')
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1'}, SETTINGS_MOD | {'version': 'v1'}), '"version"')

    def test_path_switch_denied(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_CACHE_DIR=C'}, SETTINGS_MOD), 'names a path')
        self.refused(make_zip({'settings.txt': 'VICTORY_STREAMLINE_DIR=x'}, SETTINGS_MOD), 'names a path')

    def test_bad_value(self):
        self.refused(make_zip({'settings.txt': 'VICTORY_AMBIENT=..\\x'}, SETTINGS_MOD), 'characters')

    def test_bomb(self):
        big = b'\0' * (40 * 1024 * 1024)
        self.refused(make_zip({'settings.txt': 'VICTORY_A=1', 'big.txt': big}, SETTINGS_MOD), 'beyond reason')

    def test_dll_mod_needs_source(self):
        mod = SETTINGS_MOD | {'type': 'dll', 'id': 'my-dll'}
        self.refused(make_zip({'bin/x.dll': 'MZ'}, mod), '"source"')

    def test_fake_dll(self):
        mod = SETTINGS_MOD | {'type': 'dll', 'id': 'my-dll', 'source': 'https://github.com/a/b'}
        self.refused(make_zip({'bin/x.dll': 'not a pe'}, mod), 'not a Windows library')

    def test_real_dll(self):
        dll = Path(os.environ['SystemRoot']) / 'System32' / 'version.dll'
        mod = SETTINGS_MOD | {'type': 'dll', 'id': 'my-dll', 'source': 'https://github.com/a/b'}
        info = kxws.check_zip(make_zip({'bin/version.dll': dll.read_bytes()}, mod))
        self.assertTrue(info['dlls']['bin/version.dll']['x64'])

    def test_dll_outside_bin(self):
        dll = Path(os.environ['SystemRoot']) / 'System32' / 'version.dll'
        mod = SETTINGS_MOD | {'type': 'dll', 'id': 'my-dll', 'source': 'https://github.com/a/b'}
        self.refused(make_zip({'version.dll': dll.read_bytes()}, mod), 'outside bin/')


class Submissions(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = kxws.ROOT
        kxws.ROOT = self.tmp
        os.environ['KX_LOCAL_TEST'] = '1'
        self.clam = kxws.clamav_scan
        kxws.clamav_scan = lambda data: {'engine': 'ClamAV', 'result': 'clean'}

    def tearDown(self):
        kxws.ROOT = self.root
        kxws.clamav_scan = self.clam
        shutil.rmtree(self.tmp)

    def fetch_for(self, data, owner='alice'):
        def f(o, r, v, image, sender):
            asset = {'browser_download_url': f'https://github.com/{o}/{r}/releases/download/v{v}/mod.zip'}
            return {}, {'published_at': '2026-12-05T10:00:00Z'}, asset, data, PNG
        return f

    def ticket(self, **kw):
        t = {'repo': 'https://github.com/alice/bright-nights', 'name': 'Bright Nights', 'version': '1.0.0',
             'description': 'Brighter ambient light at night, nothing else.', 'image': 'preview.png'}
        return t | kw

    def test_publish_settings(self):
        r = kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, self.fetch_for(good_settings_zip()))
        self.assertEqual(r['decision'], 'published')
        kxws.save(r)
        self.assertTrue((self.tmp / 'mods' / 'bright-nights.json').exists())

    def test_fake_or_tiny_image_refused(self):
        for img in (b'\x89PNG\r\n\x1a\n' + b'\0' * 64, make_png(32, 32)):
            f = self.fetch_for(good_settings_zip())
            g = lambda o, r, v, i, s, f=f, img=img: f(o, r, v, i, s)[:4] + (img,)
            with self.assertRaises(kxws.Refused) as c:
                kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, g)
            self.assertIn('image', str(c.exception))

    def test_incomplete_scan_refuses(self):
        kxws.clamav_scan = lambda data: {'engine': 'ClamAV', 'result': 'unavailable'}
        r = kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, self.fetch_for(good_settings_zip()))
        self.assertEqual(r['decision'], 'refused-incomplete')

    def test_threat_refuses(self):
        kxws.clamav_scan = lambda data: {'engine': 'ClamAV', 'result': 'detected'}
        r = kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, self.fetch_for(good_settings_zip()))
        self.assertEqual(r['decision'], 'refused-threat')

    def test_dll_waits_for_review(self):
        dll = (Path(os.environ['SystemRoot']) / 'System32' / 'version.dll').read_bytes()
        mod = SETTINGS_MOD | {'type': 'dll', 'id': 'bright-nights', 'source': 'https://github.com/alice/src'}
        r = kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, self.fetch_for(make_zip({'bin/v.dll': dll}, mod)))
        self.assertEqual(r['decision'], 'pending-review')
        kxws.save(r)
        self.assertTrue((self.tmp / 'pending' / 'bright-nights.json').exists())
        self.assertFalse((self.tmp / 'mods' / 'bright-nights.json').exists())

    def test_version_mismatch(self):
        with self.assertRaises(kxws.Refused):
            kxws.evaluate(self.ticket(version='1.0.1'), {'login': 'alice', 'id': 7}, self.fetch_for(good_settings_zip()))

    def test_id_taken_by_other(self):
        r = kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, self.fetch_for(good_settings_zip()))
        kxws.save(r)
        with self.assertRaises(kxws.Refused) as c:
            kxws.evaluate(self.ticket(version='1.0.1', repo='https://github.com/bob/x'), {'login': 'bob', 'id': 8},
                          self.fetch_for(good_settings_zip('1.0.1')))
        self.assertIn('another author', str(c.exception))

    def test_update_and_same_version(self):
        kxws.save(kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, self.fetch_for(good_settings_zip())))
        with self.assertRaises(kxws.Refused):
            kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, self.fetch_for(good_settings_zip()))
        r = kxws.evaluate(self.ticket(version='1.1.0'), {'login': 'alice', 'id': 7},
                          self.fetch_for(good_settings_zip('1.1.0')))
        kxws.save(r)
        e = json.loads((self.tmp / 'mods' / 'bright-nights.json').read_text('utf-8'))
        self.assertEqual([v['version'] for v in e['versions']], ['1.1.0', '1.0.0'])

    def test_banned(self):
        os.environ.pop('KX_LOCAL_TEST')
        try:
            with self.assertRaises(kxws.Refused) as c:  # no moderation service: fail closed
                kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, self.fetch_for(good_settings_zip()))
            self.assertIn('moderation service', str(c.exception))
        finally:
            os.environ['KX_LOCAL_TEST'] = '1'

    def test_ticket_formats(self):
        body = 'Publish\n```json\n{"repo": "https://github.com/a/b", "name": "N"}\n```'
        self.assertEqual(kxws.parse_ticket(body)['repo'], 'https://github.com/a/b')
        form = '### Repository\nhttps://github.com/a/b\n### Name\nMy Mod\n'
        self.assertEqual(kxws.parse_ticket(form)['name'], 'My Mod')

    def test_build_signed_catalog(self):
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives import hashes, serialization
        import base64
        kxws.save(kxws.evaluate(self.ticket(), {'login': 'alice', 'id': 7}, self.fetch_for(good_settings_zip())))
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        kp = self.tmp / 'k.pem'
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
        out = self.tmp / 'site'
        self.assertEqual(kxws.main(['build', '--out', str(out), '--key', str(kp)]), 0)
        data = (out / 'catalog.json').read_bytes()
        key.public_key().verify(base64.b64decode((out / 'catalog.json.sig').read_text()), data,
                                padding.PKCS1v15(), hashes.SHA256())
        cat = json.loads(data)
        self.assertNotIn('author_id', cat['mods'][0])
        self.assertTrue((out / 'images' / 'bright-nights.png').exists())


if __name__ == '__main__':
    unittest.main()
