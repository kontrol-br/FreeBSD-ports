"""Run on Linux; all trust files/NSS DBs are isolated under a temporary root."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'files/linux/kontrol-id-ca-linux.py.template'
loader = importlib.machinery.SourceFileLoader('linux_ca', str(SOURCE))
spec = importlib.util.spec_from_loader(loader.name, loader)
app = importlib.util.module_from_spec(spec)
loader.exec_module(app)


class LinuxCAInstallerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.pem = self.certificate('primary')
        self.other_pem = self.certificate('other')
        self.fingerprint = app.certificate_fingerprint(self.pem)
        self.manager = app.Installer(self.pem, self.fingerprint,
                                     ('test', self.root / 'anchors', ['/bin/true']), self.root / 'state')

    def certificate(self, name):
        path = self.root / (name + '.crt')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-days', '1', '-subj', '/CN=Kontrol Linux CA QA ' + name,
                        '-keyout', str(self.root / (name + '.key')), '-out', str(path)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return path.read_bytes()

    def quiet(self, function, *args):
        with contextlib.redirect_stdout(io.StringIO()):
            return function(*args)

    def test_install_repeat_remove_preserves_other_files(self):
        neighbor = self.root / 'anchors/unrelated.crt'
        neighbor.parent.mkdir()
        neighbor.write_bytes(self.other_pem)
        self.quiet(self.manager.install, [])
        self.quiet(self.manager.install, [])
        self.assertEqual(self.manager.target.read_bytes(), self.pem)
        self.assertTrue(self.manager.state()['system_owned'])
        self.quiet(self.manager.remove)
        self.assertFalse(self.manager.target.exists())
        self.assertFalse(self.manager.state_file.exists())
        self.assertEqual(neighbor.read_bytes(), self.other_pem)

    def test_preexisting_system_ca_is_not_claimed_or_deleted(self):
        self.manager.target.parent.mkdir()
        self.manager.target.write_bytes(self.pem)
        self.quiet(self.manager.install, [])
        self.quiet(self.manager.remove)
        self.assertEqual(self.manager.target.read_bytes(), self.pem)

    def test_symlink_and_different_certificate_are_rejected(self):
        self.manager.target.parent.mkdir()
        self.manager.target.symlink_to(self.root / 'other.crt')
        with self.assertRaisesRegex(RuntimeError, 'simbólico'):
            self.manager.install([])
        self.manager.target.unlink()
        self.manager.target.write_bytes(self.other_pem)
        with self.assertRaisesRegex(RuntimeError, 'outro certificado'):
            self.manager.install([])
        self.assertEqual(self.manager.target.read_bytes(), self.other_pem)

    def test_failed_update_keeps_recoverable_ownership(self):
        self.manager.update = ['/bin/false']
        with self.assertRaises(RuntimeError):
            self.manager.install([])
        self.assertTrue(self.manager.state()['system_owned'])
        with self.assertRaises(RuntimeError):
            self.manager.remove()
        self.assertFalse(self.manager.target.exists())
        self.assertTrue(self.manager.state_file.exists())
        self.manager.update = ['/bin/true']
        self.quiet(self.manager.remove)
        self.assertFalse(self.manager.state_file.exists())

    def test_browser_preflight_ignores_zombies_and_other_users(self):
        user = {'uid': 1000}
        with patch.object(app, 'run', return_value=b'1000 Z chromium\n1001 Sl firefox\n'):
            app.ensure_browsers_closed([user])

    def test_browser_preflight_rejects_an_active_target_user_browser(self):
        with patch.object(app, 'run', return_value=b'1000 Sl chromium\n'):
            with self.assertRaisesRegex(RuntimeError, 'Feche Firefox'):
                app.ensure_browsers_closed([{'uid': 1000}])

    @unittest.skipUnless(shutil.which('certutil'), 'certutil not installed')
    def test_native_nss_roundtrip_preserves_an_unrelated_certificate(self):
        user = {'name': 'isolated-qa', 'uid': os.geteuid(), 'gid': os.getegid(), 'home': str(self.root / 'home')}
        database = Path(user['home']) / '.pki/nssdb'
        database.mkdir(parents=True)
        certutil = shutil.which('certutil')
        app.run([certutil, '-N', '--empty-password', '-d', 'sql:' + str(database)])
        app.run([certutil, '-A', '-d', 'sql:' + str(database), '-n', 'Unrelated QA CA', '-t', 'C,,', '-i', str(self.root / 'other.crt')])
        with patch.object(app, 'ensure_browsers_closed'):
            self.quiet(self.manager.install, [user])
            self.quiet(self.manager.install, [user])
            self.assertEqual(len(self.manager.state()['browsers']), 1)
            certificates = app.nss_certificates(database, user, certutil)
            self.assertTrue(any(item[2] == self.fingerprint for item in certificates))
            self.quiet(self.manager.remove)
        certificates = app.nss_certificates(database, user, certutil)
        self.assertEqual([(item[0], item[2]) for item in certificates],
                         [('Unrelated QA CA', app.certificate_fingerprint(self.other_pem))])


if __name__ == '__main__':
    unittest.main()
