# SPDX-License-Identifier: Apache-2.0
"""Disposable keys and synthetic signed fixtures; never a production registry."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from reference.registry import RegistrySignatureError, TrustPolicy, load, canonical_extension


def _mpi(n):
    return n.bit_length().to_bytes(2, 'big') + n.to_bytes((n.bit_length() + 7)//8, 'big')


def _packet(tag, body):
    # New-format packet lengths. Fixture writer only; not a production signer.
    n = len(body)
    if n < 192:
        length = bytes([n])
    elif n <= 8383:
        length = bytes([((n-192) >> 8)+192, (n-192) & 255])
    else:
        length = b'\xff' + n.to_bytes(4, 'big')
    return bytes([0xc0 | tag]) + length + body


class _DisposableFixtureKey:
    """OpenPGP v4 RSA fixture packets, using cryptography for all RSA operations.

    In-memory test private key; never exported. GnuPG independently verifies
    the detached signatures and the self-certification on the public key.
    """
    def __init__(self, identity):
        self.secret = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = self.secret.public_key().public_numbers()
        self.created = int(time.time()) - 2
        body = b'\x04' + self.created.to_bytes(4, 'big') + b'\x01' + _mpi(nums.n) + _mpi(nums.e)
        framed = b'\x99' + len(body).to_bytes(2, 'big') + body
        # SHA-1 is only the wire-format v4 key fingerprint, never the signature digest.
        self.fingerprint = hashlib.sha1(framed).hexdigest().upper()
        uid = identity.encode('ascii')
        certification = self.sign(framed + b'\xb4' + len(uid).to_bytes(4, 'big') + uid, 0x13)
        self.public = _packet(6, body) + _packet(13, uid) + certification

    def sign(self, data, sig_type=0):
        fpr = bytes.fromhex(self.fingerprint)
        hashed = b'\x05\x02' + self.created.to_bytes(4, 'big') + b'\x16\x21\x04' + fpr
        if sig_type == 0x13:
            hashed += b'\x02\x1b\x03'  # certify/sign key flags
        head = bytes([4, sig_type, 1, 8]) + len(hashed).to_bytes(2, 'big') + hashed
        to_sign = data + head + b'\x04\xff' + len(head).to_bytes(4, 'big')
        raw = self.secret.sign(to_sign, padding.PKCS1v15(), hashes.SHA256())
        issuer = b'\x09\x10' + fpr[-8:]
        return _packet(2, head + len(issuer).to_bytes(2, 'big') + issuer + hashlib.sha256(to_sign).digest()[:2] + _mpi(int.from_bytes(raw, 'big')))


class RegistryVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('gpg'):
            raise RuntimeError('GnuPG is required for real signature tests')
        cls.temp = tempfile.TemporaryDirectory(prefix='imtidad-disposable-tests-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.data = cls.root / 'registry'
        cls.data.mkdir()
        a = _DisposableFixtureKey('Imtidad disposable test A <a@example.invalid>')
        b = _DisposableFixtureKey('Imtidad disposable test B <b@example.invalid>')
        cls.fpr, cls.other = a.fingerprint, b.fingerprint
        cls.keys = {cls.fpr: a, cls.other: b}
        cls.keyring = cls.root / 'trusted.gpg'
        cls.keyring.write_bytes(a.public + b.public)

    def setUp(self):
        self.obj = {'schema_version': 1, 'spec': 'IMTIDAD-0001', 'unicode': '17.0.0', 'sequence': 2,
                    'entries': [{'extension': 'نص', 'latin': 'txt', 'mime': 'text/plain',
                                 'mime_status': 'registered', 'source': 'https://www.iana.org/assignments/media-types/text/plain',
                                 'since': 1, 'aliases': ['نصوص']},
                                {'extension': 'تجربة', 'latin': 'test', 'mime': None,
                                 'mime_status': 'unregistered', 'source': 'synthetic test only',
                                 'since': 2, 'aliases': []}]}
        self.write_bundle()

    def sign(self, name, key=None, textmode=False):
        raw = (self.data / name).read_bytes()
        if textmode:
            raw = raw.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
        (self.data / (name + '.sig')).write_bytes(self.keys[key or self.fpr].sign(raw, 1 if textmode else 0))

    def write_bundle(self, raw=None):
        self.raw = raw if raw is not None else json.dumps(self.obj, ensure_ascii=False).encode('utf-8')
        (self.data / 'registry.json').write_bytes(self.raw)
        (self.data / 'registry.sha256').write_bytes((hashlib.sha256(self.raw).hexdigest() + '  registry.json\n').encode('ascii'))
        self.sign('registry.json')
        self.sign('registry.sha256')

    def read(self, policy=None):
        return load(self.data, keyring=self.keyring, policy=policy or TrustPolicy(self.fpr, 1))

    def reject(self, policy=None):
        with self.assertRaises(RegistrySignatureError):
            self.read(policy)

    def test_verified_alias_unknown_unregistered_and_checkpoint(self):
        r = self.read()
        self.assertEqual(r.signer, self.fpr)
        self.assertEqual(r.lookup('نص').mime, 'text/plain')
        self.assertIs(r.lookup('نصوص'), r.lookup('نص'))
        self.assertIsNone(r.lookup('غريب'))
        self.assertEqual(r.lookup('تجربة').mime_status, 'unregistered')
        self.assertIsNone(r.lookup('تجربة').mime)
        self.assertEqual(self.read(r.next_policy()).sha256, r.sha256)

    def test_missing_data_signature(self):
        (self.data / 'registry.json.sig').unlink()
        self.reject()

    def test_missing_checksum_signature(self):
        (self.data / 'registry.sha256.sig').unlink()
        self.reject()

    def test_modified_data(self):
        (self.data / 'registry.json').write_bytes(self.raw + b' ')
        self.reject()

    def test_modified_checksum(self):
        (self.data / 'registry.sha256').write_bytes(b'0'*64 + b'  registry.json\n')
        self.reject()

    def test_valid_signatures_wrong_checksum(self):
        (self.data / 'registry.sha256').write_bytes(b'0'*64 + b'  registry.json\n')
        self.sign('registry.sha256')
        self.reject()

    def test_wrong_pinned_fingerprint(self):
        self.reject(TrustPolicy(self.other, 1))

    def test_mixed_signers(self):
        self.sign('registry.sha256', self.other)
        self.reject()

    def test_text_mode_signature(self):
        self.sign('registry.json', textmode=True)
        self.reject()

    def test_rollback(self):
        self.reject(TrustPolicy(self.fpr, 3))

    def test_same_sequence_changed_bytes(self):
        checkpoint = self.read().next_policy()
        self.obj['entries'][1]['latin'] = 'changed'
        self.write_bundle()
        self.reject(checkpoint)

    def test_forward_sequence(self):
        checkpoint = self.read().next_policy()
        self.obj['sequence'] = 3
        self.write_bundle()
        self.assertEqual(self.read(checkpoint).sequence, 3)

    def test_duplicate_json_member(self):
        raw = self.raw.replace(b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1')
        self.write_bundle(raw)
        self.reject()

    def test_alias_collision(self):
        self.obj['entries'][1]['aliases'] = ['نص']
        self.write_bundle()
        self.reject()

    def test_noncanonical_extension(self):
        self.obj['entries'][0]['extension'] = 'ا\u0654'
        self.write_bundle()
        self.reject()

    def test_mime_unregistered_cannot_claim_type(self):
        self.obj['entries'][1]['mime'] = 'application/octet-stream'
        self.write_bundle()
        self.reject()

    def test_wrong_unicode_profile(self):
        self.obj['unicode'] = '16.0.0'
        self.write_bundle()
        self.reject()

    def test_fake_source(self):
        self.obj['entries'][0]['source'] = 'https://example.invalid/text/plain'
        self.write_bundle()
        self.reject()

    def test_invalid_utf8(self):
        self.write_bundle(b'\xff')
        self.reject()

    def test_canonical_unicode17_table(self):
        self.assertTrue(canonical_extension('\U00010ec2'))
        self.assertTrue(canonical_extension('نص_۹'))
        self.assertFalse(canonical_extension('ا\u0654'))
        self.assertFalse(canonical_extension('نص\u200f'))


if __name__ == '__main__':
    unittest.main()
