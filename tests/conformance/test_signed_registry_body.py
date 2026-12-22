# SPDX-License-Identifier: Apache-2.0
"""Local OpenPGP integration tests. Ephemeral TEST-ONLY keys, never production trust."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import imtidad
from reference.registry import RegistrySignatureError
from test_registry import _DisposableFixtureKey


def _gpg(home, *args):
    return subprocess.run(["gpg", "--batch", "--no-options", "--homedir", str(home),
                           "--no-auto-key-retrieve", "--no-auto-key-import",
                           *map(str, args)], capture_output=True, check=True, timeout=30)


def _data():
    # Deliberately synthetic test entries, not a registry mapping or fallback.
    rows = [("نص", "txt", "text/plain"), ("فقرة", "md", "text/markdown")]
    rows += [("نص_"+str(i), "lab"+str(i), "text/plain") for i in range(19)]
    return {"schema_version":1, "spec":"IMTIDAD-0001", "unicode":"17.0.0",
            "sequence":1, "entries":[{"extension":a,"latin":b,"mime":m,
                                     "mime_status":"registered",
                                     "source":"https://www.iana.org/assignments/media-types/"+m,
                                     "since":1,"aliases":[]} for a,b,m in rows]}


def _write_bundle(directory, raw, signer):
    directory.mkdir(exist_ok=True)
    digest = hashlib.sha256(raw).hexdigest()
    (directory/"registry.json").write_bytes(raw)
    (directory/"registry.sha256").write_bytes((digest+"  registry.json\n").encode("ascii"))
    for name in ("registry.json", "registry.sha256"):
        (directory/(name+".sig")).write_bytes(signer.sign((directory/name).read_bytes()))
    return digest


class SignedRegistryBodyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix="imtidad-registry-lab-")
        cls.addClassCleanup(cls.tmp.cleanup)
        root=Path(cls.tmp.name)
        cls.root=root
        cls.signer=_DisposableFixtureKey("IMTIDAD SYNTHETIC TEST ONLY <test-only@example.invalid>")
        cls.fpr=cls.signer.fingerprint
        cls.other=_DisposableFixtureKey("IMTIDAD OTHER TEST ONLY <other@example.invalid>")
        cls.other_fpr=cls.other.fingerprint
        cls.keyring=root/"public.gpg"
        cls.keyring.write_bytes(cls.signer.public)
        cls.other_keyring=root/"other-public.gpg"
        cls.other_keyring.write_bytes(cls.other.public)
        cls.obj=_data()
        # Optionally run identical real-candidate bytes from a PRIVATE lab path.
        candidate=os.environ.get("IMTIDAD_TEST_CANDIDATE")
        cls.raw=Path(candidate).read_bytes() if candidate else json.dumps(cls.obj,ensure_ascii=False).encode()
        cls.obj=json.loads(cls.raw)
        cls.original=root/"original"
        cls.digest=_write_bundle(cls.original,cls.raw,cls.signer)
        clean=root/"clean"
        clean.mkdir(mode=0o700)
        # Clean GnuPG home containing only externally supplied public key packets.
        # The private fixture key stays in memory; no key generation agent needed.
        shutil.copyfile(cls.keyring,clean/"trusted.gpg")
        for name in ("registry.json","registry.sha256"):
            _gpg(clean,"--no-default-keyring","--keyring",clean/"trusted.gpg",
                 "--trust-model","always","--verify",cls.original/(name+".sig"),cls.original/name)

    def setUp(self):
        self.directory=Path(tempfile.mkdtemp(dir=self.root,prefix="case-"))
        shutil.copytree(self.original,self.directory,dirs_exist_ok=True)
        self.addCleanup(shutil.rmtree,self.directory,True)
        self.config={"IMTIDAD_REGISTRY_DIR":str(self.directory),
                     "IMTIDAD_TRUSTED_KEYRING":str(self.keyring),
                     "IMTIDAD_TRUSTED_FINGERPRINT":self.fpr,
                     "IMTIDAD_MINIMUM_SEQUENCE":"1",
                     "IMTIDAD_CHECKPOINT_SHA256":self.digest}

    def lookup(self, ext, **updates):
        with patch.dict(os.environ,self.config|updates,clear=True):
            return imtidad.mime_of(ext)

    def resigned(self, obj):
        raw=json.dumps(obj,ensure_ascii=False).encode()
        self.config["IMTIDAD_CHECKPOINT_SHA256"]=_write_bundle(self.directory,raw,self.signer)

    def test_all_entries_from_verified_snapshot(self):
        self.assertGreaterEqual(len(self.obj["entries"]),20)
        for entry in self.obj["entries"]:
            with self.subTest(ext=entry["extension"]):
                self.assertTrue(entry["latin"])
                self.assertEqual(self.lookup(entry["extension"]),entry["mime"])
        self.assertEqual(self.lookup("نص"),"text/plain")
        self.assertEqual(self.lookup("فقرة"),"text/markdown")
        self.assertIsNone(self.lookup("مجهول_999"))
        self.assertIsNone(self.lookup("نصabc"))

    def test_no_trust(self):
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(RegistrySignatureError): imtidad.mime_of("نص")

    def test_missing_each_file(self):
        for name in ("registry.json","registry.json.sig","registry.sha256","registry.sha256.sig"):
            with self.subTest(file=name):
                (self.directory/name).unlink()
                with self.assertRaises(RegistrySignatureError):self.lookup("نص")
                shutil.copyfile(self.original/name,self.directory/name)

    def test_tampered_json(self):
        (self.directory/"registry.json").write_bytes(self.raw+b" ")
        with self.assertRaises(RegistrySignatureError): self.lookup("نص")

    def test_tampered_signed_checksum(self):
        (self.directory/"registry.sha256").write_text("0"*64+"  registry.json\n")
        (self.directory/"registry.sha256.sig").write_bytes(self.signer.sign((self.directory/"registry.sha256").read_bytes()))
        with self.assertRaises(RegistrySignatureError): self.lookup("نص")

    def test_wrong_key_and_fingerprint(self):
        with self.assertRaises(RegistrySignatureError):self.lookup("نص",IMTIDAD_TRUSTED_KEYRING=str(self.other_keyring))
        with self.assertRaises(RegistrySignatureError):self.lookup("نص",IMTIDAD_TRUSTED_FINGERPRINT=self.other_fpr)

    def test_wrong_checkpoint(self):
        with self.assertRaises(RegistrySignatureError): self.lookup("نص",IMTIDAD_CHECKPOINT_SHA256="0"*64)

    def test_newer_snapshot_not_adopted(self):
        obj=copy.deepcopy(self.obj);obj["sequence"]=2;self.resigned(obj)
        with self.assertRaises(RegistrySignatureError):self.lookup("نص")

    def test_missing_latin_even_if_signed(self):
        obj=copy.deepcopy(self.obj);obj["entries"][0]["latin"]="";self.resigned(obj)
        with self.assertRaises(RegistrySignatureError):self.lookup("نص")

    def test_fewer_than_20_even_if_signed(self):
        obj=copy.deepcopy(self.obj);obj["entries"]=obj["entries"][:19];self.resigned(obj)
        with self.assertRaises(RegistrySignatureError):self.lookup("نص")

    def test_unregistered_even_if_signed(self):
        obj=copy.deepcopy(self.obj);obj["entries"][0].update(mime=None,mime_status="unregistered",source="test-only missing registration")
        self.resigned(obj)
        with self.assertRaises(RegistrySignatureError):self.lookup("نص")

    def test_duplicate_even_if_signed(self):
        obj=copy.deepcopy(self.obj);obj["entries"].append(copy.deepcopy(obj["entries"][0]));self.resigned(obj)
        with self.assertRaises(RegistrySignatureError):self.lookup("نص")

    def test_no_cache_of_previously_verified_data(self):
        self.assertEqual(self.lookup("نص"),"text/plain")
        (self.directory/"registry.json.sig").unlink()
        with self.assertRaises(RegistrySignatureError): self.lookup("نص")
