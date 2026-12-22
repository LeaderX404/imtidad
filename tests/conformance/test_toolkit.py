# SPDX-License-Identifier: Apache-2.0
"""Host API and isolated Linux integration/migration tests, no production data."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

from reference.registry import TrustPolicy, load, RegistrySignatureError
from reference import toolkit as t
from test_registry import _DisposableFixtureKey


class ToolkitConformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = _DisposableFixtureKey('Imtidad toolkit test only <toolkit@example.invalid>')

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='imtidad-toolkit-test-')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.source=self.root/'files'; self.source.mkdir(mode=0o700)
        self.bundle=self.root/'registry'; self.bundle.mkdir()
        self.keyring=self.root/'test-public.gpg'; self.keyring.write_bytes(self.key.public)
        self.obj={'schema_version':1,'spec':'IMTIDAD-0001','unicode':'17.0.0','sequence':1,'entries':[
            {'extension':'نص','latin':'txt','mime':'text/plain','mime_status':'registered','source':'https://www.iana.org/assignments/media-types/text/plain','since':1,'aliases':['نصوص']},
            {'extension':'صورة','latin':'png','mime':'image/png','mime_status':'registered','source':'https://www.iana.org/assignments/media-types/image/png','since':1,'aliases':[]},
            {'extension':'تجربة','latin':'test','mime':None,'mime_status':'unregistered','source':'synthetic fixture only','since':1,'aliases':[]}]}
        self.reg=self.sign_and_load()

    def sign_and_load(self):
        raw=json.dumps(self.obj,ensure_ascii=False).encode('utf-8')
        checksum=(hashlib.sha256(raw).hexdigest()+'  registry.json\n').encode('ascii')
        for filename,value in [('registry.json',raw),('registry.sha256',checksum)]:
            (self.bundle/filename).write_bytes(value)
            (self.bundle/(filename+'.sig')).write_bytes(self.key.sign(value))
        return load(self.bundle,keyring=self.keyring,policy=TrustPolicy(self.key.fingerprint,1))

    def create(self,name='ملف.txt',raw=b'original bytes'):
        p=self.source/name; p.write_bytes(raw); return p

    def plan(self,filename='ملف.txt',compat=False):
        return t.plan(self.source,filename,self.reg,compat_link=compat)

    def apply(self,p):
        return t.apply(self.source,p['source'],self.reg,confirm=p['plan_id'],compat_link=p['compat_link'])

    def test_all_100_vectors(self):
        vectors=json.loads(Path(__file__).with_name('vectors.json').read_text(encoding='utf-8'))
        self.assertEqual(len(vectors),100)
        for v in vectors:
            with self.subTest(id=v['id']): self.assertEqual(t.parse(v['filename']),v['expected'])

    def test_match_and_render(self):
        self.assertTrue(t.match('ملف.ا\u0654','*.أ'))
        self.assertTrue(t.match('😀.نص','?.نص'))
        self.assertFalse(t.match('ملف.txt','*.نص'))
        self.assertFalse(t.match('ملف.TXT','*.txt'))
        self.assertEqual(t.render('ملف.نص'),'\u2068ملف.نص\u2069')
        self.assertEqual(t.render('<ملف>.نص',html_output=True),'<bdi dir="auto">&lt;ملف&gt;.نص</bdi>')
        with self.assertRaises(ValueError): t.render('ملف\u202e.نص')
        with self.assertRaises(ValueError): t.match('ملف.نص','../*')

    def test_mime_evidence_states(self):
        self.assertEqual(t.mime_of('نصوص',self.reg)['mime'],'text/plain')
        self.assertEqual(t.mime_of('مجهول',self.reg)['status'],'unknown')
        self.assertEqual(t.mime_of('تجربة',self.reg)['status'],'unregistered')
        self.assertEqual(t.mime_of('txt',self.reg)['status'],'outside_profile')
        with self.assertRaises(RegistrySignatureError): t.mime_of('نص',None)

    def test_integration_artifacts(self):
        p=t.integration_plan(self.reg); self.assertEqual(p['status'],'preview_only')
        root=ET.fromstring(p['linux_shared_mime_info']); ns={'m':'http://www.freedesktop.org/standards/shared-mime-info'}
        self.assertEqual({g.attrib['pattern'] for g in root.findall('.//m:glob',ns)},{'?*[.]نص','?*[.]نصوص','?*[.]صورة'})
        self.assertTrue(all(not r['set_default_app'] and r['progid'] is None for r in p['windows']))
        self.assertTrue(all(r['uti'] is None for r in p['macos']))
        self.assertEqual(len(p['browser_mapping']),3)

    def test_actual_shared_mime_database(self):
        if not shutil.which('update-mime-database'):
            self.skipTest('shared-mime-info tool unavailable')
        data=self.root/'xdg'; packages=data/'mime'/'packages';packages.mkdir(parents=True)
        (packages/'imtidad-test.xml').write_text(t.linux_mime_xml(self.reg),encoding='utf-8')
        subprocess.run(['update-mime-database',str(packages.parent)],check=True,capture_output=True,timeout=15)
        globs=(packages.parent/'globs2').read_text(encoding='utf-8')
        self.assertIn('image/png:?*[.]صورة',globs)
        self.assertIn('text/plain:?*[.]نص',globs)
        if shutil.which('gio'):
            env={**os.environ,'XDG_DATA_HOME':str(data),'XDG_DATA_DIRS':str(data)+':/usr/share'}
            for name, expected in [('اختبار.صورة','image/png'),('foo.صورة','image/png'),('.صورة','application/octet-stream'),('foo.صورة.txt','application/octet-stream')]:
                f=self.create(name,b'not a png\n')
                result=subprocess.run(['gio','info','-a','standard::fast-content-type',str(f)],env=env,capture_output=True,text=True,timeout=15,check=True)
                if name.endswith('.txt'):
                    self.assertNotIn('standard::fast-content-type: image/png',result.stdout)
                else:
                    self.assertIn('standard::fast-content-type: '+expected,result.stdout)

    def test_browser_safe_download(self):
        result=t.download_headers('ملف.نص',self.reg)
        self.assertEqual(result['declared_type_hint']['mime'],'text/plain')
        self.assertEqual(result['headers']['Content-Type'],'application/octet-stream')
        self.assertEqual(result['headers']['X-Content-Type-Options'],'nosniff')
        self.assertIn('%D9',result['headers']['Content-Disposition'])
        with self.assertRaises(ValueError): t.download_headers('x\r\nX: y.نص',self.reg)

    def test_preview_no_changes(self):
        f=self.create(); p=self.plan(); self.assertEqual(p['destination'],'ملف.نص')
        self.assertEqual(list(self.source.iterdir()),[f]); self.assertEqual(f.read_bytes(),b'original bytes')

    def test_inode_preserved_and_rollback(self):
        f=self.create(); ino=f.stat().st_ino; result=self.apply(self.plan()); new=self.source/'ملف.نص'
        self.assertFalse(f.exists());self.assertEqual(new.stat().st_ino,ino);self.assertEqual(new.read_bytes(),b'original bytes')
        self.assertEqual(t.rollback(self.source,result['journal'])['status'],'restored')
        self.assertEqual(f.stat().st_ino,ino); self.assertEqual(f.read_bytes(),b'original bytes')
        self.assertEqual(t.rollback(self.source,result['journal'])['status'],'already_restored')

    def test_symlink_compatibility_and_rollback(self):
        f=self.create(); result=self.apply(self.plan(compat=True));self.assertTrue(f.is_symlink());self.assertEqual(os.readlink(f),'ملف.نص')
        self.assertEqual(f.read_bytes(),b'original bytes');t.rollback(self.source,result['journal']);self.assertFalse(f.is_symlink());self.assertEqual(f.read_bytes(),b'original bytes')

    def test_destination_collision(self):
        self.create();self.create('ملف.نص',b'occupied')
        with self.assertRaises(t.MigrationError): self.plan()
        self.assertEqual((self.source/'ملف.نص').read_bytes(),b'occupied')

    def test_destination_created_after_plan(self):
        self.create();p=self.plan();dest=self.create('ملف.نص',b'occupied')
        with self.assertRaises(t.MigrationError): self.apply(p)
        self.assertEqual(dest.read_bytes(),b'occupied');self.assertTrue((self.source/'ملف.txt').exists())

    def test_changed_source_invalidates_preview(self):
        f=self.create();p=self.plan();f.write_bytes(b'new data')
        with self.assertRaises(t.MigrationError): self.apply(p)

    def test_reject_symlink_hardlink_and_directory_sources(self):
        f=self.create('real.txt');os.symlink('real.txt',self.source/'symbolic.txt');os.link(f,self.source/'hard.txt');(self.source/'dir.txt').mkdir()
        for n in ['symbolic.txt','hard.txt','dir.txt','../real.txt']:
            with self.subTest(n=n),self.assertRaises(t.MigrationError):self.plan(n)

    def test_unknown_and_ambiguous_reverse_map(self):
        self.create('ملف.test')
        with self.assertRaises(t.MigrationError):self.plan('ملف.test')
        self.create(); self.obj['entries'][1]['latin']='txt';self.reg=self.sign_and_load()
        with self.assertRaises(t.MigrationError):self.plan()

    def test_no_clobber_rollback(self):
        f=self.create();r=self.apply(self.plan());f.write_bytes(b'unrelated file')
        with self.assertRaises(t.MigrationError):t.rollback(self.source,r['journal'])
        self.assertEqual(f.read_bytes(),b'unrelated file');self.assertEqual((self.source/'ملف.نص').read_bytes(),b'original bytes')

    def test_changed_migrated_file_no_rollback(self):
        self.create();r=self.apply(self.plan());(self.source/'ملف.نص').write_bytes(b'edited')
        with self.assertRaises(t.MigrationError):t.rollback(self.source,r['journal'])
        self.assertFalse((self.source/'ملف.txt').exists())

    def test_missing_link_receipt_no_deletion(self):
        f=self.create();r=self.apply(self.plan(compat=True));(self.source/(r['journal']+'.link')).unlink()
        with self.assertRaises(t.MigrationError):t.rollback(self.source,r['journal'])
        self.assertTrue(f.is_symlink())

    def test_alias_migration(self):
        self.create('ملف.نصوص');r=self.apply(self.plan('ملف.نصوص'))
        self.assertEqual(r['destination'],'ملف.نص');t.rollback(self.source,r['journal']);self.assertTrue((self.source/'ملف.نصوص').exists())

    def test_exclusive_rename_does_not_overwrite(self):
        self.create('a.txt',b'a');self.create('b.txt',b'b');fd=os.open(self.source,os.O_RDONLY|os.O_DIRECTORY)
        try:
            with self.assertRaises(t.MigrationError):t._rename_exclusive(fd,'a.txt','b.txt')
        finally:os.close(fd)
        self.assertEqual((self.source/'a.txt').read_bytes(),b'a');self.assertEqual((self.source/'b.txt').read_bytes(),b'b')


if __name__=='__main__':unittest.main()
