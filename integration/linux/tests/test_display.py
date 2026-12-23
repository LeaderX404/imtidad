# SPDX-License-Identifier: Apache-2.0
import importlib.util, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'nautilus'))
from imtidad_display import display_basename, FSI, RLI, PDI

class DisplayTest(unittest.TestCase):
    def test_lossless_safe_names(self):
        for name in ('ملف.نص','report.نص','ملف.txt','ملف.نص.txt','أرشيف.قديم.نص','.نص','ملف.','ملف۔نص','ملف.نصabc','ملف.نص_1','ا\u0654.نص','a.ا\u0654'):
            with self.subTest(name=name):
                rendered = display_basename(name)
                self.assertEqual(rendered.translate({ord(c):None for c in FSI+RLI+PDI}), name)
                self.assertEqual(rendered.count(FSI)+rendered.count(RLI),rendered.count(PDI))
    def test_raw_controls_are_visible(self):
        for cp in [0x061c,0x200e,0x200f,0x202e,0x2066,0x2067,0x2068,0x2069,0x0a,0x1b,0x2028,0xd800,0x5c]:
            with self.subTest(cp=cp):
                result = display_basename('ملف'+chr(cp)+'.نص')
                self.assertIn(f'\\u{{{cp:04X}}}', result)
                self.assertNotIn('\u202e',result)
    def test_invalid_basename(self):
        for name in ('','a/b.نص','a\x00.نص'):
            with self.assertRaises(ValueError): display_basename(name)
    def test_hazardous_final_extension_visible(self):
        self.assertIn('.'+FSI+'exe'+PDI,display_basename('ملف.نص.exe'))
    def test_pilot(self):
        self.assertEqual(display_basename('ملف.نص'),FSI+'ملف.'+RLI+'نص'+PDI+PDI)

if __name__ == '__main__': unittest.main(verbosity=2)
