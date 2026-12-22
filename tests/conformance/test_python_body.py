# SPDX-License-Identifier: Apache-2.0
import json
import unittest
from pathlib import Path

import imtidad

_VECTORS = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf-8"))


class ProfileVectors(unittest.TestCase):
    """One independently predefined test method per vector (100 exactly)."""


def _case(v):
    def test(self):
        f, e = v["filename"], v["expected"]
        if e["status"] == "invalid_input":
            with self.assertRaises(ValueError):
                imtidad.parse(f)
            return
        raw = e["raw_suffix"] or ""
        valid = e["status"] == "arabic_valid"
        self.assertEqual(imtidad.parse(f), (e["stem"], raw, valid))
        self.assertEqual(imtidad.validate(raw)[0], valid)
        if valid:
            self.assertEqual(imtidad.normalize(raw), e["canonical_suffix"])
        # Reconstruction is byte-for-byte logical for inputs containing a suffix.
        if raw:
            self.assertEqual(e["stem"] + "." + raw, f)
    return test


assert len(_VECTORS) == len({v["id"] for v in _VECTORS}) == 100
for _v in _VECTORS:
    setattr(ProfileVectors, "test_" + _v["id"].replace("-", "_"), _case(_v))


class InterfaceTests(unittest.TestCase):
    def test_only_five_public_functions(self):
        self.assertEqual(set(imtidad.__all__), {"parse", "normalize", "render", "validate", "mime_of"})
        self.assertEqual({k for k, v in vars(imtidad).items() if not k.startswith("_") and callable(v)},
                         set(imtidad.__all__))

    def test_blood_parse(self):
        self.assertEqual(imtidad.parse("ملف.نص"), ("ملف", "نص", True))
        self.assertEqual(imtidad.parse("ملف.نصabc"), ("ملف", "نصabc", False))
        self.assertEqual(imtidad.parse("ملف.نص_1"), ("ملف", "نص_1", True))
        self.assertEqual(imtidad.parse("ملف."), ("ملف.", "", False))

    def test_blood_render_and_raw_filename(self):
        filename = "ملف.نص"
        before = filename.encode("utf-8")
        name, ext, _ = imtidad.parse(filename)
        out = imtidad.render(name, ext, context="LTR")
        self.assertIn("\u200f", out)
        self.assertEqual(out, "\u2068ملف.\u2067\u200fنص\u2069\u2069")
        self.assertEqual(imtidad.render(name, ext, context="RTL"), "\u2068ملف.\u2067نص\u2069\u2069")
        self.assertNotIn("\u200f", filename)
        self.assertEqual(filename.encode("utf-8"), before)
        self.assertEqual(name + "." + ext, filename)
        with self.assertRaises(ValueError):
            imtidad.parse(out)  # decorated string is forbidden as logical input

    def test_non_arabic_and_multidot_render(self):
        self.assertEqual(imtidad.render("ملف.نص", "exe"), "\u2068ملف.نص.\u2068exe\u2069\u2069")
        self.assertEqual(imtidad.render("ملف.", ""), "\u2068ملف.\u2069")
        self.assertEqual(imtidad.render("report", "نص"), "\u2068report.\u2067\u200fنص\u2069\u2069")
        with self.assertRaises(ValueError):
            imtidad.render("file", "txt.exe")
        with self.assertRaises(ValueError):
            imtidad.render("file", "نص", context="auto")

    def test_normalization_and_raw_preservation(self):
        self.assertEqual(imtidad.normalize("ا\u0654"), "أ")
        self.assertEqual(imtidad.normalize("a\u0301"), "á")
        self.assertEqual(imtidad.normalize("각"), "각")
        self.assertEqual(imtidad.normalize("\U0001611e\U00016123"), "\U00016126")
        self.assertEqual(imtidad.normalize("ﻻ"), "ﻻ")  # no NFKC
        self.assertEqual(imtidad.normalize("نَص"), "نَص")  # no mark removal
        self.assertEqual(imtidad.parse("أ.أ"), ("أ", "أ", True))
        self.assertEqual(imtidad.render("أ", "أ", context="RTL"), "\u2068أ.\u2067أ\u2069\u2069")

    def test_all_bidi_controls_rejected(self):
        for n in [0x061c,0x200e,0x200f,*range(0x202a,0x202f),*range(0x2066,0x206a)]:
            c = chr(n)
            with self.subTest(codepoint=hex(n)):
                with self.assertRaisesRegex(ValueError, "bidi_control"):
                    imtidad.normalize("نص"+c)
                with self.assertRaises(ValueError):
                    imtidad.parse(c+"ملف")
                with self.assertRaises(ValueError):
                    imtidad.render("ملف", "نص"+c)
                self.assertEqual(imtidad.validate("نص"+c), (False,"bidi_control"))

    def test_validation_reasons(self):
        expected = [
            ("",False,"empty_extension"), (None,False,"not_string"),
            ("ن"*33,False,"length_after_nfc"), ("١نص",False,"first_not_arabic_letter"),
            ("نصabc",False,"disallowed_follower"), ("نص/",False,"path_separator"),
            ("نص\0",False,"forbidden_scalar"), ("نص_1",True,"ok"),
            ("أ"*32,True,"ok"), ("نص\u200c",False,"disallowed_follower"),
            ("\U00010ec2",True,"ok"),
        ]
        for ext, ok, reason in expected:
            with self.subTest(ext=ext):
                self.assertEqual(imtidad.validate(ext),(ok,reason))

    def test_provisional_mime_hints(self):
        expected = {
            "نص":"text/plain","مستند":"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "صورة":"image/png","جدول":"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "عرض":"application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "صوت":"audio/mpeg","فيديو":"video/mp4","أرشيف":"application/zip",
            "شيفرة":"text/javascript","نمط":"text/css","فقرة":"text/markdown",
        }
        for key, value in expected.items():
            self.assertEqual(imtidad.mime_of(key),value)
        for key in ["ترجمة","نص_1","txt","نصabc","نص\u200f",None]:
            self.assertIsNone(imtidad.mime_of(key))
        self.assertEqual(imtidad.mime_of("أرشيف"),"application/zip")

    def test_type_errors(self):
        for fn in [imtidad.parse,imtidad.normalize]:
            with self.assertRaises(TypeError):
                fn(123)
        with self.assertRaises(TypeError):
            imtidad.render("ملف",None)


if __name__ == "__main__":
    unittest.main()
