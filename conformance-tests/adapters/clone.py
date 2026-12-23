# SPDX-License-Identifier: Apache-2.0
import ctypes as C, os, sys
icu = C.CDLL(os.environ.get("IMTIDAD_ICU78", "libicuuc.so.78"))
def fn(n, args, ret):
    f = getattr(icu, n+"_78"); f.argtypes=args; f.restype=ret; return f
I,U,P=C.c_int32,C.c_uint16,C.c_void_p
uc=fn("u_getUnicodeVersion",[P],None); version=(C.c_uint8*4)(); uc(version)
if tuple(version)[:2]!=(17,0): raise RuntimeError("requires Unicode 17")
prop=fn("u_getIntPropertyValue",[I,I],I); cat=fn("u_charType",[I],C.c_int8)
ign=fn("u_hasBinaryProperty",[I,I],C.c_int8)
nf=fn("unorm2_normalize",[P,P,I,P,I,P],I); error=I(0)
nfc=fn("unorm2_getNFCInstance",[P],P)(C.byref(error)); nfkc=fn("unorm2_getNFKCInstance",[P],P)(C.byref(error))
def norm(s, form=nfc):
    b=s.encode("utf-16-le"); out=(U*max(256,64*len(s)+64))(); e=I(0)
    n=nf(form,b,len(b)//2,out,len(out),C.byref(e)); assert e.value<=0 and n<=len(out)
    return C.string_at(out,n*2).decode("utf-16-le")
def bad(s):
    for c in s:
        n=ord(c)
        if n in (0x61c,0x200e,0x200f,*range(0x202a,0x202f),*range(0x2066,0x206a)): return "bidi_control"
        if c in "/\\": return "path_separator"
        if n<32 or 127<=n<=159 or 0xd800<=n<=0xdfff or n in (0x2028,0x2029): return "forbidden_scalar"
def A(c): return prop(ord(c),0x100a)==2 and 1<=cat(ord(c))<=5 and not ign(ord(c),5) and norm(c,nfkc)==c
def validate(s):
    if bad(s):return bad(s)
    s=norm(s)
    if not s:return "empty_extension"
    if len(s)>32:return "length_after_nfc"
    if not A(s[0]):return "first_not_arabic_letter"
    return "ok" if all(A(c) or c in "0123456789٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹_-" for c in s[1:]) else "disallowed_follower"
def enc(s):return ",".join(f"{ord(c):x}" for c in s)
def dec(s):return "".join(chr(int(c,16)) for c in s.split(",") if c)
table=dict(x.rstrip("\n").split("\t") for x in open(os.environ["IMTIDAD_TEST_MAP"],encoding="utf-8") if not x.startswith("#"))
def run(op,s,*args):
    if op=="validate":return ["OK",str(validate(s)=="ok").lower(),validate(s)]
    if op=="mime":return ["OK",enc(table[norm(s)]) if validate(s)=="ok" and norm(s) in table else "~"]
    if bad(s):return ["ERR",bad(s)]
    if op=="normalize":return ["OK",enc(norm(s))]
    if op=="parse":
        i=s.rfind(".")
        if i<=0 or i==len(s)-1:return ["OK","no_extension",enc(s),"","~","~","no_eligible_dot"]
        a,b=s[:i],s[i+1:]; v=validate(b); ok=v=="ok"
        return ["OK","arabic_valid" if ok else "outside_profile",enc(a),enc(b),enc(norm(b)) if ok else "~",str(i),v]
    if op=="render":
        b,ctx=dec(args[0]),args[1]
        if bad(b):return ["ERR",bad(b)]
        arabic=validate(b)=="ok"; return ["OK",enc("\u2068"+s+("."+("\u2067" if arabic else "\u2068")+("\u200f" if arabic and ctx=="LTR" else "")+b+"\u2069" if b else "")+"\u2069")]
    raise ValueError(op)
for line in sys.stdin:
    op,s,*args=line.rstrip("\n").split("\t"); print("\t".join(run(op,dec(s),*args)))
