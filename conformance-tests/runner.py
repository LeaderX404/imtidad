#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent conformance harness; no import or invocation of any reference library."""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parent
KEYS = frozenset(("status","name","ext","is_arabic","canonical_suffix","normalized_ext",
    "separator_scalar_index","reason","mime","render_ltr_has_rlm","render_rtl_has_rlm","stored_has_rlm"))
STATUS = frozenset(("arabic_valid","outside_profile","no_extension","invalid_input"))
REASONS = frozenset(("ok","no_eligible_dot","empty_extension","length_after_nfc","first_not_arabic_letter",
                     "disallowed_follower","path_separator","bidi_control","forbidden_scalar"))
DISPLAY = frozenset("\u200e\u200f\u2066\u2067\u2068\u2069")
RLM = "\u200f"

def fail(msg):
    raise ValueError(msg)

def enc(s):
    return ",".join(format(ord(c),"x") for c in s)

def dec(s):
    if s == "~": return None
    if not s: return ""
    nums = s.split(",")
    if any(not n or n != n.lower() or any(c not in "0123456789abcdef" for c in n) or len(n)>6 for n in nums):
        fail("invalid hex protocol field")
    return "".join(chr(int(n,16)) for n in nums)

def unique_obj(pairs):
    d = {}
    for k,v in pairs:
        if k in d: fail(f"duplicate JSON member {k}")
        d[k] = v
    return d

def load_cases():
    manifest = json.loads((ROOT/"manifest.json").read_text(),object_pairs_hook=unique_obj)
    cases = []
    files = sorted((ROOT/"cases").glob("*.json"))
    if set(manifest["case_files"]) != {p.name for p in files}: fail("case file set changed")
    for p in files:
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest()!=manifest["case_files"][p.name]: fail(f"case hash changed: {p.name}")
        rows = json.loads(data,object_pairs_hook=unique_obj)
        if not isinstance(rows,list) or not rows: fail("not a case array")
        for c in rows:
            if set(c)!={"id","input","expected"} or not isinstance(c["input"],str) or set(c["expected"])!=KEYS:
                fail(f"malformed case {c.get('id')}")
            e=c["expected"]
            if e["status"] not in STATUS or e["reason"] not in REASONS or type(e["is_arabic"]) is not bool:
                fail("invalid status/reason/arability")
            for k in ("name","ext","canonical_suffix","normalized_ext","mime"):
                if e[k] is not None and not isinstance(e[k],str): fail(f"invalid {k}")
            for k in ("render_ltr_has_rlm","render_rtl_has_rlm","stored_has_rlm"):
                if e[k] is not None and type(e[k]) is not bool: fail(f"invalid {k}")
            if e["separator_scalar_index"] is not None and (type(e["separator_scalar_index"]) is not int or e["separator_scalar_index"]<1): fail("invalid index")
            cases.append(c)
    cases.sort(key=lambda c:c["id"])
    if [c["id"] for c in cases]!=[f"IMT-{i:03}" for i in range(1,121)]: fail("missing/duplicate/unexpected case")
    if hashlib.sha256((ROOT/"fixtures/mime-test-only.tsv").read_bytes()).hexdigest()!=manifest["mime_fixture_sha256"]:fail("fixture changed")
    return cases, manifest

def batch(cmd, requests, timeout):
    env = os.environ.copy()
    env["IMTIDAD_TEST_MAP"] = str(ROOT/"fixtures/mime-test-only.tsv")
    proc = subprocess.run(cmd,input="".join("\t".join(x)+"\n" for x in requests),
                          text=True,encoding="ascii",capture_output=True,timeout=timeout,env=env)
    if proc.returncode: fail(f"adapter returned {proc.returncode}: {proc.stderr[:500]}")
    lines = proc.stdout.splitlines()
    if len(lines)!=len(requests): fail(f"response count {len(lines)} != {len(requests)}")
    return [s.split("\t") for s in lines]

def parse_reply(v):
    if len(v)==2 and v[0]=="ERR" and v[1] in REASONS:
        return dict(status="invalid_input",name=None,ext=None,is_arabic=False,canonical_suffix=None,
                    separator_scalar_index=None,reason=v[1])
    if len(v)!=7 or v[0]!="OK" or v[1] not in STATUS-{"invalid_input"}:fail("malformed parse response")
    return dict(status=v[1],name=dec(v[2]),ext=dec(v[3]),is_arabic=v[1]=="arabic_valid",
                canonical_suffix=dec(v[4]),separator_scalar_index=None if v[5]=="~" else int(v[5]),reason=v[6])

def output_value(r):
    if len(r)!=2 or r[0]!="OK": fail("unexpected error or malformed response")
    return dec(r[1])

def display_ok(value, original, arabic):
    if value is None:return False
    # Plain text profile: prohibit override/embedding and other controls, require balanced isolates.
    depth=0
    for c in value:
        if c in "\u2066\u2067\u2068": depth+=1
        elif c=="\u2069":
            depth-=1
            if depth<0:return False
        elif c in "\u200e\u200f":
            if depth==0:return False
        elif c in "\u061c\u202a\u202b\u202c\u202d\u202e":return False
    return (depth==0 and value.startswith("\u2068") and value.endswith("\u2069")
            and ("\u2067" in value if arabic else True)
            and "".join(c for c in value if c not in DISPLAY)==original)

def execute(cmd,cases,timeout):
    replies=batch(cmd,[("parse",enc(c["input"])) for c in cases],timeout)
    failures={}; observed={}; jobs=[]; second=[]; checks=Counter()
    def check(cid,label,actual,expected):
        checks[label]+=1
        if actual!=expected:failures.setdefault(cid,[]).append({"check":label,"expected":expected,"actual":actual})
    for c,r in zip(cases,replies):
        cid=c["id"]; e=c["expected"]; raw=c["input"]; a=parse_reply(r);observed[cid]=a
        for key,val in a.items():check(cid,key,val,e[key])
        if e["status"]=="invalid_input":
            # Exercise each unsafe operation directly; the entire logical input is forbidden.
            second.extend([("normalize",enc(raw)),("validate",enc(raw)),("render",enc(raw),"","LTR"),("render",enc(raw),"","RTL"),("mime",enc(raw))])
            jobs.append((c,"reject",5));continue
        if a["name"] is None or a["ext"] is None:
            check(cid,"usable_parse",False,True); continue
        ext=a["ext"]; name=a["name"]; stored=name+("." +ext if ext else "")
        check(cid,"stored_exact",stored,raw)
        check(cid,"stored_has_rlm",RLM in stored,e["stored_has_rlm"])
        second.extend([("normalize",enc(ext)),("validate",enc(ext)),("mime",enc(ext)),
                       ("render",enc(name),enc(ext),"LTR"),("render",enc(name),enc(ext),"RTL")])
        jobs.append((c,"safe",5))
    rs=iter(batch(cmd,second,timeout)); display_jobs=[]; display_reqs=[]
    for c,kind,num in jobs:
        cid=c["id"];e=c["expected"]; rr=[next(rs) for _ in range(num)]
        if kind=="reject":
            check(cid,"normalize_reject",rr[0],["ERR",e["reason"]])
            check(cid,"validate_reject",rr[1],["OK","false",e["reason"]])
            check(cid,"render_ltr_reject",rr[2],["ERR",e["reason"]])
            check(cid,"render_rtl_reject",rr[3],["ERR",e["reason"]])
            check(cid,"mime_reject",rr[4],["OK","~"]);continue
        check(cid,"normalized_ext",output_value(rr[0]),e["normalized_ext"])
        check(cid,"validate",rr[1],["OK",str(e["is_arabic"]).lower(),"empty_extension" if e["status"]=="no_extension" else e["reason"]])
        check(cid,"mime_fixture",output_value(rr[2]),e["mime"])
        for ctx,r in zip(("ltr","rtl"),rr[3:]):
            displayed=output_value(r)
            check(cid,f"render_{ctx}_has_rlm",RLM in displayed if displayed is not None else None,e[f"render_{ctx}_has_rlm"])
            check(cid,f"render_{ctx}_preserves_logical",display_ok(displayed,c["input"],e["is_arabic"]),True)
            if displayed is not None:display_reqs.append(("parse",enc(displayed)));display_jobs.append((cid,ctx))
    for (cid,ctx),r in zip(display_jobs,batch(cmd,display_reqs,timeout)):
        check(cid,f"render_{ctx}_storage_rejection",r,["ERR","bidi_control"])
    return {"total":len(cases),"passed":len(cases)-len(failures),"failed":len(failures),
            "legacy_passed":100-sum(int(k[4:])<=100 for k in failures),
            "supplemental_passed":20-sum(int(k[4:])>100 for k in failures),
            "checks":dict(checks),"failures":failures}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--name",required=True)
    ap.add_argument("--json-out",type=pathlib.Path)
    ap.add_argument("--timeout",type=float,default=30)
    ap.add_argument("adapter",nargs=argparse.REMAINDER)
    args=ap.parse_args(); cmd=args.adapter
    if cmd and cmd[0]=="--":cmd=cmd[1:]
    if not cmd:ap.error("provide adapter command after --")
    try:
        cases,manifest=load_cases()
        data=execute(cmd,cases,args.timeout)
        out={"implementation":args.name,"suite":"IMTIDAD-0001-rc.1 conformance v1","manifest_sha256":hashlib.sha256((ROOT/"manifest.json").read_bytes()).hexdigest(),
             "scope":"logical parse / NFC / validation / plain-text isolation and refusal / test-only MIME lookup; NOT production signature or visual UAX #9 certification",**data}
        code=0 if data["failed"]==0 else 1
    except (ValueError,OSError,subprocess.TimeoutExpired,UnicodeError) as e:
        out={"implementation":args.name,"fatal":str(e),"passed":0,"failed":None,"total":120};code=2
    formatted=json.dumps(out,ensure_ascii=True,indent=2)+"\n"
    if args.json_out:args.json_out.write_text(formatted,encoding="utf-8")
    print(formatted,end="")
    return code
if __name__=="__main__": sys.exit(main())
