#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Negative controls for the harness, not conformance scores for a real implementation."""
import json, pathlib, shutil, subprocess, sys, tempfile
ROOT=pathlib.Path(__file__).resolve().parent
MUTANT=r'''
import os,subprocess,sys
mode,node,adapter=sys.argv[1:]
req=sys.stdin.read()
p=subprocess.run([node,adapter],input=req,text=True,capture_output=True,env=os.environ)
if p.returncode:sys.exit(p.returncode)
requests=req.splitlines();answers=p.stdout.splitlines()
if mode=="drop":answers=answers[:-1]
else:
 for i,(q,r) in enumerate(zip(requests,answers)):
  f=q.split("\t");a=r.split("\t");op=f[0]
  if mode=="blind_parse" and op=="parse" and a[0]=="ERR":
   answers[i]="\t".join(["OK","no_extension",f[1],"","~","~","no_eligible_dot"])
  if mode=="strip_display" and op=="render" and a[0]=="OK":
   answers[i]="OK\t"+",".join(c for c in a[1].split(",") if c not in ("2066","2067","2068","2069","200e","200f"))
  if mode=="no_mime" and op=="mime":answers[i]="OK\t~"
  if mode=="no_nfc" and op=="normalize" and a[0]=="OK":answers[i]="OK\t"+f[1]
  if mode=="wrong_split" and op=="parse" and a[0]=="OK" and a[1]=="arabic_valid":answers[i]="\t".join(a[:2]+["",a[3]]+a[4:])
print("\n".join(answers))
'''
node=shutil.which("node")
if not node:raise SystemExit("node is required for negative controls")
results=[]
with tempfile.TemporaryDirectory() as td:
    t=pathlib.Path(td);mut=t/"mutant.py";mut.write_text(MUTANT)
    for mode in ("drop","blind_parse","strip_display","no_mime","no_nfc","wrong_split"):
        p=subprocess.run([sys.executable,str(ROOT/"runner.py"),"--name",mode,"--",sys.executable,
                          str(mut),mode,node,str(ROOT/"adapters/independent.mjs")],capture_output=True,text=True)
        d=json.loads(p.stdout)
        if p.returncode not in (1,2):raise AssertionError(f"undetected mutation: {mode}")
        results.append({"mutation":mode,"detected":True,"exit":p.returncode,"failed":d.get("failed"),"fatal":d.get("fatal")})
    copy=t/"suite";shutil.copytree(ROOT,copy,ignore=shutil.ignore_patterns("evidence","__pycache__"))
    victim=copy/"cases/001-basic-arabic.json";victim.write_bytes(victim.read_bytes()+b" ")
    p=subprocess.run([sys.executable,str(copy/"runner.py"),"--name","tamper","--",node,str(copy/"adapters/independent.mjs")],capture_output=True,text=True)
    d=json.loads(p.stdout);assert p.returncode==2 and "case hash changed" in d["fatal"]
    results.append({"mutation":"case_tamper","detected":True,"exit":p.returncode,"fatal":d["fatal"]})
print(json.dumps(results,indent=2))
