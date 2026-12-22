#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Real GIO MIME and rename operations in disposable profile; no global install."""
import hashlib, json, os, pathlib, shutil, subprocess, sys, tempfile
from gi.repository import Gio
ROOT=pathlib.Path(__file__).resolve().parents[1]
out=pathlib.Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
report={}
def command(args, env):
    return subprocess.run(args, env=env, check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.strip()
def guess(name,env):
    return command(['/usr/bin/python3','-c','from gi.repository import Gio; import sys; print(Gio.content_type_guess(sys.argv[1], None)[0])',name],env)
with tempfile.TemporaryDirectory(prefix='imtidad-mime-test-') as tmp:
    p=pathlib.Path(tmp); data=p/'data'; config=p/'config'; home=p/'home'; cache=p/'cache'; runtime=p/'runtime'; files=p/'files'
    for d in [data,config,home,cache,runtime,files]:d.mkdir(mode=0o700)
    env=os.environ.copy(); env.update(HOME=str(home), XDG_DATA_HOME=str(data), XDG_CONFIG_HOME=str(config), XDG_CACHE_HOME=str(cache), XDG_RUNTIME_DIR=str(runtime), XDG_DATA_DIRS='/usr/local/share:/usr/share', LC_ALL='C.UTF-8')
    report['before']={n:guess(n,env) for n in ['ملف.نص','file.نص','a.قديم.نص','.نص','ملف.نص.txt','ملف.نصabc','ملف.نص.exe','ملف.','file.txt']}
    packages=data/'mime'/'packages';packages.mkdir(parents=True)
    pilot=packages/'imtidad-test-only.xml'
    pilot.write_text((ROOT/'fixtures'/'mime-pilot.xml').read_text().replace('?*.نص','*.نص'))
    command(['update-mime-database',str(data/'mime')],env)
    report['simple_glob']={n:guess(n,env) for n in report['before']}
    shutil.copy2(ROOT/'fixtures'/'mime-pilot.xml',pilot)
    command(['update-mime-database',str(data/'mime')],env)
    report['after']={n:guess(n,env) for n in report['before']}
    report['glob_entry']=[s for s in (data/'mime'/'globs2').read_text().splitlines() if '*.نص' in s]
    assert report['after']['ملف.نص']=='text/plain'
    assert report['before']['ملف.نص']!='text/plain', 'baseline already detects suffix; cannot attribute to pilot'
    assert all(report['after'][n]=='text/plain' for n in ('ملف.نص','file.نص','a.قديم.نص'))
    assert all(report['after'][n]==report['before'][n] for n in report['before'] if n not in ('ملف.نص','file.نص','a.قديم.نص')), 'unrelated extension changed'
    # Default-app test is scoped to the disposable profile and does not launch an application.
    editor=Gio.DesktopAppInfo.new('org.xfce.mousepad.desktop')
    if editor:
        command(['gio','mime','text/plain','org.xfce.mousepad.desktop'],env)
        report['default_app']=command(['/usr/bin/python3','-c','from gi.repository import Gio; a=Gio.AppInfo.get_default_for_type("text/plain",False); print(a.get_id() if a else "NONE")'],env)
        assert report['default_app']=='org.xfce.mousepad.desktop'
    else: report['default_app']='NOT_INSTALLED'
    raw='ملف.نص'; changed='وثيقة.نص'; file=files/raw; payload='امتداد: نص تجريبي\n'.encode(); file.write_bytes(payload)
    report['before_bytes']=os.fsencode(file.name).hex()
    report['file_info']=command(['gio','info','-a','standard::content-type,standard::fast-content-type',str(file)],env).splitlines()[-2:]
    target=Gio.File.new_for_path(str(file)).set_display_name(changed,None)
    assert not file.exists() and target.get_basename()==changed and (files/changed).read_bytes()==payload
    report['after_bytes']=os.fsencode(changed).hex();report['stored_name']=changed;report['content_sha256']=hashlib.sha256(payload).hexdigest()
    assert not any(chr(cp) in changed for cp in [0x061c,0x200e,0x200f,*range(0x202a,0x202f),*range(0x2066,0x206a)])
    collision=files/'موجود.نص'; collision.write_bytes(b'do not overwrite')
    try:
        target.set_display_name(collision.name,None)
        raise AssertionError('collision overwritten')
    except Exception as e:
        if isinstance(e,AssertionError):raise
        report['collision_refused']=True
    assert collision.read_bytes()==b'do not overwrite' and (files/changed).read_bytes()==payload
    report['scope']='GIO and shared-mime-info in isolated profile. No GUI double click or GUI rename; no installed production registry.'
    # Remove test mapping and regenerate cache; verify reversibility.
    (packages/'imtidad-test-only.xml').unlink();command(['update-mime-database',str(data/'mime')],env)
    report['after_removal']=guess('ملف.نص',env); assert report['after_removal']==report['before']['ملف.نص']
(out/'mime-storage.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');print(json.dumps(report,ensure_ascii=False,indent=2))
