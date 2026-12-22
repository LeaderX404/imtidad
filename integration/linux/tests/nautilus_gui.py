#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Real desktop acceptance for a fresh Xvfb session; fail if UI not observable."""
import json, os, pathlib, subprocess, sys, time
import pyatspi
ROOT=pathlib.Path(__file__).resolve().parents[1]
files=pathlib.Path(sys.argv[1]);out=pathlib.Path(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
raw='ملف.نص'; new='وثيقة.نص'; content='Imtidad GUI fixture\n';report={}
sys.path.insert(0,str(ROOT/'nautilus'))
from imtidad_display import display_basename

def cmd(*args):return subprocess.check_output(args,text=True).strip()
def wait(fn, desc, timeout=25):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            val=fn()
            if val:return val
        except Exception:pass
        time.sleep(.4)
    raise RuntimeError('timeout: '+desc)
def walk(root,depth=0):
    if depth>30:return
    yield root
    try:
        for child in root:
            if child is not None:yield from walk(child,depth+1)
    except Exception:pass

def names(n):
    result=[]
    try:result.append(n.name)
    except Exception:pass
    try:result.append(n.queryText().getText(0,-1))
    except Exception:pass
    return result

def apps(needle):
    return [a for a in pyatspi.Registry.getDesktop(0) if a and (needle in a.name.lower() or (needle=='nautilus' and a.name.lower()=='files'))]
def locate(app,expected):
    candidates=[]
    for a in apps(app):
        for n in walk(a):
            if expected in names(n):
                try:
                    r=n.queryComponent().getExtents(pyatspi.DESKTOP_COORDS)
                    role=n.getRoleName()
                    if r.width>0 and r.height>0 and r.x>=0 and r.y>=0 and role in ('label','table cell'):
                        # Actual name cell, not its entire table row; label text is left-aligned in this explicit LTR lab.
                        candidates.append((0 if role=='label' else 1, r.x+min(14,r.width//2),r.y+r.height//2,role))
                except Exception:pass
    if candidates:
        _,x,y,role=min(candidates)
        return x,y,role

def snap(filename):subprocess.run(['import','-window','root',str(out/filename)],check=True)

def record_tree():
    with (out/'accessibility.txt').open('w') as f:
        for a in pyatspi.Registry.getDesktop(0):
            for n in walk(a):
                try:f.write(f'{n.getRoleName()} {names(n)!r}\n')
                except Exception:pass

def window(needle):
    try:
        ids=cmd('xdotool','search','--onlyvisible','--name',needle).splitlines()
        return ids[-1] if ids else None
    except subprocess.CalledProcessError:return None

def click(pos,count=1):cmd('xdotool','mousemove',str(pos[0]),str(pos[1]),'click','--repeat',str(count),'--delay','100','1')
try:
    (files/raw).write_text(content)
    # The plugin column must be accessible with the exact inserted controls. Original name remains distinct.
    subprocess.Popen(['nautilus','--new-window',str(files)])
    report['nautilus_window_observed']=bool(wait(lambda:apps('nautilus'),'Nautilus accessibility application',timeout=30))
    col=wait(lambda:locate('nautilus',display_basename(raw)), 'display-only Imtidad column',timeout=35)
    original=wait(lambda:locate('nautilus',raw),'original filename cell')
    report['column_accessible_exact']=True;report['column_role']=col[2];report['native_name_role']=original[2];report['native_click_xy']=original[:2]
    record_tree();snap('nautilus-before.png')
    click(original,2)
    time.sleep(1)
    report['windows_after_double_click']=cmd('xdotool','search','--onlyvisible','--name','.*').splitlines()
    editor=wait(lambda:window('ملف.نص'),'editor window title containing filename')
    wait(lambda:any(content.strip() in t for a in apps('mousepad') for n in walk(a) for t in names(n) if isinstance(t,str)),'Mousepad actual fixture content')
    report['double_click_mousepad_content']=True;snap('mousepad-open.png')
    cmd('xdotool','windowclose',editor)
    original=wait(lambda:locate('nautilus',raw),'native filename after editor close');click(original)
    cmd('xdotool','key','F2');time.sleep(1)
    # Paste the logical name, never the display-marked value.
    subprocess.run(['xclip','-selection','clipboard'],input=new,text=True,check=True)
    cmd('xdotool','key','ctrl+a','ctrl+v');time.sleep(.4);cmd('xdotool','key','Return')
    wait(lambda:(files/new).is_file() and not (files/raw).exists(),'native GUI rename')
    assert (files/new).read_text()==content and os.fsencode(new).hex()=='d988d8abd98ad982d8a92ed986d8b5'
    report['gui_rename_exact']=True;report['stored_bytes']=os.fsencode(new).hex()
    wait(lambda:locate('nautilus',display_basename(new)),'updated Imtidad column')
    snap('nautilus-after.png');record_tree()
    report['status']='PASS'
except Exception as e:
    report['status']='FAIL';report['error']=str(e)
    try:record_tree();snap('failure.png')
    except Exception:pass
finally:
    (out/'nautilus-gui.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');print(report)
sys.exit(0 if report.get('status')=='PASS' else 1)
