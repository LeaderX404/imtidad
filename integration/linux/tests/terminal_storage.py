# SPDX-License-Identifier: Apache-2.0
import json, os, pathlib, pty, subprocess, sys, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]; out=pathlib.Path(sys.argv[1]); out.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory() as t:
    p=pathlib.Path(t); names=['ملف.نص','report.نص','ملف.نص.exe','ملف\u202e.نص','new\nline.نص']
    for n in names:(p/n).write_bytes(b'data')
    before={n:os.fsencode(n).hex() for n in os.listdir(t)}
    args=[sys.executable,str(ROOT/'terminal'/'imtidad-list.py'),t]
    result=subprocess.check_output(args); assert sorted(json.loads(result))==sorted(names);assert all(b<128 for b in result)
    assert subprocess.check_output(args+['--json'])==result
    fd,slave=pty.openpty();proc=subprocess.Popen(args,stdout=slave,stderr=subprocess.PIPE);os.close(slave);chunks=[]
    while True:
        try:
            chunk=os.read(fd,65536)
            if not chunk:break
            chunks.append(chunk)
        except OSError as e:
            if e.errno!=5:raise
            break
    os.close(fd);assert proc.wait()==0
    tty=b''.join(chunks).decode('utf8');assert '\u2068' in tty and '\u202e' not in tty and '\\u{202E}' in tty and '\\u{000A}' in tty
    assert len(tty.splitlines())==len(names);assert before=={n:os.fsencode(n).hex() for n in os.listdir(t)}
    report={'pipe_json_exact':True,'tty_display_isolated':True,'raw_controls_escaped':True,'filesystem_bytes_unchanged':True,'file_count':len(names),'scope':'PTY output only; terminal emulator visual layout NOT measured'}
(out/'terminal.json').write_text(json.dumps(report,indent=2)+'\n');print(report)
