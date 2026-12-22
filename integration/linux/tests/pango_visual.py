#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Actual Pango font-map shaping and measured positions, not Nautilus UI."""
import pathlib, sys, json
import gi
gi.require_version('Pango','1.0'); gi.require_version('PangoCairo','1.0')
from gi.repository import Pango, PangoCairo
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'nautilus'))
from imtidad_display import display_basename

out=pathlib.Path(sys.argv[1]); out.mkdir(parents=True,exist_ok=True)
font=Pango.FontDescription('Noto Sans Arabic 28')
report=[]
for row, (filename, stem_rtl) in enumerate([('ملف.نص', True),('report.نص',False),('ملف.txt',True),('ملف.نص.exe',True)]):
    for col,direction in enumerate((Pango.Direction.LTR,Pango.Direction.RTL)):
        s=display_basename(filename); context=PangoCairo.FontMap.get_default().create_context(); context.set_base_dir(direction); layout=Pango.Layout.new(context); layout.set_auto_dir(False); layout.set_font_description(font); layout.set_text(s,-1)
        indexes=[i for i,c in enumerate(s) if c not in '\u2068\u2067\u2069']; dot=s.rfind('.')
        def center(i):
            r=layout.index_to_pos(len(s[:i].encode('utf8')))
            return (r.x+r.width/2)/Pango.SCALE
        stem=[center(i) for i in indexes if i<dot]; ext=[center(i) for i in indexes if i>dot]; point=center(dot)
        # All base characters on one side of the final dot; all suffix chars opposite.
        passed=(min(stem)>point>max(ext)) if stem_rtl else (max(stem)<point<min(ext))
        report.append({'filename':filename,'context':'LTR' if col==0 else 'RTL','stem_centers':stem,'dot_center':point,'suffix_centers':ext,'pass':passed})
result={'engine':'Pango '+Pango.version_string(),'font':'Noto Sans Arabic','scope':'offscreen actual glyph positioning; not desktop application screenshot','passed':sum(x['pass'] for x in report),'total':len(report),'cases':report}
(out/'pango-positions.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k!='cases'})); sys.exit(0 if all(x['pass'] for x in report) else 1)
