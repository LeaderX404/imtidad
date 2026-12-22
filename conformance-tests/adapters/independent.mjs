// SPDX-License-Identifier: Apache-2.0
// Independent implementation using ECMAScript Unicode 17 property escapes and NFC.
import fs from 'node:fs';
import readline from 'node:readline';
if(process.versions.unicode!=='17.0') throw new Error('Unicode 17 required');
const map = new Map(fs.readFileSync(process.env.IMTIDAD_TEST_MAP,'utf8').split('\n').filter(x=>x&&!x.startsWith('#')).map(x=>x.split('\t')));
const bad = s => {
  for (const ch of s) {
    if (/\p{Bidi_Control}/u.test(ch)) return 'bidi_control';
    if (ch === '/' || ch === '\\') return 'path_separator';
    if (/[\p{Cc}\p{Cs}\p{Zl}\p{Zp}]/u.test(ch)) return 'forbidden_scalar';
  }
  return null;
};
const A = c => /\p{Script=Arabic}/u.test(c) && /\p{L}/u.test(c)
  && !/\p{Default_Ignorable_Code_Point}/u.test(c) && c.normalize('NFKC') === c;
function validate(raw) {
  const unsafe=bad(raw); if(unsafe)return unsafe;
  const chars=Array.from(raw.normalize('NFC'));
  if(!chars.length)return 'empty_extension';
  if(chars.length>32)return 'length_after_nfc';
  if(!A(chars[0]))return 'first_not_arabic_letter';
  return chars.slice(1).every(c=>A(c)||/^[0-9٠-٩۰-۹_-]$/u.test(c))?'ok':'disallowed_follower';
}
const enc = s => Array.from(s).map(x=>x.codePointAt(0).toString(16)).join(',');
const dec = s => s ? s.split(',').map(x=>String.fromCodePoint(parseInt(x,16))).join(''):'';
function execute(op, raw, ...rest) {
  if(op==='validate'){const v=validate(raw);return ['OK',String(v==='ok'),v];}
  if(op==='mime'){const hit=validate(raw)==='ok'?map.get(raw.normalize('NFC')):undefined;return ['OK',hit===undefined?'~':enc(hit)];}
  const unsafe=bad(raw);if(unsafe)return ['ERR',unsafe];
  if(op==='normalize')return ['OK',enc(raw.normalize('NFC'))];
  if(op==='parse'){
    const i=raw.lastIndexOf('.');
    if(i<=0||i===raw.length-1)return ['OK','no_extension',enc(raw),'','~','~','no_eligible_dot'];
    const name=raw.slice(0,i),ext=raw.slice(i+1),v=validate(ext);
    return ['OK',v==='ok'?'arabic_valid':'outside_profile',enc(name),enc(ext),v==='ok'?enc(ext.normalize('NFC')):'~',String(Array.from(name).length),v];
  }
  if(op==='render'){
    const ext=dec(rest[0]),ctx=rest[1],problem=bad(ext);if(problem)return ['ERR',problem];
    const arabic=validate(ext)==='ok';
    const suffix=ext?'.'+(arabic?'\u2067':'\u2068')+(arabic&&ctx==='LTR'?'\u200f':'')+ext+'\u2069':'';
    return ['OK',enc('\u2068'+raw+suffix+'\u2069')];
  }
  throw new Error('unknown operation');
}
for await(const line of readline.createInterface({input:process.stdin,crlfDelay:Infinity})){
  const [op,raw,...rest]=line.split('\t');console.log(execute(op,dec(raw),...rest).join('\t'));
}
