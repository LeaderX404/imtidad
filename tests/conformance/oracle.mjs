// SPDX-License-Identifier: Apache-2.0
// Run: node tests/conformance/oracle.mjs
// The oracle uses the full native Unicode NFC implementation, not the Burhan algorithm.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

assert.equal(process.versions.unicode, '17.0', 'Use a Node build with Unicode 17.0');
const source = readFileSync(new URL('../../reference/imtidad.burhan', import.meta.url), 'utf8');
const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
const letter = c => /\p{Script=Arabic}/u.test(c) && /\p{L}/u.test(c) && !/\p{Default_Ignorable_Code_Point}/u.test(c) && c.normalize('NFKC') === c;
const follower = c => letter(c) || /^[0-9\u0660-\u0669\u06F0-\u06F9_-]$/u.test(c);
const forbidden = c => /[\/\\\p{Bidi_Control}\p{Cc}\p{Cs}\p{Zl}\p{Zp}]/u.test(c);
function oracle(filename) {
  const result = (status, stem, raw_suffix, canonical_suffix, separator_scalar_index, reason) => ({status, stem, raw_suffix, canonical_suffix, separator_scalar_index, reason});
  if ([...filename].some(forbidden)) return result('invalid_input', null, null, null, null, 'forbidden_scalar');
  const dot = filename.lastIndexOf('.');
  if (dot <= 0 || dot === filename.length - 1) return result('no_extension', filename, null, null, null, 'no_eligible_dot');
  const stem = filename.slice(0, dot), raw = filename.slice(dot + 1), normalized = raw.normalize('NFC');
  const chars = [...normalized];
  const valid = chars.length >= 1 && chars.length <= 32 && letter(chars[0]) && chars.slice(1).every(follower);
  return result(valid ? 'arabic_valid' : 'outside_profile', stem, raw, valid ? normalized : null, [...stem].length, valid ? 'profile_match' : 'suffix_outside_profile');
}
assert.equal(vectors.length, 100);
assert.equal(new Set(vectors.map(v => v.id)).size, 100);
for (const v of vectors) assert.deepEqual(oracle(v.filename), v.expected, v.id);

// Audit the embedded tables against every Unicode scalar and canonical decomposition.
const parseTable = name => JSON.parse(source.match(new RegExp(name + ' = (\\[.*\\])'))[1].replaceAll('،', ','));
const ranges = parseTable('حدود');
const pairLine = source.match(/لكل ثلاثية في (\[.*\])/u)[1];
const pairs = JSON.parse(pairLine.replaceAll('،', ','));
const components = new Set();
let count = 0;
for (let cp = 0; cp <= 0x10ffff; cp++) {
  if (cp >= 0xd800 && cp <= 0xdfff) continue;
  const c = String.fromCodePoint(cp), allowed = letter(c);
  assert.equal(ranges.some(([a,b]) => cp >= a && cp <= b), allowed, `A U+${cp.toString(16)}`);
  if (allowed) count++;
  if (follower(c)) for (const x of c.normalize('NFD')) components.add(x);
}
const expectedPairs = [];
for (let cp = 0; cp <= 0x10ffff; cp++) {
  if (cp >= 0xd800 && cp <= 0xdfff) continue;
  const c = String.fromCodePoint(cp), d = [...c.normalize('NFD')];
  if (c !== d.join('') && d.every(x => components.has(x))) {
    assert.equal(d.length, 2, `Unexpected canonical decomposition U+${cp.toString(16)}`);
    assert.ok(letter(c), `Unexpected canonical alias U+${cp.toString(16)}`);
    expectedPairs.push([...d.map(x => x.codePointAt(0)), cp]);
  }
}
assert.deepEqual(pairs, expectedPairs);
assert.equal(count, 276);
assert.equal(pairs.length, 8);
console.log('PASS: 100 independent Unicode 17 vectors; audited 1,112,064 scalar values, 276 letters and 8 composition pairs');
