# امتداد — الدم | Independent conformance suite
**IMTIDAD-0001 1.0.0-rc.1 · suite v1 · NOT a certification / ليست شهادة اعتماد**

The specification, not an implementation, defines these outcomes. The original 100 vectors at commit `d551ba415304ff75bbabc0deae06a88f5bd4eae3979cc0bf75832f0e2dd79144` are unchanged in input, classification, raw split, canonical suffix and separator scalar index. Twenty supplemental cases cover scalar length, NFC composition/reordering, three digit sets, dangerous controls, unpaired surrogates, and rejection before splitting. The expected details were authored from §4–7, not collected from the implementation under test. `manifest.json` pins the corpus and test fixture; hashes alone are not signatures. Case JSON uses escapes for all non-ASCII code points so malformed surrogate cases can be represented and transferred without writing an invalid UTF-8 filename.

## Reproduce without the reference implementation

The runner needs Python 3.10+ standard library. The JSON Schema is separately checkable with Draft 2020-12. It does not import any Imtidad implementation, access the network, fetch a key, or run a shell. Adapter programs are explicitly supplied by the operator. Do not run unknown adapters outside a suitable sandbox.

From this directory:
```sh
# ICU 78 / Unicode 17 shared library (set your own installed path)
export IMTIDAD_ICU78=/path/to/libicuuc.so.78
python3 runner.py --name python-clone --json-out python.json -- python3 adapters/clone.py
# Node.js with process.versions.unicode == "17.0"
python3 runner.py --name javascript --json-out javascript.json -- node adapters/independent.mjs
python3 selftest.py
# Rust: actual build requires rustc and ICU 78 libraries
# In an environment with the ICU 78 developer linker library installed:
rustc --edition=2021 adapters/independent.rs -o imtidad-rust-test
python3 runner.py --name rust --json-out rust.json -- ./imtidad-rust-test
```
If ICU is installed in a nonstandard Linux prefix, use `-L native=/prefix/lib` when compiling and `LD_LIBRARY_PATH=/prefix/lib` for execution. If only a versioned shared object exists, provide an unversioned linker symlink in a private build directory, not a system-wide change. All adapters check the backend Unicode version. Python and Rust use the ICU C API; JavaScript uses its native ECMAScript operations backed by its own ICU build. Thus the language logic is independently implemented, but Unicode property/normalization data has a common upstream provider. Full independent UCD normalization certification is not implied.

## Language-neutral adapter contract v1

The harness reads JSON case files but sends only requests, **never the expected answer or ID**. Each phase starts the explicit adapter process with the same environment and one request per line on stdin. Stdout must emit precisely one response line per request in the same order; stderr is for diagnostics. The wire is ASCII tab-separated. String fields are comma-separated lowercase hexadecimal code points, empty string = empty field, null = `~`. For example `نص` = `646,635`. Escaped surrogate tests send the invalid values d800/dfff explicitly; implementations must reject these *before* building native strings. No ID or expected result is passed to the implementation. Requests:

| Request fields | Response fields |
|---|---|
| parse, filename | OK, status, name, ext, canonical_suffix or ~, scalar index or ~, reason; or ERR, reason |
| normalize, suffix | OK, NFC (even if outside Arabic profile); or ERR, reason |
| validate, suffix | OK, true/false, reason |
| render, name, suffix, LTR or RTL | OK, display-only string; or ERR, reason |
| mime, suffix | OK, MIME string or ~ |

For the plain-text display profile from the second battle, use an outer FSI/PDI pair, RLI/PDI for an Arabic suffix, and RLM in the Arabic suffix in LTR. The runner checks both directions: displays preserve raw filename after removing only allowed display controls, isolates balance, no bidi overrides, RLM presence matches expected, and displayed names are rejected if passed back to logical parsing. It verifies exact original storage from independent parse results. This tests **logical/control invariants, not actual visual appearance in every renderer**. Structural HTML/CSS adapters need a separate visual integration profile.

`mime` is isolated **test-only** lookup using the small §7 proposal fixture, injected via `IMTIDAD_TEST_MAP` for the adapter. This TSV is not an unsigned production registry, and must never be used as one. The harness does not claim to validate production registry signature handling or to override the production fail-closed library. Unknown/invalid extensions return null under this fixture. Full signed-registry trust is a separate prior gate and remains open.

Exit codes: 0 all cases, 1 case mismatch, 2 malformed corpus/protocol, adapter crashing or timing out. The suite refuses missing/duplicate cases, changed corpus/fixture hashes, and missing/extra responses. Protocol examples and flags are versioned; no normalization of stored logical input or expected strings is performed by the runner. Negative controls in `selftest.py` verify failure detection. See `report.md` for measured results and blocking debts.
