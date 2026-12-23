# SPDX-License-Identifier: Apache-2.0
"""Display-only pilot for IMTIDAD-0001 §6. Never use the result as a path."""
import unicodedata

FSI, RLI, PDI = '\u2068', '\u2067', '\u2069'

def visible_literal(raw: str) -> str:
    # Show original controls, including all user-supplied isolate/override chars.
    # Literal backslashes are escaped too, making the notation unambiguous.
    return ''.join(f'\\u{{{ord(c):04X}}}' if c == '\\' or unicodedata.category(c) in {'Cc', 'Cf', 'Cs', 'Zl', 'Zp'} else c for c in raw)

def display_basename(raw: str) -> str:
    if not raw or '/' in raw or '\x00' in raw:
        raise ValueError('expected a nonempty basename')
    stem, dot, suffix = raw.rpartition('.')
    if not dot or not stem or not suffix:
        return FSI + visible_literal(raw) + PDI
    # This is the deliberately limited .نص pilot, not an unsigned MIME registry.
    # All other suffixes remain visible using a direction chosen by UAX #9.
    suffix_isolate = RLI if suffix == 'نص' else FSI
    return FSI + visible_literal(stem) + dot + suffix_isolate + visible_literal(suffix) + PDI + PDI
