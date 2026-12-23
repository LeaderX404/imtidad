#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only listing demo. Terminal visual bidi support is not guaranteed."""
import argparse, json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'nautilus'))
from imtidad_display import display_basename

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('directory', nargs='?', default='.')
p.add_argument('--json', action='store_true', help='emit original basenames as ASCII JSON, no display markers')
a = p.parse_args()
names = sorted(os.listdir(a.directory))
if a.json or not sys.stdout.isatty():
    print(json.dumps(names, ensure_ascii=True))
else:
    for name in names:
        print(display_basename(name))
