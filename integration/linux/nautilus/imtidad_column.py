# SPDX-License-Identifier: Apache-2.0
"""Opt-in Nautilus list column; no write operations, no MIME lookup."""
import os, pathlib, sys
from gi.repository import GObject, Nautilus
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from imtidad_display import display_basename

def trace(message):
    if os.environ.get("IMTIDAD_PILOT_TRACE") == "1":
        print("IMTIDAD_PILOT: " + message, file=sys.stderr, flush=True)

ATTRIBUTE = 'imtidad_display_name'
COLUMN = 'Imtidad::display_name'

class ImtidadColumn(GObject.GObject, Nautilus.ColumnProvider, Nautilus.InfoProvider):
    def get_columns(self):
        trace("column provider requested")
        return [Nautilus.Column(name=COLUMN, attribute=ATTRIBUTE,
                                label='امتداد | Imtidad',
                                description='Isolated display of the logical basename; not a path')]

    def update_file_info(self, file):
        if file.get_uri_scheme() != 'file' or file.is_gone() or file.is_directory():
            return
        try:
            raw = file.get_location().get_basename()
            if not isinstance(raw, str):
                return
            display = display_basename(raw)
        except (ValueError, UnicodeError):
            display = '[invalid basename]'
        file.add_string_attribute(ATTRIBUTE, display)
        trace("display attribute set")
