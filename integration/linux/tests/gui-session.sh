#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run ONLY inside disposable Linux CI Xvfb / dbus session. No global changes.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath "$1"); mkdir -p "$out"
profile=$(mktemp -d); trap 'rm -rf -- "$profile"' EXIT
export HOME="$profile/home" XDG_DATA_HOME="$profile/data" XDG_CONFIG_HOME="$profile/config" XDG_CACHE_HOME="$profile/cache" XDG_STATE_HOME="$profile/state" XDG_RUNTIME_DIR="$profile/runtime"
export LC_ALL=C.UTF-8 GTK_A11Y=always NO_AT_BRIDGE=0 GTK_USE_PORTAL=0 GDK_BACKEND=x11
mkdir -p -m 700 "$HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR" "$profile/files"
mkdir -p "$XDG_DATA_HOME/nautilus-python/extensions" "$XDG_DATA_HOME/mime/packages"
cp "$root/nautilus/"*.py "$XDG_DATA_HOME/nautilus-python/extensions/"
cp "$root/fixtures/mime-pilot.xml" "$XDG_DATA_HOME/mime/packages/imtidad-test-only.xml"
update-mime-database "$XDG_DATA_HOME/mime"
gio mime text/plain org.xfce.mousepad.desktop
gsettings set org.gnome.nautilus.preferences default-folder-viewer 'list-view'
gsettings set org.gnome.nautilus.preferences click-policy 'double'
gsettings set org.gnome.nautilus.list-view default-visible-columns "['name', 'Imtidad::display_name', 'type']"
gsettings set org.gnome.nautilus.list-view default-column-order "['name', 'Imtidad::display_name', 'type']"
openbox > "$out/openbox.log" 2>&1 &
sleep 2
nautilus --version; mousepad --version; gio version
/usr/bin/python3 "$root/tests/nautilus_gui.py" "$profile/files" "$out" 2> "$out/gui-stderr.log"
