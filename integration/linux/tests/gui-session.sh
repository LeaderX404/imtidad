#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run ONLY inside disposable Linux CI Xvfb / dbus session. No global changes.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath "$1"); mkdir -p "$out"
if [[ "${IMTIDAD_GUI_ISOLATED:-}" != 1 ]]; then
  profile=$(mktemp -d); trap 'rm -rf -- "$profile"' EXIT
  export IMTIDAD_GUI_ISOLATED=1 IMTIDAD_GUI_PROFILE="$profile"
  export HOME="$profile/home" XDG_DATA_HOME="$profile/home/.local/share" XDG_CONFIG_HOME="$profile/config" XDG_CACHE_HOME="$profile/cache" XDG_STATE_HOME="$profile/state" XDG_RUNTIME_DIR="$profile/runtime"
  export LC_ALL=C.UTF-8 GTK_A11Y=atspi NO_AT_BRIDGE=0 GTK_USE_PORTAL=0 GDK_BACKEND=x11 GSETTINGS_BACKEND=keyfile IMTIDAD_PILOT_TRACE=1 NAUTILUS_PYTHON_DEBUG=misc
  mkdir -p -m 700 "$HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR" "$profile/files"
  dbus-run-session -- xvfb-run -a -s '-screen 0 1280x800x24' bash "$0" "$out"
  exit $?
fi
profile="$IMTIDAD_GUI_PROFILE"
dbus-update-activation-environment DISPLAY XAUTHORITY HOME XDG_DATA_HOME XDG_CONFIG_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR GSETTINGS_BACKEND GTK_A11Y NO_AT_BRIDGE
mkdir -p "$XDG_DATA_HOME/nautilus-python/extensions" "$XDG_DATA_HOME/mime/packages"
cp "$root/nautilus/"*.py "$XDG_DATA_HOME/nautilus-python/extensions/"
cp "$root/fixtures/mime-pilot.xml" "$XDG_DATA_HOME/mime/packages/imtidad-test-only.xml"
update-mime-database "$XDG_DATA_HOME/mime"
gio mime text/plain org.xfce.mousepad.desktop
gsettings set org.gnome.desktop.interface toolkit-accessibility true
gsettings set org.gnome.nautilus.preferences default-folder-viewer 'list-view'
gsettings set org.gnome.nautilus.preferences click-policy 'double'
gsettings set org.gnome.nautilus.list-view default-visible-columns "['name', 'Imtidad::display_name', 'type']"
gsettings set org.gnome.nautilus.list-view default-column-order "['name', 'Imtidad::display_name', 'type']"
openbox > "$out/openbox.log" 2>&1 &
sleep 2
dpkg-query -W nautilus python3-nautilus mousepad libglib2.0-0t64 || true
gsettings get org.gnome.nautilus.list-view default-visible-columns
set +e
/usr/bin/python3 "$root/tests/nautilus_gui.py" "$profile/files" "$out" 2> "$out/gui-stderr.log"

status=$?
# Only a synthetic fixture session is present; emit targeted diagnostics for failure analysis.
grep -E "IMTIDAD_PILOT|Traceback|ImportError|ModuleNotFoundError|TypeError|ERROR|NautilusPython" "$out/gui-stderr.log" | tail -60 || true
if [[ -f "$out/accessibility.txt" ]]; then head -100 "$out/accessibility.txt"; fi
# CI screenshot transport for the synthetic session only (bounded, no user data).
for img in "$out"/nautilus-before.png "$out"/mousepad-open.png "$out"/nautilus-after.png "$out"/failure.png; do
  if [[ -f "$img" ]]; then
    small="$out/$(basename "$img" .png).jpg"
    convert "$img" -resize 960x600 -quality 75 "$small"
    if [[ $(wc -c < "$small") -le 100000 ]]; then
      base64 -w 160 "$small" | sed "s/^/IMTIDAD_SCREEN $(basename "$small") /"
    fi
  fi
done
exit "$status"
