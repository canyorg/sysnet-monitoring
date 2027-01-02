#!/usr/bin/env bash
# Installs SysNet Monitoring for the current user. Remove it with: ./install.sh --uninstall
set -euo pipefail
if [[ $EUID == 0 ]]; then
  echo "Please run this as your normal user, without sudo. It asks for the password when it needs it." >&2
  [[ "${SYSNET_ALLOW_ROOT:-}" == 1 ]] || exit 1
fi
cd "$(dirname "$0")"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
app="$data/sysnet"; bin="$HOME/.local/bin/sysnet"
desktop="$data/applications/sysnet.desktop"
icon="$data/icons/hicolor/256x256/apps/sysnet.png"

if [[ "${1:-}" == "--uninstall" ]]; then
  if [[ -e /usr/local/libexec/sysnet-block ]]; then
    echo "Removing the root part of SysNet: blocks, kill switch, full view (needs your password)."
    sudo /usr/bin/python3 -I /usr/local/libexec/sysnet-block reset || sudo /usr/bin/python3 -I /usr/local/libexec/sysnet-block clear
  fi
  rm -rf "$app" "$app.old"
  rm -f "$bin" "$desktop" "$icon" "${XDG_CONFIG_HOME:-$HOME/.config}/autostart/sysnet.desktop"
  echo "SysNet Monitoring removed."
  exit 0
fi

# Qt needs these libraries for its X11/XWayland window.
missing=0
for lib in cursor.so.0 icccm.so.4 image.so.0 keysyms.so.1 render-util.so.0 shape.so.0 xkb.so.1; do
  ldconfig -p 2>/dev/null | grep "libxcb-$lib" >/dev/null || missing=1
done
ldconfig -p 2>/dev/null | grep libxkbcommon-x11.so.0 >/dev/null || missing=1
if command -v apt-get >/dev/null && ! python3 -c "import ensurepip" 2>/dev/null; then missing=1; fi
if [[ $missing == 1 ]]; then
  if command -v dnf >/dev/null; then
    sudo dnf install -y xcb-util-cursor xcb-util-wm xcb-util-image xcb-util-keysyms \
      xcb-util-renderutil libxkbcommon-x11
  elif command -v apt-get >/dev/null; then
    sudo apt-get install -y python3-venv libxcb-cursor0 libxcb-icccm4 libxcb-image0 \
      libxcb-keysyms1 libxcb-render-util0 libxcb-shape0 libxcb-xkb1 libxkbcommon-x11-0
  else
    echo "Please install the xcb-util libraries (cursor, wm, image, keysyms, renderutil)." >&2
  fi
fi

# Close a running copy, otherwise the new one cannot start.
pkill -u "$(id -u)" -f "$app/bin/" 2>/dev/null || true
# The old version stays until the new one has started once.
rm -rf "$app.old"
if [[ -d "$app" ]]; then mv "$app" "$app.old"; fi
undo() {
  if [[ -d "$app.old" ]]; then rm -rf "$app"; mv "$app.old" "$app"; echo "Nothing was changed, the old version is still there." >&2; fi
}
trap undo ERR
python3 -m venv --clear "$app"
# Exactly the files this version was tested with: pip compares the checksum of each one and stops if it differs.
rm -rf build ./*.egg-info                 # left over from another version
if "$app/bin/python" -c 'import sys; sys.exit(not (3, 10) <= sys.version_info < (3, 15))'; then
  "$app/bin/pip" install --quiet --disable-pip-version-check --require-hashes --only-binary :all: -r requirements.lock
  "$app/bin/pip" install --quiet --disable-pip-version-check --no-deps --no-build-isolation .
else
  echo "This Python is newer than the tested versions, so the libraries are not compared with known checksums." >&2
  "$app/bin/pip" install --quiet --disable-pip-version-check .
fi
rm -rf build ./*.egg-info
mkdir -p "$(dirname "$bin")" "$(dirname "$desktop")" "$(dirname "$icon")"
ln -sf "$app/bin/sysnet" "$bin"
cp sysnet/icon.png "$icon"
# A cache left by another program would hide the new icon until its folder counts as changed.
touch "$data/icons/hicolor"
if command -v gtk-update-icon-cache >/dev/null && [[ -e "$data/icons/hicolor/icon-theme.cache" ]]; then
  gtk-update-icon-cache -q -f -t "$data/icons/hicolor" || true
fi
cat > "$desktop" <<EOF
[Desktop Entry]
Type=Application
Name=SysNet Monitoring
Comment=Public IP, ISP, DNS and live traffic
Exec="$app/bin/sysnet"
Icon=$icon
StartupWMClass=sysnet
Terminal=false
Categories=Network;Monitor;
EOF
if ! QT_QPA_PLATFORM=offscreen "$app/bin/sysnet" --smoke-test >/dev/null; then
  echo "SysNet was installed but does not start. Please report the error above:" >&2
  echo "https://github.com/canyorg/sysnet-monitoring/issues" >&2
  undo
  exit 1
fi
trap - ERR
if command -v update-desktop-database >/dev/null; then update-desktop-database -q "$(dirname "$desktop")" || true; fi
rm -rf "$app.old"
echo "Done. Open SysNet Monitoring from the app menu, or run: $bin"
