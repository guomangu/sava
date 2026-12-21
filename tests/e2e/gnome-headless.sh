#!/usr/bin/env bash
# Offline round trip in two isolated GNOME sessions. Never inherit a live bus.
set -euo pipefail
for tool in gnome-shell gnome-extensions dbus-run-session dconf python3; do
    command -v "$tool" >/dev/null || exit 77
done
cd "$(dirname "$0")/../.."
profile=$(mktemp -d /tmp/sava-shell.XXXXXXXX)
cleanup() {
    python3 -I -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$profile"
}
trap cleanup EXIT
for phase in install verify; do
    runtime=$(mktemp -d "$profile/runtime.XXXXXXXX")
    env -i PATH=/usr/bin:/bin HOME="$profile" USER="$(id -un)" LANG=C.UTF-8 \
        XDG_RUNTIME_DIR="$runtime" XDG_CURRENT_DESKTOP=GNOME LIBGL_ALWAYS_SOFTWARE=1 \
        timeout 90 dbus-run-session -- bash -seu -- "$phase" <<'SESSION'
gnome-shell --wayland --headless --virtual-monitor=1024x768 >"$HOME/shell.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for i in {1..60}; do
    gnome-extensions list >/dev/null 2>&1 && break
    kill -0 "$pid"
    sleep .25
done
gnome-extensions list >/dev/null
uuid=sava-test@example.invalid
key=/org/gnome/shell/extensions/sava-test/size
if [[ $1 == install ]]; then
    python3 -B - <<'PY'
import io, json, subprocess, zipfile
from pathlib import Path
from unittest.mock import patch
from scripts.lib import runtime, gnome_ext_installer
from scripts.modules import gnome

uuid = "sava-test@example.invalid"
major = subprocess.check_output(["gnome-shell", "--version"], text=True).split()[-1].split(".")[0]
archive = io.BytesIO()
with zipfile.ZipFile(archive, "w") as bundle:
    bundle.writestr("metadata.json", json.dumps({
        "name": "Sava fixture", "description": "Offline test",
        "uuid": uuid, "shell-version": [major],
    }))
    bundle.writestr("extension.js", "export default class Test { enable() {} disable() {} }")
info = {"uuid": uuid, "shell_version_map": {major: {"pk": 1}}}
payload = {"extensions": [{"uuid": uuid, "enabled": True}],
           "dconf": "[shell/extensions/sava-test]\nsize=42\n"}
context = {"home": Path.home(), "run_command": runtime.make_command_runner(home=Path.home(), no_sudo=True)}
with patch.object(gnome_ext_installer, "_open_bounded",
                  side_effect=[json.dumps(info).encode(), archive.getvalue()]):
    code, detail = gnome.apply(payload, context)
    print(code, detail)
    assert code in (0, 20)
    assert (Path.home() / ".local/share/gnome-shell/extensions" / uuid / "extension.js").is_file()
PY
else
    for i in {1..40}; do
        gnome-extensions list --active | grep -Fxq "$uuid" && break
        sleep .25
    done
    gnome-extensions list --active | grep -Fxq "$uuid"
fi
[[ $(dconf read "$key") == 42 ]]
SESSION
done
echo 'PASS: GNOME extension active after login, dconf setting retained'
