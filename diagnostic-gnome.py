"""Read-only session checks and one public archive probe. Never run extension code."""
import errno
import sys
import urllib.error
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from scripts.lib import gnome_ext_installer as ego
from scripts.lib.json_safety import parse_json_bytes, read_bounded_regular_file
from scripts.lib.runtime import make_command_runner
from scripts.modules import gnome


def inventory(run):
    data = parse_json_bytes(read_bounded_regular_file(ROOT / "sava-manifest.json"))
    entries = data["modules"]["gnome"]["extensions"]
    wanted = {item["uuid"] for item in entries if gnome._UUID_RE.fullmatch(item["uuid"])}
    base = Path.home() / ".local/share/gnome-shell/extensions"
    present = sum((base / uuid / "metadata.json").is_file() for uuid in wanted)
    print(f"Manifeste {len(wanted)}, dossiers avec métadonnées dans le profil {present}")
    for options, label in [([], "connues"), (["--active"], "actives"), (["--disabled"], "désactivées")]:
        result = run(["gnome-extensions", "list", *options], timeout=10)
        if result.returncode:
            print(f"Inventaire {label} indisponible (code {result.returncode})")
        else:
            print(f"Extensions du manifeste {label} dans Shell : {len(wanted.intersection(result.stdout.splitlines()))}")
    switch = run(["gsettings", "get", "org.gnome.shell", "disable-user-extensions"], timeout=10)
    state = {"false": "autorisées", "true": "bloquées"}.get(switch.stdout.strip(), "état inconnu")
    print("Extensions utilisateur :", state)


def network_detail(error):
    cause = error.__cause__ or error
    if isinstance(cause, urllib.error.HTTPError):
        return f"HTTP {cause.code}"
    if isinstance(cause, urllib.error.URLError):
        cause = cause.reason
    if isinstance(cause, OSError):
        return errno.errorcode.get(cause.errno, type(cause).__name__)
    return type(cause).__name__


def main():
    run = make_command_runner(home=Path.home(), no_sudo=True)
    version = gnome._shell_version({"run_command": run})
    print("Python", sys.version.split()[0], "GNOME Shell", version or "indisponible")
    try:
        inventory(run)
    except (OSError, ValueError, KeyError, TypeError):
        print("Inventaire local indisponible, vérifier le manifeste et la session.")
    if not version:
        return 20
    uuid = "dash-to-dock@micxgx.gmail.com"
    print("Test public Dash to Dock, sans installation")
    stage = "métadonnées"

    def fallback(error):
        print("Transport Python indisponible", stage, network_detail(error), "— essai avec curl")

    try:
        url = f"{ego._API_ROOT}/extension-info/?uuid=dash-to-dock%40micxgx.gmail.com&shell_version={version}"
        info = ego._parse_json_bounded(ego._open_bounded(url, opener=None, on_fallback=fallback, max_bytes=ego._MAX_JSON_BYTES))
        stage = "compatibilité"
        url = ego._extension_download_url(info, uuid, version)
        stage = "téléchargement"
        data = ego._open_bounded(url, opener=None, on_fallback=fallback, max_bytes=ego._MAX_ZIP_BYTES)
        stage = "validation ZIP"
        ego._validate_zip(data, uuid, version)
    except (ValueError, OSError) as exc:
        reason = ego._download_failure(exc, "Réponse officielle refusée")
        print("Échec", stage, reason, network_detail(exc))
        return 20
    print("Archive témoin compatible, téléchargée et validée en mémoire.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
