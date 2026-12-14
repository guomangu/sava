> **Archive historique — proposition initiale.** Son architecture et ses comportements sont obsolètes. Ne pas utiliser ce document comme documentation active ni comme contrat du projet. Les écarts avec l’implémentation actuelle sont conservés à titre historique.

# Spécification Technique — `fedora-declarative-sync` (Architecture 100 % Native Fedora)

> **Destinataire :** Agent de développement autonome  
> **Objectif :** Concevoir, implémenter et tester un système complet, autonome, déclaratif et 100 % natif Fedora permettant d'exporter (`sauvegarde.sh`) puis de reconstruire automatiquement (`start.sh`) l'intégralité d'un poste de travail **Fedora 44** sur une nouvelle machine **Fedora 44 / Fedora 45+**, avec un nouvel utilisateur et sans jamais exporter ni transférer de comptes, identifiants ou mots de passe.

---

## 1. Le Concept : La Sauvegarde Intégrale Déclarative (Sans Identité ni Secrets)

### 1.1 Philosophie : Sauvegarder « l'ADN de la machine », pas son disque dur
Une sauvegarde classique (clone disque, copie de `/home`, Timeshift) fige des dizaines de gigaoctets de binaires, de caches, de cookies, de profils navigateurs et de chemins liés à un nom d'utilisateur et une version précise de l'OS. Elle est lourde, non portable entre deux versions majeures (Fedora 44 → Fedora 45) et crée des conflits de permissions, de trousseaux de clés et de mots de passe lors d'un changement d'utilisateur.

Le concept de **sauvegarde intégrale déclarative** sépare strictement votre système en deux couches :

| Couche | Contenu | Traitement par `fedora-declarative-sync` |
| :--- | :--- | :--- |
| **1. L'ADN déclaratif du système** *(Logiciels, outils, réglages, ergonomie)* | Paquets DNF, dépôts COPR/RPMFusion, Flatpaks + permissions, réglages GNOME (`dconf`) & extensions, associations de fichiers, dotfiles, outils de développement et tout l'écosystème **Topgrade** (npm, Python, Rust, Go, IDE, conteneurs, shell, modèles Ollama, dépôts Git…). | **Exporté intégralement** sous forme de fichiers texte légers (JSON, INI, TOML), versionnés dans un unique dossier Git, puis **reconstruit automatiquement à la volée** sur la nouvelle machine. |
| **2. L'Identité, les Comptes & les Secrets** *(Vie privée et données locales)* | Nom d'utilisateur, mot de passe système, trousseaux (`keyrings`), clés SSH/GPG, profils Chrome/Firefox/Brave, sessions et données applicatives (`~/.var/app/`), tokens API/npm/GitHub/AWS, historiques sensibles, fichiers personnels (`Documents`, `Images`, etc.). | **Strictement ignoré et bloqué par audit de sécurité.** La nouvelle machine démarre vierge de toute session : vous créez votre nouvel utilisateur et reconnectez manuellement vos comptes (Chrome, Git, SSH, etc.) sans aucun conflit. |

### 1.2 Pourquoi 100 % Natif Fedora (sans Nix / Home Manager) ?
Cette architecture s'inspire de la philosophie déclarative de NixOS tout en restant **100 % native à Fedora** :
- **Alignement total avec Topgrade :** Contrairement à Nix qui cherche à figer des versions dans un store isolé (`/nix/store`), ce système travaille avec les gestionnaires natifs de Fedora et de vos langages. Une fois la nouvelle machine restaurée par `./start.sh`, `topgrade` prend immédiatement le relais pour tout maintenir à jour.
- **Zéro surcharge système :** Aucun démon supplémentaire, aucun conflit SELinux, aucun doublon de paquets, aucune dépendance externe lourde (uniquement **Bash 5+** et **Python 3** issus de la bibliothèque standard, présents nativement sur Fedora 44 et 45+).
- **Migration fluide Fedora 44 → Fedora 45+ :** Chaque composant est réinstallé dans sa version native adaptée au nouvel OS (dépôts résolus via `%fedora`, extensions GNOME téléchargées pour la version exacte de GNOME Shell cible, tolérance aux paquets renommés).

### 1.3 Contraintes Absolues (Invariants Non-Négociables)
1. **Zéro secret / Zéro compte :** Aucun mot de passe, jeton (`token`), clé privée, cookie, trousseau ou profil de navigateur ne doit jamais être lu ni écrit dans le dépôt.
2. **Zéro identifiant codé en dur :** Aucune occurrence du nom d'utilisateur source (`alice`), du `hostname`, d'adresse email Git ou de chemin absolu `/home/alice` ne doit subsister dans les fichiers générés. Tout chemin personnel est abstrait via le jeton `{{HOME}}` et résolu dynamiquement à l'import.
3. **Réversibilité & Sécurité à l'import :** Avant d'écraser un fichier de configuration local sur la machine cible, `start.sh` sauvegarde automatiquement l'original dans `~/.local/state/fedora-declarative-sync/backups/<timestamp>/`.
4. **Idempotence & Déterminisme :** Lancer `./sauvegarde.sh` deux fois de suite sur une machine inchangée doit produire un `git diff` strictement vide (toutes les listes sont triées). Lancer `./start.sh` deux fois de suite sur la cible ne casse ni ne duplique rien.
5. **Résilience inter-versions :** L'indisponibilité d'un paquet DNF ou d'une extension GNOME sur Fedora 45 ne doit jamais interrompre le reste de la restauration ; chaque écart est consigné dans un rapport final clair (`RESTORE_REPORT.md`).

---

## 2. Architecture & Arborescence du Projet

Tout le projet tient dans un unique dossier autonome, prêt à être synchronisé sur un dépôt Git ou copié sur une clé USB :

```text
fedora-declarative-sync/
├── sauvegarde.sh                   # Point d'entrée unique d'EXPORT (exécutable)
├── start.sh                        # Point d'entrée unique d'IMPORT / BOOTSTRAP (exécutable)
├── README.md                       # Guide d'utilisation rapide et exemples
├── .gitignore                      # Ignore logs, fichiers temporaires, RESTORE_REPORT.md
├── config/
│   ├── sync.toml                   # Configuration centrale (modules actifs, exclusions, options)
│   └── sanitize-rules.toml         # Allowlists, denylists et regex de détection de secrets
├── manifests/                      # État déclaratif complet (fichiers texte triés, 1 par écosystème)
│   ├── meta.json                   # Métadonnées neutres (schéma v1, version Fedora source, arch)
│   ├── dnf.json                    # Paquets DNF5 user-installed, COPR, RPMFusion, dépôts tiers
│   ├── flatpak.json                # Remotes + applications Flatpak (user & system)
│   ├── gnome-dconf.ini             # Dump filtré et assaini de /org/gnome/ (natif dconf)
│   ├── gnome-extensions.json       # UUIDs des extensions GNOME utilisateur (activées / désactivées)
│   ├── node.json                   # Paquets globaux npm, pnpm, yarn, bun, deno + prefs .npmrc
│   ├── python.json                 # Outils uv, pipx, plugins poetry
│   ├── rust.json                   # Toolchains/targets/components rustup + crates cargo
│   ├── go.json                     # Modules Go installés dans GOPATH/bin
│   ├── lang-managers.json          # Configurations mise, asdf, sdkman, ruby gem, php composer
│   ├── ide.json                    # Extensions VS Code, VSCodium, Cursor, Windsurf, Zed, Neovim
│   ├── shell.json                  # Shell par défaut, frameworks/plugins Zsh, Fish, Tmux
│   ├── containers.json             # Distrobox (référence distrobox.ini), Toolbx, Quadlets Podman
│   ├── distrobox.ini               # Manifeste déclaratif natif pour `distrobox assemble`
│   ├── ai-cli.json                 # Extensions gh, modèles Ollama (tags), krew, helm, CLI IA
│   ├── extra-pkg-managers.json     # Homebrew (Brewfile), Snap, AM/AppMan
│   ├── git-repos.json              # Dépôts Git suivis par Topgrade (URL propre + chemin relatif)
│   └── system-extras.json          # Services systemd --user activés, associations MIME, polices
├── overrides/
│   └── flatpak/                    # Permissions Flatpak/Flatseal assainies (sans /home/<user>)
├── dotfiles/                       # Fichiers de config autorisés, assainis et templatés ({{HOME}})
│   ├── gitconfig.base              # Préférences Git génériques (SANS [user] ni [credential])
│   ├── topgrade.toml               # Config Topgrade assainie
│   ├── mimeapps.list               # Associations d'applications par défaut
│   ├── starship.toml               # (si présent)
│   ├── npmrc.base                  # (si présent, sans auth tokens)
│   ├── systemd-user/               # Unités systemd --user assainies (*.service, *.timer)
│   └── ...                         # Autres configs déclarées dans config/sync.toml
├── scripts/
│   ├── lib/
│   │   ├── common.sh               # Logging coloré/structuré, gestion d'erreurs, parsing CLI
│   │   ├── platform.sh             # Détection Fedora, %fedora, arch, GUI/DBus, sudo, réseau
│   │   ├── sanitizer.py            # Moteur Python 3 (stdlib) d'assainissement & secret-audit
│   │   ├── dotfiles_engine.py      # Moteur Python 3 (stdlib) d'export/rendu/backup des dotfiles
│   │   └── gnome_ext_installer.py  # Client Python 3 (stdlib) API extensions.gnome.org + gext
│   ├── collectors/                 # 14 collecteurs indépendants (ordre déterministe)
│   │   ├── 01_dnf.sh
│   │   ├── 02_flatpak.sh
│   │   ├── 03_gnome.sh
│   │   ├── 04_dotfiles_and_shell.sh
│   │   ├── 05_node.sh
│   │   ├── 06_python.sh
│   │   ├── 07_rust.sh
│   │   ├── 08_go_and_langs.sh
│   │   ├── 09_ide_and_editors.sh
│   │   ├── 10_containers.sh
│   │   ├── 11_ai_and_cli.sh
│   │   ├── 12_extra_pkg_managers.sh
│   │   ├── 13_git_repos.sh
│   │   └── 14_system_extras.sh
│   └── restorers/                  # 14 restaurateurs miroirs
│       ├── 01_dnf.sh
│       ├── 02_flatpak.sh
│       ├── 03_gnome.sh
│       ├── 04_dotfiles_and_shell.sh
│       ├── 05_node.sh
│       ├── 06_python.sh
│       ├── 07_rust.sh
│       ├── 08_go_and_langs.sh
│       ├── 09_ide_and_editors.sh
│       ├── 10_containers.sh
│       ├── 11_ai_and_cli.sh
│       ├── 12_extra_pkg_managers.sh
│       ├── 13_git_repos.sh
│       └── 14_system_extras.sh
└── tests/
    ├── unit/                       # Tests unitaires Python/Bash (sanitizer, dotfiles_engine, parsers)
    └── e2e/                        # Conteneurs Podman simulant migration Fedora 44 -> Fedora 45
        ├── Containerfile.f44-source
        ├── Containerfile.f45-target
        └── run_e2e.sh
```

---

## 3. Choix Technologiques

- **Orchestration & Modules :** **Bash 5+** en mode strict (`set -euo pipefail`), conforme `shellcheck` (0 erreur, 0 warning) et formaté avec `shfmt`.
- **Traitement structuré, Templating & Sécurité :** **Python 3** (bibliothèque standard uniquement : `json`, `tomllib`, `configparser`, `urllib.request`, `re`, `pathlib`, `shutil`, `hashlib`). Fedora 44 et 45 embarquent Python 3.13+ par défaut : **aucune installation `pip` n'est requise** pour lancer `sauvegarde.sh` ou `start.sh`.
- **Formats déclaratifs :** JSON (trié par clés, indenté sur 2 espaces) pour les listes de paquets, INI natif pour `dconf` et `distrobox.ini`, TOML pour la configuration utilisateur (`config/sync.toml`).

---

## 4. Matrice Complète des 14 Modules (Couverture Intégrale Fedora + Topgrade)

Chaque collecteur s'auto-détecte : si un écosystème n'est pas installé sur la machine source, le collecteur retourne le code `10` (*Skipped*) sans générer d'erreur ni de bruit.

### 4.1 Système Fedora & Dépôts (`01_dnf`)
- **Collecte :**
  - Paquets installés explicitement par l'utilisateur via DNF5 : `dnf repoquery --userinstalled --qf '%{name}\n'`.
  - Filtrage intelligent via une liste d'exclusion système dans `config/sync.toml` (exclut `kernel*`, microcodes/pilotes matériels spécifiques et les méta-paquets de base de l'édition Workstation afin de garder un manifeste propre et portable).
  - Détection automatique des dépôts **COPR** actifs (`auteur/projet` extraits des fichiers `/etc/yum.repos.d/_copr*.repo`).
  - Détection booléenne de **RPMFusion Free** et **RPMFusion Nonfree** (`rpmfusion_free`, `rpmfusion_nonfree`).
  - Détection des dépôts tiers standards (ex. VS Code, Docker, Brave, Terra, Tailscale, 1Password) : enregistre leur identifiant ou fichier `.repo` assaini en remplaçant toute mention explicite de version (`44`) par `$releasever`.
- **Restauration :**
  - Exécutée avec `sudo` (ignorée proprement si `--no-sudo`).
  - Active RPMFusion dynamiquement avec `$(rpm -E %fedora)` (compatible Fedora 44, 45 et suivantes).
  - Active les dépôts COPR (`sudo dnf copr enable -y <repo> || warn`) et les dépôts tiers.
  - Installe les paquets avec `sudo dnf install -y --skip-unavailable <paquets>`. Tout paquet supprimé ou renommé sur Fedora 45 est consigné dans `RESTORE_REPORT.md` sans bloquer l'installation des autres.
  - Assure la présence de `topgrade` (via DNF, Cargo ou binaire GitHub si absent des dépôts) si l'option est active dans `sync.toml`.

### 4.2 Flatpak & Permissions (`02_flatpak`)
- **Collecte :**
  - Liste les remotes actifs (`flatpak remotes --columns=name,url,options` en `--user` et `--system`).
  - Liste les applications installées (`flatpak list --app --columns=application,origin,installation`).
  - Exporte les overrides de permissions (Flatseal / `flatpak override`) depuis `~/.local/share/flatpak/overrides/` (et `/var/lib/flatpak/overrides/` si existants) dans `overrides/flatpak/`, puis les passe au sanitizer pour remplacer `/home/$USER` par `~/` ou des jetons XDG (`xdg-documents`, `xdg-download`, etc.).
  - **Exclu strictement :** `~/.var/app/` (données applicatives, profils Chrome/navigateurs, sessions, mots de passe).
- **Restauration :**
  - Ajoute les remotes manquants (`flatpak remote-add --if-not-exists`).
  - Installe les applications de manière non-interactive (`flatpak install -y --noninteractive <remote> <app_id>`) en respectant le scope `--user` / `--system` (ou en basculant tout en `--user` si `--no-sudo`).
  - Applique les fichiers d'overrides dans `~/.local/share/flatpak/overrides/` (en mode fusion/copie sécurisée avec backup préalable).

### 4.3 Environnement de Bureau GNOME (`03_gnome`)
- **Collecte :**
  - **Extensions :** Liste les UUID exacts via `gnome-extensions list --user --enabled` et `gnome-extensions list --user --disabled` -> `manifests/gnome-extensions.json`.
  - **Réglages `dconf` :** Exporte `dconf dump /org/gnome/` dans `manifests/gnome-dconf.ini` en appliquant un filtrage strict avant sauvegarde :
    - Suppression des sections sensibles ou liées aux comptes : `[online-accounts]`, clés de jetons, historiques (`recent-files`), états temporaires de fenêtres.
    - Remplacement de `/home/$USER` par `{{HOME}}` (ex. raccourcis personnalisés) et suppression des références à des fichiers locaux inexistants dans le dépôt (ex. un fond d'écran stocké dans `~/Images/perso.jpg`, signalé en avertissement).
  - **Associations par défaut :** Copie `~/.config/mimeapps.list` dans `dotfiles/mimeapps.list`.
- **Restauration :**
  - Vérifie la présence d'une session graphique active (`$DBUS_SESSION_BUS_ADDRESS` et `! --no-gui`). Si absent, ignore l'étape proprement et ajoute la commande de rattrapage `./start.sh --only gnome` dans `RESTORE_REPORT.md`.
  - **Extensions compatibles Fedora 44 → 45 :** Utilise `scripts/lib/gnome_ext_installer.py` :
    1. Détecte la version majeure/mineure de `gnome-shell --version` sur la machine cible (ex. GNOME 48/49/50 sur Fedora 45).
    2. Interroge l'API officielle `https://extensions.gnome.org/extension-info/?uuid=<uuid>&shell_version=<version>` (ou utilise `gext` s'il est disponible).
    3. Télécharge l'archive ZIP compatible avec la version cible, l'installe via `gnome-extensions install --force <zip>` et active celles marquées `enabled` via `gnome-extensions enable <uuid>`.
    4. Si une extension n'est pas encore portée sur la nouvelle version de GNOME Shell, l'enregistre en statut `PARTIAL` dans `RESTORE_REPORT.md` sans bloquer les suivantes.
  - **Réglages `dconf` :** Rend `manifests/gnome-dconf.ini` en remplaçant `{{HOME}}` par `$HOME` dans un fichier temporaire, puis charge avec `dconf load /org/gnome/ < <tmpfile>`. (GNOME ignore silencieusement les anciennes clés devenues obsolètes entre deux versions majeures.)

### 4.4 Dotfiles, Shell, Terminal & Topgrade (`04_dotfiles_and_shell`)
- **Collecte :**
  - Enregistre le shell par défaut (`basename "$SHELL"`).
  - **Frameworks & Plugins Shell :**
    - Zsh : détecte Oh My Zsh (plugins/thème), Zinit, Sheldon (`~/.config/sheldon/plugins.toml`), Zap.
    - Fish : exporte `~/.config/fish/fish_plugins` (Fisher) et la config assainie.
    - Tmux : copie `~/.tmux.conf` / `~/.config/tmux/tmux.conf` et détecte TPM (Tmux Plugin Manager).
  - **Outils de productivité :** copie assainie (selon l'allowlist de `config/sync.toml`) de :
    - `~/.config/topgrade.toml` (suppression des `remote_topgrades` ou chemins sensibles)
    - `~/.config/starship.toml`
    - `~/.config/atuin/config.toml` **uniquement** (exclusion absolue de `~/.local/share/atuin/` contenant historique et clé de chiffrement)
    - Configs de terminaux si présentes (`~/.config/ghostty/config`, `~/.config/kitty/kitty.conf`, `~/.config/alacritty/alacritty.toml`, `~/.config/wezterm/`).
  - **Git (assainissement chirurgical) :** Parse `~/.gitconfig` et extrait dans `dotfiles/gitconfig.base` **uniquement** les préférences neutres (alias, `init.defaultBranch`, `pull.rebase`, `core.editor`, `diff`, `merge`, `delta`), en **supprimant impérativement** `[user]`, `[credential]`, `[gpg]` et toute section `[url ...]` contenant un token.
- **Restauration :**
  - Exécute `dotfiles_engine.py --apply` : remplace `{{HOME}}` par `$HOME`, sauvegarde les destinations existantes et déploie les fichiers. L’entrée CLI refuse avant toute écriture un JSON de plus de 16 Mio, de plus de 128 niveaux (racine incluse) ou contenant des clés dupliquées. Son fichier source doit être régulier et sans lien symbolique sur chaque composant du chemin; les refus renvoient le code `2` avec un message générique, sans toucher aux destinations ni créer de backup ou rapport. `--dry-run` calcule le plan sans écrire, et les vérifications utilisent un HOME de fixture temporaire via `--home`.
  - Pour Git : applique `gitconfig.base` (ou l'inclut proprement via `[include] path = ~/.config/git/base.gitconfig` afin de laisser `~/.gitconfig` libre pour `user.name` et `user.email` que l'utilisateur configurera).
  - Réinstalle Oh My Zsh / Fisher / TPM de manière non-interactive et propose/applique `chsh` si le shell cible diffère.

### 4.5 Écosystème Node.js / JS / TS (`05_node`)
- **Collecte :**
  - `npm` : `npm list -g --depth=0 --json` (exclut `npm`, `corepack`). Extrait de `~/.npmrc` uniquement les options non sensibles (`dotfiles/npmrc.base`), en supprimant absolument toute ligne contenant `_authToken`, `_auth`, `_password` ou `//.../:_auth*`.
  - `pnpm` : `pnpm list -g --depth=0 --json`.
  - `yarn` : `yarn global list` (Yarn Classic) / détection Corepack.
  - `bun` : `bun pm ls -g`.
  - `deno` : détection des binaires dans `~/.deno/bin`.
- **Restauration :**
  - Configure proprement `~/.npmrc` avec `prefix=$HOME/.npm-global` (évite tout `sudo npm install -g`) et s'assure que `~/.npm-global/bin` est dans le `PATH` du shell.
  - Réinstalle de manière idempotente les paquets globaux de chaque gestionnaire présent dans `manifests/node.json`.

### 4.6 Écosystème Python (`06_python`)
- **Collecte :**
  - `uv` : `uv tool list` -> outils et dépendances additionnelles (`--with`).
  - `pipx` : `pipx list --json` -> paquets principaux + `injected_packages`.
  - `poetry` : `poetry self show plugins`.
- **Restauration :**
  - Installe `uv` / `pipx` si nécessaire, puis restaure chaque outil (`uv tool install`, `pipx install` + `pipx inject`).

### 4.7 Écosystème Rust (`07_rust`)
- **Collecte :**
  - `rustup` : toolchains (`rustup toolchain list`), toolchain par défaut, targets (`rustup target list --installed`), components (`rustup component list --installed`).
  - `cargo` : `cargo install --list` -> noms de crates racine (en ignorant les sous-lignes de binaires). Détecte `cargo-binstall` et `cargo-update`.
- **Restauration :**
  - Installe `rustup` (mode non-interactif `-y --no-modify-path` si absent) puis restaure toolchains/targets/components.
  - Restaure les crates Cargo : installe `cargo-binstall` en premier s'il est présent afin d'accélérer les installations suivantes via `cargo binstall -y` (avec fallback automatique sur `cargo install`).

### 4.8 Go, Gestionnaires Polyglottes & Autres Langages (`08_go_and_langs`)
- **Collecte :**
  - **Go :** parcourt `$(go env GOPATH)/bin` et exécute `go version -m <binaire>` pour extraire le chemin exact du module (`path`) -> `manifests/go.json`.
  - **`mise` :** copie assainie de `~/.config/mise/config.toml`.
  - **`asdf` :** `asdf plugin list` + `~/.tool-versions`.
  - **`sdkman` :** candidats/versions dans `~/.sdkman/candidates/`.
  - **Ruby (`gem`) :** gems utilisateur (`~/.local/share/gem` ou `~/.gem`).
  - **PHP (`composer`) :** `~/.config/composer/composer.json` (jamais `auth.json`).
- **Restauration :**
  - Restaure `mise install`, plugins/versions `asdf`, `go install <module>@latest`, gems utilisateur et composer global.

### 4.9 Éditeurs & IDE (`09_ide_and_editors`)
- **Collecte :**
  - **VS Code / VSCodium / Cursor / Windsurf / Antigravity :** pour chaque CLI présente (`code`, `codium`, `cursor`, `windsurf`, `antigravity`), exécute `<cli> --list-extensions` et sauvegarde uniquement `settings.json` et `keybindings.json` après assainissement. Exclut totalement `globalStorage`, `workspaceStorage` et toute donnée de compte/sync.
  - **Zed :** copie assainie de `~/.config/zed/settings.json` et `keymap.json`.
  - **Neovim / Vim :** copie `~/.config/nvim/` en excluant `.git/`, caches et répertoires de plugins téléchargés (conserve `lazy-lock.json` si présent).
- **Restauration :**
  - Installe chaque extension (`<cli> --install-extension <ext> || warn`) et déploie les `settings.json`/`keybindings.json`.
  - Si `lazy.nvim` est détecté, lance `nvim --headless "+Lazy! sync" +qa || warn`.

### 4.10 Conteneurs (`10_containers`)
- **Collecte :**
  - **Distrobox :** inspecte les conteneurs existants (`distrobox list --no-color` + `podman inspect`) et génère un fichier déclaratif propre `manifests/distrobox.ini` compatible `distrobox assemble create` (exclut toute variable `Environment` sensible).
  - **Toolbx :** exporte nom + image de base (`toolbox list -c`). Remplace le tag de version Fedora source (ex. `:44`) par `:{{FEDORA_VERSION}}`.
  - **Podman Quadlets utilisateur :** copie `~/.config/containers/systemd/*.container` uniquement après passage au sanitizer (blocage si mot de passe ou secret détecté dans `Environment=`).
- **Restauration :**
  - Exécute `distrobox assemble create --file manifests/distrobox.ini`.
  - Recrée les conteneurs Toolbx avec la version Fedora cible.
  - Déploie les Quadlets validés et recharge `systemctl --user daemon-reload`.

### 4.11 Outils IA & CLI Développeur (`11_ai_and_cli`)
- **Collecte :**
  - **GitHub CLI (`gh`) :** `gh extension list` (exclut strictement `~/.config/gh/hosts.yml`).
  - **Ollama :** `ollama list` -> extrait uniquement les noms/tags de modèles (ex. `qwen2.5-coder:14b`) sans jamais copier les fichiers de poids binaires.
  - **Cloud & Kubernetes CLI :** `kubectl krew list`, `helm plugin list`. Exclut totalement `~/.aws/`, `~/.kube/`, `~/.config/gcloud/`, clés API.
- **Restauration :**
  - Réinstalle extensions `gh`, plugins `krew`/`helm`.
  - Télécharge les modèles Ollama uniquement si `--pull-models` est passé ou `ollama_pull_on_restore = true` dans `config/sync.toml` (pour éviter des dizaines de Go de téléchargement involontaire).

### 4.12 Gestionnaires Complémentaires (`12_extra_pkg_managers`)
- **Collecte :**
  - **Homebrew / Linuxbrew** (si présent) : `brew bundle dump --force --file=manifests/Brewfile`.
  - **Snap** (si présent) : `snap list` (exclut `core*`, `bare`, `snapd`, `gnome-*`).
  - **AM / AppMan** (AppImages gérées par Topgrade) : `am -f` / `appman -f`.
- **Restauration :**
  - Restaure chaque gestionnaire uniquement s'il est activé dans `config/sync.toml` et présent dans les manifestes.

### 4.13 Dépôts Git suivis par Topgrade (`13_git_repos`)
- **Collecte :**
  - Lit `[git] repos` dans `~/.config/topgrade.toml` (et répertoires Git configurés dans `config/sync.toml`).
  - Pour chaque dépôt : enregistre le chemin relatif à `$HOME` (`~/...`), la branche courante et l'URL `origin`.
  - **Assainissement :** supprime toute paire `user:token@` dans les URLs HTTPS et classe les dépôts en `public_https` vs `ssh_private`.
- **Restauration :**
  - Clone automatiquement les dépôts HTTPS accessibles (`git clone --branch <branch> <url> <dest>`).
  - Pour les dépôts SSH privés, génère la liste des commandes `git clone` dans `RESTORE_REPORT.md` à exécuter une fois la nouvelle clé SSH configurée.

### 4.14 Extras Système & Services Utilisateur (`14_system_extras`)
- **Collecte :**
  - **Services `systemd --user` personnalisés :** liste les unités utilisateur activées (`systemctl --user list-unit-files --state=enabled`) qui ne proviennent pas des paquets système, et copie les fichiers `~/.config/systemd/user/*.{service,timer}` assainis dans `dotfiles/systemd-user/`.
  - **Polices personnalisées :** liste les noms de polices utilisateur présentes dans `~/.local/share/fonts/` (ou les copie si `copy_user_fonts = true` dans `config/sync.toml`, désactivé par défaut pour garder le dépôt Git léger).
  - **Firmware (`fwupdmgr`) :** rien n'est exporté (strictement lié au matériel physique de la machine source).
- **Restauration :**
  - Déploie les unités `systemd --user`, exécute `systemctl --user daemon-reload` et réactive les services/timers déclarés.
  - Si `--check-firmware` est passé à `start.sh`, exécute un contrôle informatif `fwupdmgr get-updates || true`.

---

## 5. Sécurité & Moteur d'Assainissement (`scripts/lib/sanitizer.py`)

Ce module est un **verrou de sécurité obligatoire** exécuté automatiquement lors de chaque `./sauvegarde.sh`.

### 5.1 Architecture de défense en 3 niveaux

1. **Niveau 1 — Interdiction absolue de lecture (Denylist de chemins) :**
   Aucun collecteur ni moteur de dotfiles n'a le droit de lire ou copier :
   - Identité & clés : `~/.ssh/`, `~/.gnupg/`, `~/.pki/`, `~/.local/share/keyrings/`, `~/.password-store/`, `~/.local/share/kwalletd/`
   - Navigateurs & profils : `~/.config/google-chrome/`, `~/.config/chromium/`, `~/.config/BraveSoftware/`, `~/.mozilla/`, `~/.config/vivaldi/`, `~/.config/microsoft-edge/`
   - Données applicatives Flatpak : `~/.var/app/`
   - Secrets & tokens CLI : `~/.aws/`, `~/.kube/`, `~/.docker/config.json`, `~/.config/gh/hosts.yml`, `~/.netrc`, `~/.pypirc`, `~/.cargo/credentials*`, `~/.npmrc` (brut), `~/.local/share/atuin/`, `~/.config/composer/auth.json`
   - Motifs de fichiers : `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.kdbx`, `.env`, `.env.*`, `*secret*`, `*token*`, `*credential*`, `*password*`, `*_history`, `.bash_history`, `.zsh_history`.

2. **Niveau 2 — Substitution & Nettoyage structurel :**
   Pour chaque fichier exporté dans `manifests/`, `dotfiles/`, `overrides/` :
   - Remplace `/home/<CURRENT_USER>` par `{{HOME}}` (ou `~/` dans `overrides/flatpak/`).
   - Parse et nettoie structurellement les formats sensibles (`.gitconfig`, `.npmrc`, `gnome-dconf.ini`, `distrobox.ini`) pour supprimer les clés d'identité (`user.name`, `user.email`, `_authToken`, `_auth`, `password`, `apikey`, `api_key`, `secret`, `bearer`, `online-accounts`).

3. **Niveau 3 — Secret Gate Bloquant (`sanitizer.py --audit`) :**
   Exécuté à la fin de `./sauvegarde.sh` sur **100 % des fichiers générés** :
   - Détection par expressions régulières de secrets connus : tokens GitHub (`ghp_`, `gho_`, `github_pat_`), GitLab (`glpat-`), AWS (`AKIA[0-9A-Z]{16}`), OpenAI/Anthropic (`sk-`), clés privées (`-----BEGIN .* PRIVATE KEY-----`), JWT (`eyJ[A-Za-z0-9_-]+\.eyJ...`), tokens npm (`npm_`), identifiants embarqués dans une URL (`://[^/\s:@]+:[^/\s@]+@`).
   - Recherche stricte du nom d'utilisateur source dans les chemins (`/home/<CURRENT_USER>`) : doit retourner **0 occurrence**.
   - Si `gitleaks` est disponible sur la machine, l'invoque en audit complémentaire (`gitleaks detect --no-git --source .`).
   - **Comportement en cas d'alerte :** Échoue avec le code de sortie `2`, affiche le fichier, la ligne et le nom de la règle violée (en masquant la valeur sensible dans les logs), supprime la validation et bloque tout `--git-commit`.

---

## 6. Contrats CLI & Workflows

### 6.1 Interface de `sauvegarde.sh` (Export)
```text
Usage: ./sauvegarde.sh [OPTIONS]

Options:
  --dry-run             Simule la collecte et l'audit sans écrire dans le dépôt
  --only <m1,m2>        Exécute uniquement les collecteurs listés (ex: dnf,flatpak,gnome,node)
  --skip <m1,m2>        Ignore les collecteurs listés
  --git-commit          Crée un commit Git local après succès complet de l'audit sécurité
  --verbose             Active les logs détaillés
  -h, --help            Affiche l'aide
```
**Pipeline d'exécution :**
1. Vérifie les prérequis (`bash`, `python3`, `git`) et charge `config/sync.toml`.
2. Prépare un répertoire de staging temporaire (écriture atomique : les fichiers du dépôt ne sont remplacés qu'en cas de succès).
3. Génère `manifests/meta.json` (version du schéma `1`, version Fedora source via `/etc/os-release`, architecture `uname -m`, sans nom d'utilisateur ni hostname).
4. Exécute les collecteurs `01` à `14` en respectant `--only` / `--skip` et `config/sync.toml`.
5. Trie et normalise tous les manifestes (déterminisme Git).
6. Exécute `sanitizer.py --sanitize` puis `sanitizer.py --audit` (bloquant si code `2`).
7. Remplace les fichiers cibles dans le dépôt, affiche le tableau récapitulatif (modules `OK` / `SKIPPED` / `PARTIAL` / `FAILED` + compteurs d'éléments) et un `git status --short`.

### 6.2 Interface de `start.sh` (Import / Bootstrap)
```text
Usage: ./start.sh [OPTIONS]

Options:
  --dry-run             Affiche le plan complet de restauration sans modifier le système
  --only <m1,m2>        Restaure uniquement les modules listés
  --skip <m1,m2>        Ignore les modules listés
  --no-sudo             Ignore les opérations nécessitant root (DNF, dépôts système)
  --no-gui              Ignore les étapes dépendantes d'une session graphique (GNOME/dconf)
  --pull-models         Télécharge les modèles Ollama déclarés dans manifests/ai-cli.json
  --check-firmware      Lance une vérification informative `fwupdmgr get-updates` en fin de script
  --non-interactive     Aucune invite interactive (mode CI / automatisé)
  --verbose             Active les logs détaillés
  -h, --help            Affiche l'aide
```
**Pipeline d'exécution :**
1. Détecte l'environnement cible (`$USER`, `$HOME`, version Fedora cible, architecture, session GUI, connectivité réseau).
2. Compare `source_fedora_version` (`manifests/meta.json`) et `TARGET_FEDORA_VERSION` : si différents (ex. `44 → 45`), active et affiche clairement le **Mode Migration Inter-Version**.
3. Si `! --no-sudo` et `! --dry-run` et `! --non-interactive`, demande l'élévation `sudo -v` une seule fois en amont (avec maintien en tâche de fond arrêté proprement via `trap`).
4. Exécute les restaurateurs `01` à `14` dans l'ordre :
   - Les substitutions (`{{HOME}}` -> `$HOME`, `{{FEDORA_VERSION}}` -> version cible) sont faites uniquement en mémoire ou dans des fichiers temporaires, **jamais** dans les fichiers suivis par Git.
   - **Isolation des pannes :** Un échec sur un module (`1` ou `20`) est journalisé mais n'interrompt pas les modules indépendants suivants.
5. Génère `RESTORE_REPORT.md` (ignoré par Git) et affiche le bilan final :
   - Tableau d'état par module (`OK`, `PARTIAL`, `SKIPPED`, `FAILED`).
   - Liste détaillée des éléments indisponibles sur la nouvelle version (paquets DNF, extensions GNOME non encore portées).
   - Checklist des actions manuelles volontairement exclues :
     - *« Déconnectez-vous puis reconnectez-vous à votre session GNOME pour charger les extensions. »*
     - *« Configurez votre identité Git (`git config --global user.name` / `user.email`) et générez votre clé SSH. »*
     - *« Connectez vos comptes dans vos navigateurs (Chrome, Firefox…), GitHub CLI (`gh auth login`) et services cloud. »*
     - *« Lancez `topgrade` pour vérifier que tous vos gestionnaires sont à jour. »*

---

## 7. Contrat Technique des Modules & Format de Données

### 7.1 Environnement injecté à chaque collecteur / restaurateur
- `SYNC_ROOT`, `STAGING_DIR`, `MANIFEST_DIR`, `DOTFILES_DIR`, `OVERRIDES_DIR`, `BACKUP_DIR`
- `DRY_RUN` (`0`|`1`), `VERBOSE` (`0`|`1`), `NO_SUDO` (`0`|`1`), `NO_GUI` (`0`|`1`), `PULL_MODELS` (`0`|`1`), `NON_INTERACTIVE` (`0`|`1`)
- `CURRENT_USER`, `CURRENT_HOME`, `TARGET_FEDORA_VERSION`, `SOURCE_FEDORA_VERSION`, `ARCH`

### 7.2 Codes de retour standardisés
| Code | Signification | Comportement de l'orchestrateur |
| :--- | :--- | :--- |
| `0` | **OK** — Succès complet | Passe au module suivant |
| `10` | **SKIPPED** — Outil/écosystème absent ou désactivé | Consigné comme ignoré, non-erreur |
| `20` | **PARTIAL** — Succès partiel (ex. 1 paquet ou 1 extension indisponible) | Enregistre les warnings dans `RESTORE_REPORT.md` et continue |
| `1` | **FAILED** — Erreur d'exécution du module | Enregistre l'erreur et continue sur les modules indépendants |
| `2` | **SECURITY_ABORT** — Fuite de secret ou d'identité détectée (sanitizer) | Arrêt immédiat et bloquant de `sauvegarde.sh` |

### 7.3 Schéma standard des manifestes JSON
```json
{
  "schema_version": 1,
  "module": "node",
  "items": {
    "bun": [],
    "npm": [
      "pnpm",
      "typescript"
    ],
    "pnpm": [],
    "yarn": []
  }
}
```
*Règles de sérialisation :* `sort_keys=True`, `indent=2`, `ensure_ascii=False`, listes dédupliquées et triées lexicographiquement, saut de ligne final (`\n`).

---

## 8. Plan d'Implémentation par Jalons (Roadmap Agent)

L'agent autonome doit développer et valider le projet jalon par jalon :

1. **Jalon 1 — Socle, Configuration & Sécurité**
   - Créer l'arborescence complète, `config/sync.toml`, `config/sanitize-rules.toml`.
   - Implémenter `scripts/lib/common.sh`, `scripts/lib/platform.sh`, `scripts/lib/sanitizer.py`, et `scripts/lib/dotfiles_engine.py`.
   - Écrire et faire passer les tests unitaires couvrant le sanitizer (tokens GitHub/AWS/npm/JWT, URLs avec mot de passe, `.gitconfig`, `.npmrc`, chemins `/home/alice`) et le moteur de dotfiles (backup avant écrasement, rendu `{{HOME}}`).
2. **Jalon 2 — Orchestrateurs & Modules Cœur Fedora**
   - Implémenter `sauvegarde.sh` et `start.sh` (parsing CLI, staging atomique, rapport `RESTORE_REPORT.md`, mode migration inter-version).
   - Implémenter les modules prioritaires : `01_dnf`, `02_flatpak`, `03_gnome` (incluant `scripts/lib/gnome_ext_installer.py`), `04_dotfiles_and_shell`, `05_node`.
3. **Jalon 3 — Couverture Complète Topgrade**
   - Implémenter les modules `06_python`, `07_rust`, `08_go_and_langs`, `09_ide_and_editors`, `10_containers`, `11_ai_and_cli`, `12_extra_pkg_managers`, `13_git_repos`, `14_system_extras`.
4. **Jalon 4 — Qualité, Tests E2E Podman (F44 → F45) & Documentation**
   - Valider 100 % des scripts Bash avec `shellcheck` et `shfmt`.
   - Construire la suite de tests E2E Podman dans `tests/e2e/` (`Containerfile.f44-source`, `Containerfile.f45-target`, `run_e2e.sh`).
   - Rédiger un `README.md` clair expliquant le concept, le flux export/import et la personnalisation de `config/sync.toml`.

---

## 9. Critères d'Acceptation (Definition of Done)

Le projet est validé uniquement lorsque **tous** ces critères passent sans exception :

- [ ] **Zéro dépendance externe :** Fonctionne sur une installation Fedora 44/45 minimale contenant uniquement `bash`, `python3` (stdlib) et `git`.
- [ ] **Qualité statique :** `shellcheck sauvegarde.sh start.sh scripts/**/*.sh` retourne `0` erreur et `0` avertissement ; `python3 -m unittest discover -s tests/unit` passe à 100 %.
- [ ] **Audit de sécurité prouvé :** L'injection volontaire d'un faux token GitHub, d'un `_authToken` dans `.npmrc`, d'une section `[user]` dans `.gitconfig` ou d'un chemin `/home/alice` est soit nettoyée automatiquement, soit bloquée avec code de sortie `2` par `sanitizer.py --audit`.
- [ ] **Idempotence stricte :** Deux exécutions consécutives de `./sauvegarde.sh` produisent des empreintes SHA-256 strictement identiques sur `manifests/`, `dotfiles/` et `overrides/`. Deux exécutions consécutives de `./start.sh` n'échouent pas et ne dupliquent aucune configuration.
- [ ] **Simulation E2E Fedora 44 (`alice`) → Fedora 45 (`bob`) :** `tests/e2e/run_e2e.sh` exécute un export complet depuis `registry.fedoraproject.org/fedora:44` (utilisateur `alice`), vérifie l'absence totale de `alice` et de secrets dans le dépôt exporté, puis exécute `./start.sh --no-gui --non-interactive` dans `registry.fedoraproject.org/fedora:45` (utilisateur `bob`) et vérifie que les paquets DNF, npm, uv/pipx, Cargo, dotfiles templatés (`$HOME` = `/home/bob`), config Topgrade et services utilisateur sont restaurés et fonctionnels.
- [ ] **Résilience inter-versions :** L'ajout volontaire d'un paquet DNF inexistant et d'un UUID d'extension GNOME invalide retourne un code partiel (`20`), n'interrompt pas les autres modules et apparaît clairement dans `RESTORE_REPORT.md`.
- [ ] **Dry-run pur :** `./sauvegarde.sh --dry-run` et `./start.sh --dry-run` n'effectuent aucune modification sur le système ni sur le dépôt Git.
