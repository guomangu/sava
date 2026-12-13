# Roadmap Autonome — sava

_Dernière mise à jour : 2026-12-13T22:31:34+01:00_

- [x] **Jalon 1 — Socle, configuration et sécurité** (`DONE` — 2026-12-13T21:13:05+01:00)
  - Socle intégré : configuration des 14 modules, règles fail-closed, assainisseur de manifestes et moteur de dotfiles avec allowlist, no-follow, backup privé et écriture atomique. Identités source traitées en mémoire vers des jetons, findings expurgés. Validation : 25/25 tests unitaires, bash -n et git diff --check passés; main et 4 worktrees propres. Aucun HOME privé lu ni export réel lancé. ShellCheck absent; élévation sudo indisponible dans cet environnement.
- [x] **Jalon 2 — Orchestrateurs et modules cœur Fedora** (`DONE` — 2026-12-13T22:25:03+01:00)
  - J2 fusionné sur main. install.sh, export.sh et import.sh intégrés; wrappers export/import install-first. Un unique sava-manifest.json est publié après staging/audit atomique; import dry-run et rapport module par module. Modules DNF5/Flatpak/GNOME/dconf/extensions/dotfiles/shell/Node intégrés. DNF5 n'utilise que dépôts Fedora effectifs validés avec clés GPG locales; F44/F45 couverts. install.sh utilise préflight fail-closed, DNF5 scoped, sudo -n uniquement; runtime enfants au cwd / et env allowlisté/assaini. Validation : 67/67 tests unitaires, bash -n des scripts, AST 15 fichiers, git diff --check PASS; main et 4 worktrees propres. Aucun export/import réel ni lecture de configuration HOME personnelle. ShellCheck absent; BrowserOS non applicable (CLI).
- [ ] **Jalon 3 — Couverture complète Topgrade** (`IN_PROGRESS` — 2026-12-13T22:31:34+01:00)
  - Neuf modules Topgrade avec modules indépendants et erreurs isolées. Portabilité source Ultramarine 44 -> cible Ultramarine/Fedora 45 : détecter dérivé Fedora et version via os-release sans supposer ID=Fedora; commande manquante, échec ou format changé -> SKIPPED/PARTIAL générique, poursuite des autres modules. Fixtures F44→F45 couvrent DNF/repos, dconf/extensions, toolchains/settings et dry-run. Publier export audité même avec PARTIAL; finaliser sans FAILED ni secret. Aucun export/import réel ni accès au HOME.
- [ ] **Jalon 4 — Qualité, tests E2E F44→F45 et documentation** (`PENDING` — 2026-12-13T20:27:59+01:00)
  - À traiter après intégration du jalon précédent.
