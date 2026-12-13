# Roadmap Autonome — sava

_Dernière mise à jour : 2026-12-13T21:13:36+01:00_

- [x] **Jalon 1 — Socle, configuration et sécurité** (`DONE` — 2026-12-13T21:13:05+01:00)
  - Socle intégré : configuration des 14 modules, règles fail-closed, assainisseur de manifestes et moteur de dotfiles avec allowlist, no-follow, backup privé et écriture atomique. Identités source traitées en mémoire vers des jetons, findings expurgés. Validation : 25/25 tests unitaires, bash -n et git diff --check passés; main et 4 worktrees propres. Aucun HOME privé lu ni export réel lancé. ShellCheck absent; élévation sudo indisponible dans cet environnement.
- [ ] **Jalon 2 — Orchestrateurs et modules cœur Fedora** (`IN_PROGRESS` — 2026-12-13T21:13:36+01:00)
  - Créer install.sh, export.sh et import.sh autonomes; les deux points d’entrée lancent install.sh en premier et n’ouvrent aucune invite. Produire/auditer un sava-manifest.json unique, avec staging atomique et rapport d’import. Implémenter DNF5 compatible F44/F45 (découverte de dépôts via DNF5, pas de chemin fixe), Flatpak, GNOME/dconf/extensions, dotfiles/shell et Node; les droits système indisponibles restent PARTIAL/SKIPPED et les autres modules continuent.
- [ ] **Jalon 3 — Couverture complète Topgrade** (`PENDING` — 2026-12-13T20:27:59+01:00)
  - À traiter après intégration du jalon précédent.
- [ ] **Jalon 4 — Qualité, tests E2E F44→F45 et documentation** (`PENDING` — 2026-12-13T20:27:59+01:00)
  - À traiter après intégration du jalon précédent.
