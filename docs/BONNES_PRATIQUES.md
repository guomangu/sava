# Bonnes pratiques pour Sava

Cette note synthétise des documentations primaires consultées pendant la conception. Elle compare des principes et des formats; Sava reste un outil Fedora autonome en Bash et Python standard, sans reprendre de code tiers.

## État déclaratif et répétabilité

- Décrire l’état souhaité plutôt qu’une suite de commandes opaque. Rendre l’application idempotente : une deuxième exécution sur un état déjà restauré ne le modifie pas. C’est le principe retenu par Ansible pour ses tâches idempotentes. [Introduction aux playbooks Ansible](https://docs.ansible.com/projects/ansible/latest/user_guide/playbooks_intro.html)
- Trier récursivement les clés d’objet JSON et sérialiser avec une version de schéma explicite. Préserver l’ordre et les doublons des tableaux de configuration, car certains formats leur donnent une sémantique; trier et dédoublonner à la source uniquement les collections qui représentent des ensembles. Trier les entrées de dotfiles par chemin cible. L’export doit produire les mêmes octets sur une machine inchangée. [RFC 8785 § 3.2.3](https://www.rfc-editor.org/rfc/rfc8785#section-3.2.3) conserve lui aussi l’ordre des tableaux dans sa canonicalisation, et la documentation [VS Code sur les raccourcis clavier](https://code.visualstudio.com/docs/configure/keybindings) précise que les règles sont évaluées du bas vers le haut.
- Borner la taille et la profondeur des documents JSON importés avant tout audit récursif ou effet de bord. RFC 8259 §9 autorise les parseurs à fixer une profondeur maximale; Python signale le dépassement de sa limite de récursion par `RecursionError`. Pour Sava, le manifeste est limité à 16 Mio par défaut et à 128 niveaux (racine incluse), puis refusé avec un diagnostic expurgé avant toute restauration. [RFC 8259 §9](https://www.rfc-editor.org/rfc/rfc8259#section-9), [exceptions Python 3.11](https://docs.python.org/3.11/library/exceptions.html#RecursionError)
- Garder un mode simulation pur. Le mode check d’Ansible n’applique aucun changement; Sava doit de même séparer nettement le calcul du plan et son exécution réelle. [Modes check et diff d’Ansible](https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_checkmode.html)
- Utiliser des substitutions de chemins et de versions pour rendre les réglages indépendants du nom de compte et de la version Fedora source.

## Collecte limitée et secrets

- Partir d’allowlists explicites. Ne pas parcourir le dossier personnel récursivement : les profils de navigateur, données applicatives, historiques, identifiants, caches, dépôts et fichiers personnels restent hors du manifeste.
- Ne pas écrire de valeurs sensibles dans les rapports ou les logs. OWASP recommande d’exclure des journaux les jetons, mots de passe, données personnelles et éléments équivalents, et de nettoyer les événements avant leur émission. [OWASP Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html), [OWASP Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet)
- Assainir chaque champ avant sérialisation, puis auditer le fichier entier avant remplacement atomique. Un faux secret dans les tests doit bloquer l’export; la valeur de test ne doit jamais être affichée.
- N’exporter que des textes de configuration et les identifiants de logiciels. Ne pas copier des poids de modèles, images ou volumes de conteneurs, profils ou fichiers multimédias.

## Application réversible

- Prendre un backup daté de chaque destination existante avant de la remplacer. Conserver les permissions et ne pas suivre de lien symbolique vers un chemin hors du dossier utilisateur.
- Produire le nouveau manifeste dans un staging local au même système de fichiers, l’auditer, puis le publier avec `os.replace`, dont le remplacement POSIX est atomique. [Documentation Python de `os.replace`](https://docs.python.org/3/library/os.html#os.replace)
- Calculer les changements sans afficher de contenu de fichier par défaut. Les contenus de configuration peuvent contenir des valeurs privées; un résumé des chemins et statuts est plus sûr qu’un diff brut. Le diff peut être proposé uniquement en mode dry-run avec masquage.
- Continuer les modules indépendants après un échec et rendre un état distinct `OK`, `PARTIAL`, `SKIPPED` ou `FAILED`, avec une cause expurgée.

## Fedora et GNOME

- Utiliser DNF5 pour distinguer les paquets demandés des dépendances (`repoquery --userinstalled`) et garder en tête que le résultat peut inclure des groupes et des raisons d’installation inconnues. Résoudre les noms sur la version cible plutôt que figer des versions Fedora source. [DNF5 `repoquery`](https://dnf5.readthedocs.io/en/latest/commands/repoquery.8.html), [migration depuis DNF4](https://dnf5.readthedocs.io/en/latest/changes_from_dnf4.7.html)
- Traiter chaque dépôt tiers comme une source de confiance distincte. Préserver la vérification des paquets signés et ne pas importer de dépôt arbitraire ou désactiver GPG. En cas de dépôt inconnu ou de clé nécessitant une confirmation, signaler un état partiel sans demander d’intervention. [Configuration DNF5 et options GPG](https://github.com/rpm-software-management/dnf5/blob/main/doc/dnf5.conf.5.rst)
- Enregistrer séparément la portée `--user` / `--system` des remotes et applications Flatpak; la portée change leur visibilité et leurs effets. Utiliser les commandes Flatpak plutôt que modifier directement sa base de données. [Documentation d’usage Flatpak](https://docs.flatpak.org/en/latest/using-flatpak.html), [référence de commandes Flatpak](https://docs.flatpak.org/en/latest/flatpak-command-reference.html)
- Filtrer l’export `dconf` à des réglages de bureau explicitement autorisés. GNOME expose de nombreux réglages utilisateur via dconf, donc un dump complet sans filtrage peut être trop large. [Guide GNOME dconf](https://help.gnome.org/system-admin-guide/dconf.html)
- Autoriser uniquement les préfixes dconf GNOME dont les valeurs sont des réglages réutilisables : `/org/gnome/desktop/input-sources/` pour les sources et options de clavier XKB/IBus, et `/org/gnome/desktop/wm/keybindings/` pour les raccourcis standard du gestionnaire de fenêtres. GNOME documente les dispositions configurables dans les paramètres Clavier et les réglages associés dans GSettings. [Dispositions clavier GNOME](https://help.gnome.org/gnome-help/keyboard-layouts.html), [parcourir les réglages GSettings](https://help.gnome.org/system-admin-guide/gsettings-browse.html)
- Garder les raccourcis personnalisés de `/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/` hors de la collecte automatique : leurs valeurs peuvent contenir des commandes propres à la machine et exécutées lors de l’activation du raccourci. Tous les chemins autorisés restent filtrés, assainis et audités avant publication; leur import sauvegarde les réglages de la cible avant application.
- Résoudre les extensions GNOME selon la version cible et consigner celles qui ne sont pas compatibles; ne jamais télécharger ni importer une session de navigateur pour les installer.
- Traiter aussi les réponses du service officiel d’extensions comme des données non fiables : borner leur taille, refuser les JSON de plus de 128 conteneurs (racine incluse), puis valider la compatibilité et l’archive avant installation. Une métadonnée invalide ou incompatible omet l’extension et rend GNOME `PARTIAL`; ne pas afficher l’URL, le contenu reçu ni les détails bruts.
- Avant l’installation, faire lire et vérifier tous les membres de l’archive ZIP, y compris les CRC et en-têtes locaux, après les limites structurelles de nombre, taille et ratio mais avant d’accepter ses métadonnées. `ZipFile.testzip()` effectue ce contrôle; toute erreur doit rester générique et ne pas révéler de nom de fichier. [Documentation Python 3.11 de `ZipFile.testzip()`](https://docs.python.org/3.11/library/zipfile.html#zipfile.ZipFile.testzip)
- Refuser une archive d’extension si deux entrées ont le même chemin après normalisation des séparateurs et retrait du slash terminal des répertoires. Cette vérification évite que des membres ambigus soient interprétés différemment par le validateur et l’installateur GNOME. Voir le [comportement incohérent de `ZipFile` avec des entrées dupliquées](https://github.com/python/cpython/issues/117779).

## Exécution sans invite

- Après le lancement, fournir les réponses non interactives propres à chaque gestionnaire (`-y`, `--noninteractive`, stdin fermé) et ne jamais lancer une commande qui attend un secret ou une saisie.
- Pour une action privilégiée, tenter uniquement une élévation non interactive (`sudo -n`). Si elle échoue, consigner le module comme partiel et continuer sans modifier la règle sudo ni attendre une saisie. Cette limite est nécessaire pour respecter l’absence d’interaction.
- Les transferts et téléchargements doivent valider TLS et les signatures disponibles. Ne pas automatiser l’acceptation d’une nouvelle clé de dépôt, d’un compte, d’un CAPTCHA ou d’un avertissement de sécurité.
- Une décision qui exige une identité ou un secret est hors du manifeste et reste volontairement non automatisée.

## Modèles comparés

- Ansible apporte les idées d’idempotence, de mode check et de bilan d’exécution, sans imposer Ansible comme dépendance à Sava. [Playbooks Ansible](https://docs.ansible.com/projects/ansible/latest/user_guide/playbooks_intro.html)
- chezmoi documente les templates pour adapter des fichiers à plusieurs machines et les règles d’exclusion; Sava retient ces idées tout en refusant le stockage de secrets dans le dépôt. [Usage de chezmoi](https://www.chezmoi.io/user-guide/frequently-asked-questions/usage/), [conception de chezmoi](https://www.chezmoi.io/user-guide/frequently-asked-questions/design/)
- Topgrade automatise la mise à jour de plusieurs gestionnaires; Sava ne copie pas ses mécanismes, mais exporte les outils déclarés et laisse leurs versions se résoudre sur la cible. [Dépôt Topgrade](https://github.com/topgrade-rs/topgrade)

## Conséquence pour Sava

Le lancement de `export.sh` ou `import.sh` est la seule action requise par défaut. Sava fait les vérifications, la collecte ou l’application, les backups et le rapport sans questions. Si une permission système, un paquet introuvable, une extension incompatible ou une source non vérifiable empêche une étape, le rapport décrit l’écart sans afficher de secret ni bloquer les autres tâches.
