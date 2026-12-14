# Sava — export et import déclaratifs d’un poste Fedora

## Objectif

Sava est un dossier autonome à copier ou synchroniser entre ordinateurs Fedora. Il exporte la configuration système et utilisateur utile sous la forme d’un fichier déclaratif portable, puis réapplique ce même fichier sur une autre machine. Le dossier contient les scripts, les règles de collecte et d’assainissement, les tests et la documentation nécessaires; l’exécution ne dépend pas du dépôt portable qui a servi à son développement.

L’artefact de transfert est un seul fichier JSON, `sava-manifest.json`, avec un schéma versionné et une représentation déterministe. Le sérialiseur trie récursivement les propriétés des objets, mais préserve l’ordre et les répétitions des éléments de tableau : dans certains formats de configuration, notamment les raccourcis clavier VS Code, l’ordre change le résultat. Les collecteurs trient et dédoublonnent à la source les véritables collections sans ordre (paquets, identifiants et extensions, par exemple); les entrées `dotfiles` du manifeste sont triées par chemin cible. Ces règles permettent des octets reproductibles sans réordonner les tableaux de configuration. Elles suivent le principe de [RFC 8785 § 3.2.3](https://www.rfc-editor.org/rfc/rfc8785#section-3.2.3), qui conserve l’ordre des éléments de tableau; Sava ne prétend pas implémenter l’intégralité de ce format de canonicalisation. Le manifeste décrit les logiciels et réglages exportables et contient les textes de configuration autorisés. Il ne contient pas les scripts du projet ni de copies de données personnelles.

## Entrées de commande

- `export.sh` lance `install.sh` en premier, puis collecte les logiciels et réglages autorisés et écrit atomiquement `sava-manifest.json` dans le dossier autonome.
- `import.sh` lance `install.sh` en premier, valide le manifeste, puis applique sa configuration sur la machine cible.
- `install.sh` est idempotent et Fedora-native. Python 3.11+ est le seul prérequis système qu’il peut installer : si `python3` est absent lors d’une opération réelle, il tente le paquet `python3` via DNF5/`dnf`, sans interaction. Avant la transaction, il valide la liste JSON des dépôts activés et ne transmet à `--repo` que le sous-ensemble exact disponible parmi `fedora` et `updates`; une liste invalide ou sans ID officiel entraîne un échec fermé. Aucun autre ID de dépôt ne peut être retenu. Sava ne crée pas de dépôt et ne modifie aucun réglage GPG ou d’import de clés. `--assumeyes` répond oui aux questions DNF de l’opération sur les dépôts retenus; le sort d’une clé demandant confirmation dépend de la configuration et du comportement DNF, sans garantie de refus par Sava. La commande exige root ou `sudo -n`; si DNF, les dépôts ou ce privilège manquent, l’opération échoue sans demander de mot de passe. Lorsque `--no-sudo` est fourni et que Python manque, le bootstrap est désactivé même si le processus s’exécute sous root; aucun DNF ni `sudo` n’est lancé et l’opération échoue avec un diagnostic générique. Un `--dry-run` ne lance jamais DNF et échoue sans effet si Python manque. Une version Python présente mais trop ancienne est refusée sans mise à niveau automatique. Sava n’a aucune dépendance Python externe. Les modules d’écosystèmes absents restent facultatifs et signalent leur état; l’installation ne doit pas télécharger les modèles Ollama ni les applications déclarées dans le manifeste.
- Après le lancement d’un script, les opérations s’exécutent sans invite ni validation interactive. Les commandes de gestionnaires utilisent leurs options non interactives. Une action système qui nécessite des droits indisponibles est consignée comme partielle et les modules indépendants continuent; Sava ne demande pas de mot de passe.
- Les deux points d’entrée transmettent leurs options à l’opération correspondante. Un mode dry-run ne modifie ni le système, ni le manifeste, ni le dépôt, y compris pendant le contrôle des prérequis.

## Portabilité et sécurité

- Cible principale : Fedora 44 et Fedora 45+, y compris une migration d’une version à l’autre. Le poste de développement observé est Ultramarine Linux 44, édition GNOME, architecture x86_64.
- Collecter largement les gestionnaires de paquets, applications, extensions, réglages GNOME, associations MIME, dotfiles explicitement autorisés, outils de développement et réglages système utilisateur lorsque les commandes concernées sont présentes.
- N’exporter ni données applicatives ni contenus personnels : vidéos, musique, photos, documents, caches, profils de navigateur, historique, modèles Ollama, images/volumes de conteneurs et dépôts Git eux-mêmes.
- Ne jamais exporter ou déployer comptes, identités utilisateur, mots de passe, cookies, trousseaux, clés privées, jetons, secrets ou chemins propres à la machine source. Les chemins personnels sont représentés par des jetons portables.
- Passer chaque valeur textuelle exportée par l’assainisseur puis auditer le fichier déclaratif complet avant de le remplacer. Une alerte de secret ou d’identité bloque l’export.
- Avant toute écriture sur la cible, préserver la configuration existante sous `~/.local/state/sava/backups/<timestamp>/`. Importer de façon idempotente et continuer après les éléments incompatibles, avec un rapport des écarts.
- Pour restaurer les dotfiles, parcourir les répertoires à partir d’un descripteur du HOME; utiliser `dir_fd` et `O_NOFOLLOW` pour la cible, le backup et le remplacement atomique. Si les capacités POSIX requises manquent, échouer fermé sans opération de repli par chemins absolus. Un échange d’un composant contre un lien après ouverture du répertoire ne redirige pas les opérations fd-relatives; cela ne rend pas toute l’arborescence transactionnelle et ne couvre pas tous les renames/déplacements concurrents. [Python 3.11 `os`](https://docs.python.org/3.11/library/os.html)

## Référence détaillée

`sp_cification_technique_fedora_declarative_sync_100_natif.md` définit la couverture fonctionnelle des 14 familles (DNF, Flatpak, GNOME, dotfiles, langages, IDE, conteneurs, outils CLI et extras). Les décisions de ce cahier des charges prévalent en cas de divergence : les points d’entrée s’appellent `export.sh` et `import.sh`, tous deux démarrent par `install.sh`, et l’état portable final est regroupé dans `sava-manifest.json`.

Les choix de conception doivent suivre la recherche documentée dans `docs/BONNES_PRATIQUES.md` : collecte en allowlist, état reproductible, contrôles non interactifs, audit avant écriture, sauvegarde avant remplacement et journalisation sans valeur sensible.

## Validation

- L’export sur une source inchangée est déterministe, préserve l’ordre des tableaux de configuration et ne lit pas les chemins interdits.
- Les tests prouvent la détection et le blocage des secrets, l’abstraction des chemins, l’écriture atomique, le backup avant import, le rendu des jetons, la tolérance aux éléments indisponibles et la pureté du dry-run.
- L’import sur une cible de test n’écrase aucune configuration sans backup.
- La suite E2E vise Fedora 44 source vers Fedora 45 cible lorsque Podman est disponible; l’absence de Podman est indiquée clairement et ne fait pas passer le test pour exécuté.
