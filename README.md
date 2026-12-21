# Sava

Sava exporte la configuration portable d’un poste Fedora ou dérivé de Fedora
dans un seul fichier déclaratif, `sava-manifest.json`, puis réapplique ce même
fichier sur un autre ordinateur. Le dossier du projet est autonome : scripts,
configuration, règles de sécurité et manifeste voyagent ensemble.

Sava sauvegarde des identifiants de paquets et d’outils, des réglages autorisés
et quelques déclarations système utilisateur. Il ne copie pas les vidéos,
musiques, photos, documents, données applicatives, profils de navigateur,
contenus de dépôts, images ou volumes de conteneurs, modèles Ollama, comptes,
identifiants ou secrets.

## Utilisation

Sur l’ordinateur source, lancez une simulation puis créez le manifeste :

```bash
./export.sh --dry-run
./export.sh
```

Transférez le dossier autonome vers l’autre ordinateur. Sur la cible, vérifiez
le plan avant de l’appliquer :

```bash
./import.sh --dry-run
./import.sh
```

Les deux scripts démarrent par `install.sh`, transmettent leurs options et
n’affichent aucune invite interactive. Chaque opération privilégiée utilise
uniquement `sudo -n`; si l’élévation est indisponible, l’opération est ignorée
ou signalée comme `SKIPPED`/`PARTIAL`, et les autres modules continuent.

Les options `--only MODULES`, `--skip MODULES`, `--no-sudo`, `--no-gui` et
`--verbose` sont disponibles pour les deux opérations. `--only` et `--skip`
acceptent des noms séparés par des virgules. `import.sh --manifest CHEMIN`
choisit le fichier à lire; pour l’export, `--manifest` doit désigner
`sava-manifest.json` dans le dossier du projet. `import.sh --check-firmware`
ajoute un contrôle informatif. Consultez `./export.sh --help` et
`./import.sh --help` pour les options complètes.

Python 3.11 ou plus récent et Bash 5 sont requis; Sava n’a pas de dépendance
Python externe. Si `python3` est absent pendant une opération réelle,
`install.sh` tente d’installer uniquement le paquet Fedora `python3` avec
`dnf5` ou `dnf` et confirmation automatique, via le sous-ensemble actif des
dépôts Fedora officiels `fedora` et `updates`. D’abord, `install.sh` exige une
liste JSON valide des dépôts activés; la transaction ne reçoit ensuite que les
IDs exacts trouvés dans cette liste, par `--repo=<sous-ensemble>`. Si la liste
est invalide ou ne contient aucun de ces dépôts, l’opération échoue sans
recours à un dépôt tiers. L’accès privilégié utilise root ou le binaire
système Fedora `/usr/bin/sudo -n`. Le bootstrap ne recherche pas `sudo` dans le
`PATH` de l’appelant; si `/usr/bin/sudo` manque ou n’est pas exécutable, il
échoue avec un diagnostic générique sans lancer DNF. Les commandes DNF et
`timeout` restent appelées par leurs chemins système fixes (`/usr/bin/dnf5`,
`/usr/bin/dnf`, `/usr/bin/timeout`). Sava ne demande jamais de mot de passe.
Si `--no-sudo` est fourni,
le bootstrap est désactivé quand Python manque, même si Sava s’exécute sous
root : aucun DNF ni `sudo` n’est lancé et l’opération échoue avec un diagnostic
générique. Sava ne modifie aucun réglage GPG ou d’import de clés. `--assumeyes`
répond oui aux questions DNF de l’opération sur le seul sous-ensemble actif
`fedora`/`updates`. Le sort d’une clé dépend des réglages et du comportement
DNF; Sava ne garantit pas le refus d’une clé qui demanderait confirmation. Si
DNF échoue, l’opération s’arrête avec un diagnostic générique. La sortie brute
de DNF n’est pas affichée. Chacune des deux commandes DNF de bootstrap est
bornée par `/usr/bin/timeout` de GNU coreutils : 600 secondes pour l’inventaire
des dépôts, puis jusqu’à 600 secondes pour l’installation de Python. Après
SIGTERM, un processus encore actif reçoit SIGKILL après 30 secondes. Si les
deux appels atteignent leur échéance, cela représente jusqu’à 21 minutes,
grâces comprises. Un processus bloqué dans un état noyau non interruptible
(`D`) peut survivre à ces signaux et dépasser ce délai. L’opération échoue de
façon générique si `timeout` est absent ou si une commande dépasse son délai.
Une interruption de DNF ne garantit pas le rollback des changements système
déjà effectués. L’[issue amont DNF5 #2967](https://github.com/rpm-software-management/dnf5/issues/2967)
rapporte un processus en état `D`; son auteur l’associe à une attente du verrou
RPM, mais les mainteneurs questionnent si un verrou était effectivement tenu.
Le signalement ne permet pas de généraliser ce comportement à DNF; l’état `D`
reste le risque pertinent pour les signaux de terminaison. Fedora 44 et 45 fournissent cet
utilitaire standard par coreutils ([GNU `timeout`](https://www.gnu.org/software/coreutils/manual/html_node/timeout-invocation.html),
[paquets Fedora coreutils](https://packages.fedoraproject.org/pkgs/coreutils/coreutils-single/)).

Les processus Python lancés directement par Sava utilisent un démarrage isolé.
`install.sh` vérifie la version avec `python3 -I -S -c`; `export.sh` et
`import.sh` lancent l’orchestrateur avec `python3 -I -S -B`. `-I` ignore les
variables `PYTHON*`, le chemin du script et le site utilisateur; `-S` empêche
l’initialisation automatique de `site` et des hooks `sitecustomize` et
`usercustomize`. `-B` évite l’écriture de bytecode, puisque le réglage
`PYTHONDONTWRITEBYTECODE` est lui-même ignoré par `-I`. Ces options ne
suppriment pas les autres variables du processus : les adresses de session
`DISPLAY`, `WAYLAND_DISPLAY` et `DBUS_SESSION_BUS_ADDRESS` restent transmises.
Comme `-I` retire le répertoire du script de `sys.path`, l’orchestrateur ajoute
explicitement le chemin du projet pour importer les modules portables de Sava.
Cette politique concerne les interpréteurs démarrés par Sava, pas ceux lancés
par les gestionnaires de paquets pour leurs propres tâches. Références :
[options d’interpréteur Python 3.11](https://docs.python.org/3.11/using/cmdline.html)
et [module `site` Python 3.11](https://docs.python.org/3.11/library/site.html).

`--dry-run` reste sans effet de bord : si Python manque, il échoue sans lancer
DNF. Un Python présent mais plus ancien que 3.11 n’est pas remplacé ni mis à
niveau automatiquement. Git et les outils de chaque écosystème restent
facultatifs pour l’export et l’import. Fedora utilise DNF5 comme gestionnaire
par défaut depuis Fedora 41; `dnf install --assumeyes` est l’opération
documentée pour installer un paquet ([changement Fedora](https://fedoraproject.org/wiki/Changes/SwitchToDnf5),
[commande DNF5](https://dnf5.readthedocs.io/en/latest/commands/install.8.html)).
La commande `repo list --json --enabled` de DNF5 permet de lire l’état activé
des dépôts; l’option générale `--repo` restreint ensuite l’opération aux IDs
retenus. Dans la configuration DNF, `assumeyes` et `auto_import_local_keys`
sont des réglages distincts. Sava ne modifie aucun réglage GPG ou d’import de
clés. Comme `--assumeyes` répond oui aux questions DNF, le résultat pour une
clé demandant confirmation dépend de la configuration et du comportement DNF;
Sava ne garantit pas son refus ([commande DNF5 repo](https://dnf5.readthedocs.io/en/stable/commands/repo.8.html),
[options DNF5](https://dnf5.readthedocs.io/en/stable/dnf5.8.html),
[référence de configuration](https://dnf5.readthedocs.io/en/stable/dnf5.conf.5.html)).

## Migration de Fedora 44 ou Ultramarine 44 vers Fedora 45

Avant chaque remplacement, Sava copie le manifeste précédent dans
`~/.local/state/sava/manifests/` sur le poste source. Chaque copie a un nom
unique et des permissions `0600`. Si la copie échoue, le manifeste existant
reste en place. Les archives restent locales et ne sont pas purgées automatiquement.
Pour réutiliser une version, sélectionnez le fichier voulu avec
`./import.sh --dry-run --manifest /chemin/vers/archive.json`.

Le code 20 demande de lire le bilan. À l’export, les réglages JSON portables
sont conservés même si des champs sensibles ou des chemins non transposables
ont été exclus. Ne réintroduisez pas les secrets dans le manifeste.

La simulation DNF contrôle les dépôts sans interroger les paquets distants.
Lors de l’import réel, si la requête de disponibilité échoue, Sava suspend
l’installation DNF. Sinon, consultez `RESTORE_REPORT.md` pour les noms absents
des dépôts vérifiés. Les paquets propres à une distribution dérivée ou à un
dépôt tiers peuvent manquer. Sava ne réactive pas ces dépôts automatiquement.
Conservez le système source et une sauvegarde indépendante de vos données
jusqu’à vérification du poste cible.

## Manifeste et sécurité

L’export collecte, assainit puis audite l’intégralité du manifeste avant sa
publication atomique. Un état `PARTIAL` n’empêche pas la publication si l’audit
global réussit; un audit de sécurité échoué ne remplace jamais le manifeste
existant. L’import valide le fichier avant de traiter ses modules, crée un
backup privé avant de remplacer un réglage existant et écrit
`RESTORE_REPORT.md` avec les états de restauration. Le manifeste importé est
limité à 16 Mio au maximum (un réglage d’exécution peut uniquement réduire ce
plafond) et à 128 niveaux de structure (objet racine au
niveau 1). Ces contrôles et le rejet des clés JSON dupliquées précèdent l’audit
récursif et tout appel de module. Un dépassement arrête l’import avec un
message générique; aucun module, backup ou rapport n’est lancé.

Le rapport d’import est écrit dans un fichier temporaire puis synchronisé
avant son remplacement atomique. Après `os.replace`, Sava tente de synchroniser
le dossier au mieux. Si le système de fichiers refuse ce `fsync`, le
remplacement reste effectué pour l’exécution courante, mais le nom publié du
rapport peut ne pas survivre à une panne.

La publication du manifeste est ancrée au descripteur du dossier du projet :
le staging privé (`0700`) et le manifeste (`0600`) sont créés et manipulés par
des opérations relatives à ces descripteurs. Sava vérifie le manifeste existant
sans suivre un lien symbolique et refuse de remplacer un lien ou un autre type
de fichier. Le remplacement utilise `os.replace` relatif aux descripteurs; il
est atomique sur les systèmes POSIX pris en charge. Le fichier existant reste
intact si la création, l’écriture, la validation ou le remplacement échoue.
Le `fsync` du dossier et le nettoyage du staging sont effectués au mieux.

Une fois le dossier ouvert, remplacer son chemin visible ne redirige pas la
publication vers le nouveau chemin : les opérations restent attachées au
dossier déjà ouvert. Si Python ou le système ne fournit pas les primitives
relatives aux descripteurs requises, l’export échoue sans revenir aux
opérations par chemin. Cette garantie ne rend pas l’export transactionnel et
ne protège pas contre toute modification concurrente du contenu du dossier ou
contre tout déplacement concurrent de ses entrées. Voir la documentation
[Python 3.11 sur `os.open`](https://docs.python.org/3.11/library/os.html#os.open),
les [chemins relatifs aux descripteurs](https://docs.python.org/3.11/library/os.html#paths-relative-to-directory-descriptors),
[`os.replace`](https://docs.python.org/3.11/library/os.html#os.replace) et
[`os.supports_dir_fd`](https://docs.python.org/3.11/library/os.html#os.supports_dir_fd).

### Diagnostiquer GNOME sans importer

Sur le poste cible, depuis le dossier Sava dans une session GNOME, lancez
`python3 -I -S -B diagnostic-gnome.py`. Le diagnostic compare les extensions
déclarées aux dossiers utilisateur et aux listes de GNOME Shell. Il teste
le service officiel avec une seule extension publique, Dash to Dock, et
la version locale de Shell. Il vérifie l’archive en mémoire sans l’exécuter
ni l’installer. Les identifiants du manifeste ne sont pas envoyés. La réussite
du test réseau ne garantit pas la compatibilité de chaque extension.

Lors d’un import réel, la rubrique Extensions GNOME dans `RESTORE_REPORT.md`
indique les échecs par position dans la liste du manifeste, à partir de 1.

En cas de panne de connexion du client Python, Sava peut réessayer avec
`/usr/bin/curl` dans le temps restant. Ce mécanisme s’applique au diagnostic
et à la récupération des extensions. Il ne contourne ni un certificat
refusé ni un refus du service. Si le test échoue, conservez le manifeste
et vérifiez la connexion du poste cible avant de relancer la restauration.
Le test peut réussir même si certaines extensions manquent au catalogue.

### Reprendre uniquement GNOME après une migration

Gardez le manifeste du poste source. Dans un terminal de la session GNOME
cible, avec votre compte habituel et sans sudo, lancez `./import.sh --only gnome`.
Cette commande remplace le rapport précédent. Les applications et Flatpaks
ne sont pas réinstallés. Les réglages dconf autorisés sont réappliqués après
sauvegarde privée. Pour les extensions manquantes, Sava accepte les archives
compatibles du service GNOME, y compris sa redirection HTTPS vers le même
fichier sur `cdn.extensions.gnome.org`.

Si le rapport indique une attente de reconnexion (code 20), fermez la session
GNOME puis reconnectez-vous. Contrôlez les extensions avec
`gnome-extensions list --active`. Relancez la même commande d’import pour
vérifier les états si nécessaire. Si les extensions sont désactivées globalement,
vérifiez l’interrupteur général dans l’application Extensions. Sava ne force
ni cet interrupteur ni la compatibilité avec une version de Shell non déclarée.

Le test facultatif `tests/e2e/gnome-headless.sh` utilise deux sessions GNOME
Shell isolées, une extension locale de test et une base dconf temporaire.

Chaque réponse du service officiel d’extensions GNOME (compatibilité puis
archive, si nécessaire) dispose d’un budget total de 60 secondes pour
l’ouverture et la lecture. L’opener HTTPS officiel recalcule le temps restant
avant chaque lecture socket, y compris les lignes d’état et en-têtes, le corps
et le cadrage chunked. CPython peut effectuer plusieurs lectures internes pour
une ligne de taille ou les trailers d’un chunk; elles partagent toutes le même
budget au lieu d’en redémarrer un. Les contrôles HTTPS, d’hôte et de
redirection, les plafonds de taille et la fermeture de la réponse sont
conservés. Une erreur ou une échéance dépassée reste générique : l’extension
rend GNOME `PARTIAL` et les autres modules continuent.

Il s’agit d’une échéance surveillée pour les lectures socket, pas d’une borne
absolue de durée du processus. La résolution DNS, la connexion, la négociation
TLS ou une E/S noyau non interruptible peuvent retarder le retour au code
Python; une latence d’ordonnancement peut aussi repousser l’observation après
l’échéance. Dès que le contrôle revient et constate une réponse expirée, Sava
la rejette sans exposer son contenu.

L’entrée bas niveau `scripts/lib/dotfiles_engine.py --apply FILE` applique la
même politique au JSON de dotfiles : 16 Mio maximum, 128 niveaux (racine
comprise), aucune clé dupliquée, et un fichier source régulier dont aucun
composant du chemin n’est un lien symbolique. Une entrée invalide est refusée
avec le code `2` et un message générique, avant toute écriture de destination,
backup ou rapport. `--dry-run` affiche le plan sans écrire; `--home` choisit la
racine de destination. Pour les vérifications, utilisez toujours un HOME de
fixture temporaire plutôt que le HOME de la session.

La collecte des dotfiles ouvre le HOME canonique composant par composant depuis
`/`, avec `dir_fd`, `O_DIRECTORY` et `O_NOFOLLOW` pour chaque répertoire; les
fichiers sélectionnés par l’allowlist sont ensuite ouverts relativement au fd
du HOME. Un parent symbolique rencontré pendant ce parcours, ou l’absence d’une
primitive requise, fait échouer la lecture sans repli par chemin absolu. La
restauration parcourt elle aussi les répertoires depuis un descripteur du HOME
et utilise des opérations relatives avec `O_NOFOLLOW` pour les chemins
sélectionnés, les backups et le remplacement atomique. Un remplacement par un
lien après l’ouverture d’un répertoire ne redirige pas les opérations fd-relatives
vers ce lien. Ces garanties n’en font pas une transaction et ne couvrent pas
tout déplacement ou renommage concurrent d’un répertoire déjà ouvert. Les
allowlists, les règles d’assainissement, les autres collecteurs et le dry-run
gardent leur comportement. Pour chaque dotfile, Sava compare avant et après
la lecture, sur le même descripteur, `st_dev`, `st_ino`, `st_size`,
`stat.S_IMODE(st_mode)`, `st_mtime_ns` et `st_ctime_ns`, et exige que le
nombre d’octets lus égale la taille initiale. Une longueur ou signature
différente omet seulement ce fichier avec une cause générique; les autres
continuent. Si le nom est renommé après ouverture, le contenu complet de
l’ancien inode reste acceptable si sa signature ne change pas. Ce contrôle
n’est pas un instantané transactionnel : la granularité des horodatages et
les garanties de métadonnées dépendent du système de fichiers, qui peut ne
pas rendre toute écriture concurrente observable. [Python 3.11 `os.fstat`](https://docs.python.org/3.11/library/os.html#os.fstat), [Linux `inode(7)`](https://man7.org/linux/man-pages/man7/inode.7.html). Les primitives
`dir_fd` varient selon la plateforme
et ne sont disponibles que sur Unix ([Python 3.11 `os.open`](https://docs.python.org/3.11/library/os.html#os.open),
[chemins relatifs à `dir_fd`](https://docs.python.org/3.11/library/os.html#paths-relative-to-directory-descriptors),
[`os.supports_dir_fd`](https://docs.python.org/3.11/library/os.html#os.supports_dir_fd),
[Linux `openat(2)`](https://man7.org/linux/man-pages/man2/openat.2.html)).

À l’import, Sava remplace en une seule passe les marqueurs présents dans le
texte source (`{{HOME}}`, `{{USER}}`, `{{HOSTNAME}}`, `{{FEDORA_VERSION}}` et
`{{XDG_CONFIG_HOME}}`, `{{XDG_DATA_HOME}}`, `{{XDG_CACHE_HOME}}`,
`{{XDG_STATE_HOME}}`). Les valeurs insérées sont opaques : un marqueur qui
apparaît dans un chemin HOME ou XDG ne sera pas remplacé à son tour. Si une
valeur cible n’est pas disponible, son marqueur source reste littéral. La
substitution n’ajoute pas d’échappement propre au format du fichier. Pour les
quatre variables XDG de base, une valeur absente, vide ou relative est ignorée
au profit du défaut sous HOME : `.config`, `.local/share`, `.cache` ou
`.local/state`. Un chemin absolu personnalisé reste inchangé, sans résolution
ni normalisation; ce comportement suit la [spécification XDG Base Directory
0.8](https://specifications.freedesktop.org/basedir/). [Python 3.11
`re.sub`](https://docs.python.org/3.11/library/re.html#re.sub).

La restauration converge aussi les permissions sûres déclarées dans le
manifeste : `0600` ou `0644`. Une cible n’est `UNCHANGED` que si son contenu
et son mode effectif correspondent; si seul le mode diffère, Sava sauvegarde
d’abord le fichier puis remplace atomiquement le staging après avoir appliqué
le mode au descripteur temporaire. Une deuxième importation conforme ne crée
pas de backup supplémentaire. Si le changement de mode du staging échoue, la
cible reste intacte, ce dotfile reçoit un état `FAILED` générique et les autres
continuent. `--dry-run` ne modifie aucun mode ni fichier.

Lorsqu’une cible doit être sauvegardée, Sava respecte le plafond de taille en
vigueur, compare avant et après la copie son périphérique, inode, taille,
mode effectif (`stat.S_IMODE(st_mode)`), `mtime_ns` et `ctime_ns`, et vérifie
que tous les octets attendus ont été lus.
Juste avant `os.replace`, le nom de la cible est inspecté sans suivre de lien
et doit encore avoir cette signature. Si une
modification observable est détectée, l’entrée échoue avec un état générique;
les autres dotfiles continuent. L’identité du backup est vérifiée avant tout
nettoyage. Si le `fstat` du nouveau backup échoue, Sava n’efface pas un nom
dont l’identité est inconnue : un fichier vide privé peut rester en mode
demandé `0600`, éventuellement restreint par l’umask, et la cible n’est pas
remplacée. La précision des horodatages dépend du système de fichiers; ces
contrôles ne forment pas un instantané transactionnel, et une modification
après le dernier contrôle mais avant le remplacement reste possible. `--dry-run`
ne crée ni backup ni fichier temporaire. [Champs de `os.stat_result` sous
Python 3.11](https://docs.python.org/3.11/library/os.html#os.stat_result),
[sémantique des horodatages d’inode Linux](https://man7.org/linux/man-pages/man7/inode.7.html).

Avant de remplacer une cible, Sava synchronise le staging; si ce `fsync` du
fichier échoue, l’ancienne cible reste intacte et l’écriture échoue. Après un
`os.replace` réussi, le `fsync` du dossier parent est best effort : son échec
ne change pas le succès de l’import courant, mais certains systèmes de fichiers
ne garantissent alors pas la persistance du nom après une panne. [Python 3.11
`os.replace`](https://docs.python.org/3.11/library/os.html#os.replace),
[Linux `fsync(2)`](https://man7.org/linux/man-pages/man2/fsync.2.html).

La sortie reste déterministe sur une source inchangée : Sava trie récursivement
les clés des objets JSON et trie les collections sans ordre (paquets et
identifiants, par exemple) au moment de leur collecte. Les tableaux de
configuration conservent leur ordre et leurs doublons, car certains formats
leur donnent une sémantique; c’est notamment le cas des règles de raccourcis
VS Code, évaluées de bas en haut. Les entrées `dotfiles` du manifeste sont
triées par chemin cible. Cette convention suit le principe de
[RFC 8785 § 3.2.3](https://www.rfc-editor.org/rfc/rfc8785#section-3.2.3) sur
l’ordre des tableaux; Sava n’implémente pas l’intégralité de cette
canonicalisation.

Sava ne parcourt pas le dossier personnel récursivement. Les chemins de texte
sont des allowlists exactes; les chemins machine sont neutralisés par des
jetons. Les rapports et messages n’affichent ni sortie brute des commandes, ni
contenu des fichiers, ni valeurs sensibles.

## Codes de sortie

`export.sh` et `import.sh` renvoient le résultat global de leurs modules :

| Code | Signification |
| --- | --- |
| `0` | Aucun module `PARTIAL` ou `FAILED`. Des modules `SKIPPED` peuvent être présents. |
| `20` | Au moins un module est `PARTIAL`, sans échec fatal; les autres modules continuent. L’export réel publie le manifeste si son audit complet réussit. L’import réel écrit le rapport de restauration. |
| `1` | Un module est `FAILED` ou une erreur générale survient. Un nom de module inconnu dans `--only`/`--skip` renvoie aussi ce code. |
| `2` | Le contrôle de sécurité bloque l’opération, ou argparse rejette la syntaxe ou une option inconnue. |

Si un module échoue, l’export conserve le manifeste existant sans en publier un
nouveau. L’import continue les modules indépendants et écrit
`RESTORE_REPORT.md`, même si un module est `FAILED`. Un mode `--dry-run`
n’écrit jamais ce rapport.

Chaque commande lancée par Sava a une limite de capture combinée de 2 Mio pour
`stdout` et `stderr`. Le runner surveille ces flux pendant l’exécution; si leur
total dépasse la limite, il arrête et récolte la commande, renvoie le code
interne `125` et supprime les deux sorties. Aucun extrait brut n’est ajouté au
rapport. Le module concerné peut alors être signalé `PARTIAL` et les modules
indépendants continuent; le code global est généralement `20`.

Les modules appliquaient déjà leurs propres contrôles de taille après la fin
des commandes, souvent entre 1 et 2 Mio. La borne du runner protège la mémoire
pendant l’exécution et s’applique au total des deux flux : une commande peut
donc être interrompue lorsque `stdout` et `stderr` dépassent ensemble 2 Mio,
même si aucun flux ne dépasse seul son ancien contrôle.

Les réponses JSON de commandes locales que Sava interprète (gestionnaires Python,
mise, DNF5 et npm) sont elles aussi limitées à 2 Mio et 128 conteneurs imbriqués.
Les clés d’objet dupliquées et les valeurs non JSON `NaN`/`Infinity` sont
refusées. Seuls les formats historiques en texte peuvent servir de repli quand
la sortie n’est pas du JSON syntaxiquement valide; un dépassement ou un JSON
ambigu/invalide rend le module `PARTIAL`, sans exposer la sortie, et les modules
indépendants continuent. Ces plafonds s’appliquent aux réponses de commandes;
ils sont distincts des limites de 16 Mio pour le manifeste et le JSON de dotfiles
décrites plus haut. Ces limites suivent les recommandations de la
[documentation Python de `json`](https://docs.python.org/3/library/json.html)
et les limites de taille/profondeur permises par [RFC 8259 §9](https://www.rfc-editor.org/rfc/rfc8259#section-9).

Quelques inventaires ont aussi un plafond de nombre d’éléments : 512 outils
déclarés dans `.tool-versions`, 256 candidats Go par répertoire `GOPATH/bin`
(512 au total), 4 096 spécifications RubyGems et 64 toolchains Rust détaillées.
Les scans Go et RubyGems ont en plus un plafond brut de 4 096 entrées par
répertoire : la 4 097e sert uniquement à détecter le dépassement; Sava ferme
alors l’itérateur et omet tout le répertoire, sans en garder un sous-ensemble,
avec un état `PARTIAL`. Sous le plafond, le tri déterministe existant est
conservé. Ces limites bornent les entrées examinées, pas la durée d’une
opération du système de fichiers. Si des éléments éligibles sont omis à cause
d’un plafond, le module est `PARTIAL` et l’export retourne le code `20`;
atteindre exactement un plafond reste `OK` si aucun autre plafond n’entraîne
d’omission. Lorsqu’il faut tronquer des toolchains
Rust, Sava conserve toujours la toolchain par défaut parmi les 64 entrées pour
que le manifeste reste importable. Les plafonds des IDs IDE et des unités/
polices système signalent également `PARTIAL` en cas de troncature. Voir
[Limites des modules](docs/MODULE_LIMITATIONS.md).

Pour mise et asdf, le manifeste conserve aussi les demandes de version simples
déclarées dans `~/.config/mise/config.toml` et `.tool-versions`. Les listes de
plusieurs versions gardent leur ordre, car la première demande est prioritaire.
Lors de l’import, Sava tente d’installer les versions portables déclarées;
`latest` et les préfixes restent des demandes dynamiques et peuvent donc
résoudre des versions différentes selon la cible. Les formes non portables ou
non prises en charge (chemins locaux, références de source ou options de
backend) rendent le module `PARTIAL`. Les anciens manifestes contenant
uniquement des noms gardent le comportement historique, qui installe `latest`.
Ces fichiers sont lus sans suivre de lien symbolique sur aucun composant du
chemin, avec un plafond de 1 Mio. Un lien, une cible non régulière, un
dépassement, une erreur de lecture ou l’absence des primitives système
nécessaires rend le module `PARTIAL` avec un diagnostic générique; une
configuration facultative absente reste ignorée.

Si `~/.config/mise/mise.lock` est présent, Sava peut associer aux demandes
simples de `config.toml` les versions exactes déclarées dans les `specifiers`
d’un format de lockfile pris en charge. Un lockfile invalide, incomplet ou
impossible à lire rend le module `PARTIAL` sans repli vers `latest`; s’il est
absent, le comportement précédent des demandes de version reste appliqué. Le
fichier est lu sans suivre de lien symbolique sur aucun composant de son chemin,
avec un plafond de 1 Mio; les liens, fichiers non réguliers, primitives
indisponibles, erreurs de lecture ou formats TOML non pris en charge rendent
également le module `PARTIAL`. L’extraction ne reprend ni URL, checksum,
backend, options, provenance, signature ni sidecar de graphe de dépendances.
Elle ne rétablit donc pas les garanties d’intégrité d’une installation mise
avec `--locked`. Voir la [documentation du lockfile mise](https://mise.jdx.dev/dev-tools/mise-lock.html), sa
[référence de format](https://mise.jdx.dev/dev-tools/mise-lock-reference.html)
et les [réglages mise](https://mise.jdx.dev/configuration/settings.html).

Le sélecteur mise `system` signifie que l’outil vient du système : il ne
demande aucune installation et n’a pas besoin d’une entrée dans le lockfile.
Une liste peut conserver `system` avec d’autres demandes associées au lock;
l’import n’installe que les versions exactes non-`system`. Si une demande
non-`system` d’un outil ne peut pas être associée sans ambiguïté, aucune des
versions de cet outil n’est installée et le module reste `PARTIAL`.
Voir la [sémantique des requêtes mise](https://mise.jdx.dev/dev-tools/versions.html)
et la [référence du lockfile](https://mise.jdx.dev/dev-tools/mise-lock-reference.html).

La configuration globale mise `~/.config/mise/config.toml` est traitée comme
du TOML, pas comme du texte libre. L’export reconstruit uniquement `[tools]`
avec les noms et demandes de version simples pris en charge, ainsi que
`[settings].color` lorsqu’il s’agit d’un booléen. L’ordre des listes est
préservé; un outil contenant une valeur non portable est omis en entier. Les
sections et champs exécutables, privés ou inconnus (`[env]`, `[vars]`, hooks,
tasks, includes, aliases et options d’outils, entre autres) ne sont jamais
transférés. Les éléments sûrs restent exportables, mais toute omission rend le
module `PARTIAL` avec un diagnostic générique. À l’import, Sava revalide cette
entrée : un TOML qui contient un élément exclu est refusé sans backup ni
écriture de cette configuration, tandis que les autres dotfiles autorisés
continuent.

Les commandes `mise` lancées par Sava reçoivent `MISE_SAFE=1` et
`MISE_NO_ENV=1`, indépendamment des valeurs héritées du processus parent. Cela
désactive les hooks et le chargement d’environnement mise pendant ces
commandes. Ce mode ne sandboxe pas les scripts de construction exécutés par
les outils installés; les versions et backends de source arbitraires restent
donc hors de la garantie. Voir la documentation mise sur la
[sécurité](https://mise.jdx.dev/security.html), les
[variables d’environnement](https://mise.jdx.dev/environments/) et les
[hooks](https://mise.jdx.dev/hooks.html), ainsi que la référence des
[réglages](https://mise.jdx.dev/configuration/settings.html).

Un mode `--dry-run` ne publie pas de manifeste et n’écrit pas de rapport, même
si son code est `20`. Pour traiter explicitement un export partiel dans un
script shell, capturez le code avant de l’interpréter :

```bash
if ./export.sh; then
    result=0
else
    result=$?
fi

case "$result" in
    0)  printf '%s\n' 'Export terminé sans module partiel.' ;;
    20) printf '%s\n' 'Export partiel; consultez les états affichés.' ;;
    *)  exit "$result" ;;
esac
```

Les limites connues et les cas qui nécessitent une allowlist explicite sont
décrits dans [Limites des modules](docs/MODULE_LIMITATIONS.md). La migration
Fedora 44 vers Fedora 45 et Ultramarine 45 est détaillée dans
[Migration F44 → F45](docs/MIGRATION_F44_F45.md).

## Architecture et validation

Le projet utilise Bash et Python standard. La politique de collecte se trouve
dans `config/sync.toml`, les règles d’assainissement dans
`config/sanitize-rules.toml`, et l’ordre des familles de configuration dans
`scripts/lib/orchestrator.py`. Les bonnes pratiques et références sont
documentées dans [`docs/BONNES_PRATIQUES.md`](docs/BONNES_PRATIQUES.md).

Les tests unitaires synthétiques se lancent avec :

```bash
python3 -m unittest discover -s tests/unit -v
```

Ils utilisent des fichiers temporaires et faux runners; ils ne lancent pas
d’export ou d’import sur les configurations personnelles de la machine.

Les politiques TOML du projet (`config/sync.toml` et
`config/sanitize-rules.toml`) sont lues avec un plafond de 1 Mio par défaut.
Le paramètre `runtime.max_config_file_bytes` peut fixer une limite plus basse;
il doit être un entier positif et ne peut pas dépasser ce plafond. Un fichier
trop grand, symbolique ou non régulier est refusé avant son analyse par
`tomllib`, avec un diagnostic générique et sans poursuivre l’opération à partir
d’une politique incomplète. Les fichiers de configuration collectés dans le
dossier personnel conservent leurs contrôles de taille propres à chaque module.
Tous les TOML lus par Sava ont aussi une profondeur maximale de 128 conteneurs,
table racine comprise. Une erreur de syntaxe, un document trop profond ou une
récursion excessive n’expose jamais son contenu : une politique du projet
invalide est refusée (fail-closed), tandis qu’une configuration utilisateur
ciblée rend son module `PARTIAL` et laisse les autres modules continuer.
La limite est une précaution de Sava : la spécification TOML ne fixe pas de
profondeur maximale. Voir la [documentation Python de `tomllib`](https://docs.python.org/3/library/tomllib.html)
et les [bonnes pratiques de parsing TOML](docs/BONNES_PRATIQUES.md).

Le parcours de bout en bout se lance depuis la racine du dépôt avec :

```bash
tests/e2e/run_e2e.sh
```

Il nécessite Git et Podman en mode rootless et utilise des images Fedora
versionnées pour le scénario Fedora 44 vers Fedora 45 (`fedora:44` puis
`fedora:45`). Le prérequis Git concerne ce runner seulement; `export.sh` et
`import.sh` n’en ont pas besoin. Le runner exige un arbre Git propre avant tout
téléchargement ou build : les
modifications suivies ou non suivies qui ne sont pas ignorées sont refusées
avec un message générique, tandis que les fichiers ignorés comme le manifeste
local ne bloquent pas le test. Il capture le hash du commit validé, prépare la
copie du projet depuis ce commit avec une archive Git, puis affiche ce hash dans
le résultat `E2E PASS`. Le test porte donc sur ce snapshot précis, jamais sur
des changements locaux non commités. Il exécute Sava avec un HOME de fixture
dans des répertoires temporaires; il ne lit donc pas le HOME réel de la personne
ni son manifeste. Le runner ne demande pas d’intervention après son lancement
et nettoie les conteneurs et fichiers temporaires, y compris lorsqu’une étape
échoue.

Avant les téléchargements et builds, le runner vérifie que Podman peut ouvrir
son namespace rootless avec `podman unshare`. Si ce précontrôle échoue, le test
est signalé `E2E SKIPPED` avec le code `77`. Une erreur survenant après ce
précontrôle reste un échec E2E et ne devient pas un skip.

Si la construction d’une image échoue, le runner affiche les dernières lignes
du journal Podman en masquant le chemin racine temporaire; les détails utiles
de l’erreur restent visibles, le runner retourne un statut d’échec et `E2E PASS`
n’est jamais affiché. Le dossier et les artefacts temporaires sont nettoyés.

Le manifeste F44 comprend `jq`, installé comme paquet témoin dans le conteneur
source. Sur F45, le runner vérifie que `jq` est absent puis importe le module
`dnf` en root dans le conteneur cible (sans privilège sur l’hôte) et confirme
que `jq` est installé. Un résultat `PARTIAL`/20 reste accepté seulement si ce
paquet témoin est présent; d’autres paquets nommés dans le manifeste F44
peuvent ne pas être disponibles sur F45. Le runner importe ensuite séparément
les réglages utilisateur de `dotfiles_and_shell` et `ide_and_editors` sous
`bob`, avec vérifications du backup et de l’idempotence. Le parcours n’applique
pas tous les modules ou écosystèmes Sava. Un outil facultatif absent peut être
`SKIPPED`; les opérations DNF peuvent être `PARTIAL` si les dépôts vérifiés ou
certains paquets ne sont pas disponibles. Sava ne demande jamais de mot de
passe ni d’élévation interactive; les opérations privilégiées sur l’hôte
restent limitées à `sudo -n`.
