# Limites des modules Sava

Sava privilégie les identifiants portables et les petits fichiers texte
explicitement autorisés. Les listes et fichiers non disponibles sur une
machine ne déclenchent pas une recherche récursive ni une collecte de
remplacement plus large.

## États de traitement

| État | Signification |
| --- | --- |
| `OK` | Le traitement demandé s’est achevé. |
| `SKIPPED` | Le module est désactivé, son outil est absent ou aucune configuration autorisée n’est disponible. |
| `PARTIAL` | Un outil présent a échoué, une sortie est ambiguë, une permission manque ou certains éléments ne peuvent pas être restaurés. Les éléments indépendants continuent. |
| `FAILED` | La structure est invalide ou une erreur empêche le module de poursuivre de façon sûre. |

L’export assainit les valeurs, puis audite le manifeste complet avant sa
publication atomique. Un module `PARTIAL` n’empêche pas la publication si cet
audit réussit. Une erreur d’audit ne remplace pas le manifeste existant.
L’import valide d’abord le manifeste, puis continue entre modules et, lorsque
le module le permet, entre éléments. Les échecs et détails sont expurgés : les
sorties brutes, valeurs de configuration, chemins privés et secrets ne sont
pas consignés.

Le rapport d’import est synchronisé avant son remplacement atomique. Sava
tente ensuite un `fsync` du dossier, au mieux. Si le système de fichiers refuse
cette synchronisation, le remplacement reste effectué pour l’exécution
courante, mais le nom publié du rapport peut ne pas survivre à une panne.
Les répertoires parents absents sont créés par des opérations relatives aux
descripteurs, en modes privés; aucun composant qui est un lien symbolique
n’est suivi. Une cible non régulière ou l’absence des primitives `dir_fd`
requises bloque l’écriture avec une erreur générique. Le dry-run et le format
du rapport restent inchangés.

La publication du manifeste utilise un dossier de staging privé (`0700`) et
un fichier temporaire privé (`0600`), créés et manipulés relativement aux
descripteurs du dossier du projet et du staging. Le manifeste existant est
examiné sans suivre de lien symbolique; seuls les fichiers réguliers peuvent
être remplacés. `os.replace` effectue le remplacement atomique avec ces
descripteurs. Une erreur avant le remplacement préserve donc le manifeste
précédent. La synchronisation du dossier (`fsync`) est au mieux, et le
nettoyage temporaire n’est pas une transaction du système de fichiers.

Les opérations restent ancrées au dossier ouvert si son chemin est renommé ou
remplacé pendant l’export : elles ne basculent pas vers un autre dossier à ce
chemin. Les primitives relatives aux descripteurs varient selon le système;
si les capacités requises manquent, la publication échoue sans repli vers des
chemins texte. Cette mesure ne garantit pas la résistance à toute modification
concurrente dans le dossier déjà ouvert, ni un confinement général face aux
renommages concurrents de ses entrées. Python documente [`os.open`]
(https://docs.python.org/3.11/library/os.html#os.open), les [chemins relatifs
au paramètre `dir_fd`](https://docs.python.org/3.11/library/os.html#paths-relative-to-directory-descriptors),
[`os.replace`](https://docs.python.org/3.11/library/os.html#os.replace) et
[`os.supports_dir_fd`](https://docs.python.org/3.11/library/os.html#os.supports_dir_fd).

## Prérequis et amorçage

Bash 5 et Python 3.11+ sont requis; Sava ne dépend d’aucun paquet Python
externe. `install.sh` ne lance pas de commande système quand Python est déjà
compatible. Si `python3` est absent pendant une opération réelle, il tente
d’installer seulement le paquet Fedora `python3` via `dnf5` ou `dnf`, avec
confirmation automatique, entrée standard fermée et sortie brute masquée.
L’exécution se fait directement sous root ou via le binaire système Fedora
`/usr/bin/sudo -n`; aucun mot de passe n’est demandé. Le script ne recherche
pas `sudo` dans le `PATH` de l’appelant et n’exécute pas de shim placé en tête
de ce chemin. Si `/usr/bin/sudo` manque ou n’est pas exécutable, le bootstrap
échoue avec un diagnostic générique sans lancer DNF. DNF et GNU `timeout`
restent appelés par leurs chemins système fixes (`/usr/bin/dnf5`,
`/usr/bin/dnf` et `/usr/bin/timeout`). La configuration persistante des dépôts
et la vérification GPG de DNF ne sont pas modifiées. En
l’absence de DNF, de privilège non interactif ou si la transaction échoue,
l’opération s’arrête avec un diagnostic générique. Avec `--no-sudo`, le
bootstrap est désactivé lorsque
Python manque même si le processus s’exécute sous root : aucun DNF ni `sudo`
n’est lancé et l’opération échoue avec un diagnostic générique. `--dry-run` ne
lance pas DNF : s’il manque Python, il échoue sans rien installer. Un Python présent
mais inférieur à 3.11 est refusé sans mise à niveau automatique. `install.sh`
utilise `/usr/bin/timeout` de GNU coreutils avec une limite de 600 secondes par
invocation DNF : jusqu’à 10 minutes pour demander et valider la liste des dépôts,
puis jusqu’à 10 minutes pour l’installation. `timeout` envoie SIGTERM à
l’échéance et SIGKILL 30 secondes plus tard si la commande tourne encore. Si les
deux appels atteignent leur échéance, le délai nominal total est 21 minutes.
Un processus bloqué dans un état noyau non interruptible (`D`) peut survivre à
ces signaux et dépasser ce délai. L’utilitaire est fourni par coreutils sur
Fedora 44 et 45; s’il manque ou si l’échéance est dépassée, l’échec est
générique. Arrêter une commande DNF à son échéance ne garantit pas le rollback
du système.
`install.sh` demande d’abord à DNF5 `repo list --json --enabled fedora updates` et valide
une liste JSON des dépôts activés. La transaction reçoit dans `--repo` seulement
le sous-ensemble exact présent parmi `fedora` et `updates`; liste JSON invalide
ou absence de dépôt officiel correspond à un échec fermé. Aucun autre ID de
dépôt n’est transmis. Sava ne modifie aucun réglage GPG ou d’import de clés.
Dans DNF5, `--assumeyes` répond oui à toutes les questions DNF posées pour cette
opération sur les dépôts retenus. `auto_import_local_keys` est un réglage
distinct; le sort d’une clé dépend des réglages et du comportement DNF, sans
garantie que Sava refuse toute importation de clé nécessaire, y compris si DNF
aurait demandé confirmation. Si la transaction DNF échoue, l’installation
s’arrête avec un diagnostic générique. Fedora utilise DNF5 comme gestionnaire
par défaut depuis Fedora 41; `--assumeyes` permet à la transaction de répondre
aux questions sans interaction.
[Changement Fedora](https://fedoraproject.org/wiki/Changes/SwitchToDnf5),
[commande d’installation DNF5](https://dnf5.readthedocs.io/en/latest/commands/install.8.html),
[commande DNF5 repo et sortie JSON](https://dnf5.readthedocs.io/en/stable/commands/repo.8.html),
[option DNF5 `--repo`](https://dnf5.readthedocs.io/en/stable/dnf5.8.html),
[configuration DNF5](https://dnf5.readthedocs.io/en/stable/dnf5.conf.5.html),
[GNU coreutils `timeout`](https://www.gnu.org/software/coreutils/manual/html_node/timeout-invocation.html),
[paquets coreutils Fedora](https://packages.fedoraproject.org/pkgs/coreutils/coreutils-single/),
[issue DNF5 #2967](https://github.com/rpm-software-management/dnf5/issues/2967) (signalement d’un processus en état `D`; l’association faite avec un verrou RPM est discutée dans le fil).

## Limites par famille

| Famille | Collecte et restauration |
| --- | --- |
| DNF5 | Enregistre des noms de paquets et des identifiants de dépôts vérifiés; ne fige pas les versions et ne fait pas de correspondance de remplacement, notamment de `system76-scheduler` vers `scx-scheds`. Si un nom source manque sur la cible, les paquets disponibles sont traités et le module retourne `PARTIAL`. Les fichiers de dépôts Fedora ne sont pas copiés et les dépôts tiers non vérifiés ne sont pas activés automatiquement. |
| Flatpak | Collecte les remotes et IDs d’applications par portée `user`/`system`. `collect_permission_overrides=false` : aucun override n’est collecté ni restauré; ces grants peuvent ouvrir un accès large ou désigner des chemins filesystem propres à la machine. Un échec d’inventaire d’une portée rend le module `PARTIAL`, sans empêcher l’autre portée de continuer. Les données applicatives ne sont jamais copiées; les opérations système peuvent aussi être partielles sans `sudo -n`. |
| GNOME | Limite dconf aux préfixes configurés : les sections valides hors allowlist sont omises silencieusement; seules les erreurs ou valeurs rejetées dans un préfixe autorisé rendent le module `PARTIAL`. Collecte aussi les états et UUID d’extensions et les associations MIME autorisées. Les extensions sont contrôlées selon la version GNOME cible; les trousseaux et comptes ne migrent pas. |
| Dotfiles et shell | Lit les chemins exacts de `dotfiles.allow`; les scripts de démarrage, historiques, identifiants, caches et profils ne sont pas parcourus. Un `.gitconfig` qui ne contient plus de préférence portable après normalisation est omis sans contenu brut. Le TOML global exact `.config/mise/config.toml` est reconstruit à l’export avec seulement les déclarations directes `[tools]` prises en charge et `[settings].color` si sa valeur est booléenne; ordre des listes préservé. `[env]`, `[vars]`, hooks, tasks, includes, aliases, options d’outils et clés inconnues sont écartés. Les valeurs d’outil douteuses rendent cet outil entier non exportable, les autres valeurs sûres sont conservées et le module devient `PARTIAL` avec un diagnostic générique. À l’import, toute entrée mise qui contient un champ exclu ou invalide est refusée sans sauvegarde ni écriture de cette entrée; les autres dotfiles valides continuent. Un vrai rejet d’audit ou de chemin absolu reste `PARTIAL`, avec un message générique sans valeur ni chemin privé. |
| Node | Collecte des noms de paquets globaux avec deux fichiers temporaires distincts, vides et privés pour la configuration npm utilisateur et globale; ils sont supprimés après chaque commande. Le fichier réel `.npmrc`, ses tokens et réglages non allowlistés ne sont jamais lus. |
| Python | Collecte des identifiants d’outils `uv`, `pipx` et plugins Poetry; ne copie pas environnements virtuels, configuration de dépôts ou credentials. |
| Rust | Collecte toolchains, targets, composants et noms de crates; ne copie pas la configuration Cargo ni ses credentials. Jusqu’à 64 toolchains sont détaillées. Si la liste dépasse ce plafond, le module est `PARTIAL`; la toolchain par défaut est conservée dans les 64 enregistrements, même si son nom la placerait après la tranche triée. |
| Go et autres langages | Collecte les identifiants de Go, mise, asdf, gems, Composer et candidats SDKMAN. En plus des listes de noms historiques `mise_config_tools` / `asdf_config_tools`, le manifeste conserve les demandes de version simples de `~/.config/mise/config.toml` et `.tool-versions` dans `mise_config_versions` / `asdf_config_versions`. Les listes de versions gardent leur ordre : la première requête reste prioritaire. Les formes non supportées (notamment les chemins locaux, références de source ou options de backend) sont omises et signalées `PARTIAL`; les champs de version vides empêchent de les remplacer silencieusement par `latest`. Les anciens manifestes ne contenant que les listes de noms gardent leur ancien comportement de restauration. `latest` et les préfixes sont des demandes, pas des versions figées : deux cibles peuvent donc résoudre des versions différentes. Les deux fichiers de configuration sont lus en UTF-8 strict, sans suivre de lien symbolique sur aucun composant, via descripteurs de répertoires, `O_NOFOLLOW`, `O_NONBLOCK` et `fstat`, avec un plafond de 1 Mio et parsing TOML borné pour mise; un lien, un fichier non régulier, l’absence des primitives requises, ou une erreur de lecture/encodage/parsing rend la collecte `PARTIAL` par diagnostic générique sans chemin ni valeur. Un fichier facultatif simplement absent ne rend pas la collecte partielle. Le lock global facultatif `~/.config/mise/mise.lock` peut ajouter `mise_lock_versions` avec les versions exactes associées sans ambiguïté aux demandes déclarées : le format 1 et suivants utilisent `specifiers`, tandis que le format 0 ne permet que l’association d’une demande exacte à la même version exacte. Le sélecteur mise `system` ne demande aucune entrée de lock ni installation et peut rester dans une liste avec les versions exactes verrouillées; seules les versions exactes non-`system` sont installées. Si une demande non-`system` d’un outil est manquante, dupliquée, ambiguë ou non prise en charge, toutes les versions de cet outil sont omises : aucun sous-ensemble de sa liste n’est installé et le module reste `PARTIAL`, sans fallback vers `latest` ou un préfixe. Un lock existant invalide, non reconnu ou incomplet rend la collecte `PARTIAL`; aucun fallback vers `latest` ou un préfixe n’est effectué pour un outil affecté. Les entrées avec options non prises en charge ou sidecar associé sont omises pour cet outil. Seules les versions résolues sont transférées : les URL, sommes de contrôle, backends, options, signatures, provenance et identifiants de dépôts ne le sont pas. Le lockfile n’est donc pas reproduit et l’import ne conserve pas les garanties de `mise install --locked`, les artefacts spécifiques à la plateforme ni les graphes de dépendances en sidecar. Le lock est lu avec le même lecteur borné qui refuse les liens sur chaque composant et les fichiers non réguliers, avec un plafond de 1 Mio; primitive système absente ou erreur de lecture/TOML donne `PARTIAL` sans chemin ni contenu brut. `.tool-versions` est plafonné à 512 outils; chaque répertoire `GOPATH/bin` examine au plus 256 entrées et l’inventaire Go est aussi plafonné à 512 candidats au total. Tout dépassement qui omet des éléments éligibles donne `PARTIAL`. SDKMAN reste collecté à titre informatif, mais sa restauration automatisée est interactive/variable; si des candidats SDKMAN sont présents, la restauration est `PARTIAL`. L’authentification Composer est exclue. [Sémantique des requêtes mise](https://mise.jdx.dev/dev-tools/versions.html), [référence du lockfile mise](https://mise.jdx.dev/dev-tools/mise-lock.html), [format TOML](https://mise.jdx.dev/dev-tools/mise-lock-reference.html). |
| IDE et éditeurs | Collecte les IDs d’extensions et uniquement les fichiers exacts de `editor_settings_allow` également présents dans `dotfiles.allow`; les fichiers IDE sont ainsi collectés une seule fois. Les JSON sont parsés puis assainis récursivement : le HOME source exact devient `{{HOME}}`, les sous-arbres contenant secret, email ou chemin absolu extérieur sont retirés, tandis que les champs portables voisins restent. Si tout est retiré, le fichier est omis et le module reste `PARTIAL`; un JSON malformé est rejeté en entier. Le détail `PARTIAL` donne des compteurs expurgés par catégorie (`audit personal email: N`, `audit absolute home path: N`, `audit motif sensible: N`, `audit sensitive key: N`, `audit other audit: N`). Les noms des règles configurées sont regroupés sous `motif sensible`; cela inclut les motifs de credentials et de chemin source, sans les qualifier de secrets dans le diagnostic. Ces compteurs dénombrent les règles déclenchées, donc une valeur peut contribuer à plusieurs catégories. Aucun emplacement, nom de clé, chemin ni valeur n’est conservé dans les diagnostics. Pour les formats non JSON, une normalisation réussie sans réglage portable est omise sans `PARTIAL` à elle seule. Les placeholders `{{HOME}}` sont rendus sur la cible par le moteur de restauration. Sans CLI ni réglage rejeté ou collectable, le module est `SKIPPED`. Comptes, profils, synchronisation, stockages globaux/de workspace, caches et plugins téléchargés sont exclus. |
| Conteneurs | Collecte des déclarations Distrobox/Toolbox, jamais le contenu, les images ou volumes. Les Quadlets acceptés sont uniquement les fichiers `.container` dont chaque chemin exact figure dans `modules.containers.quadlet_file_allow` **et** `dotfiles.allow`. Aucune découverte automatique n’est faite; les deux listes sont vides par défaut. Les formats `.volume`, `.network` et les clés non autorisées restent exclus. |
| Outils IA et CLI | Collecte seulement les IDs autorisés pour extensions GitHub et plugins krew/Helm. Les noms de modèles Ollama ne sont jamais listés, exportés ou restaurés; aucune commande `ollama list` n’est exécutée. Les profils et credentials cloud sont exclus. Si Helm ne fournit aucune source sûre pour un plugin absent, Sava ne l’invente pas et retourne `PARTIAL`. |
| Gestionnaires supplémentaires | Collecte des noms Homebrew, Snap et AppMan. AppMan n’installe un paquet que si une configuration AppMan existe déjà sur la cible; Sava ne crée pas cette configuration. Snap peut nécessiter un droit système non disponible sans invite. |
| Dépôts Git / Topgrade | Seules les destinations de dépôts déclarées dans la configuration Topgrade explicitement autorisée sont conservées. Sava ne collecte ni origine distante ni contenu, et ne clone rien. Sans origine publique approuvée, une destination absente sur la cible reste déclarative et l’import peut être `PARTIAL`. |
| Extras système | Peut collecter les noms des unités user activées (`.service`, `.socket`, `.timer`) et les noms de polices, jamais les fichiers de polices. Les fichiers `.service`/`.socket`/`.timer` ne sont lus que depuis `.config/systemd/user/<nom>` et si le chemin exact est présent dans `modules.system_extras.user_unit_file_allow` **et** `dotfiles.allow`. Il n’y a pas de découverte automatique; les deux listes sont vides par défaut. L’import peut exécuter `systemctl --user enable` pour une unité déclarée, jamais `start`. Les firmwares sont exclus. |

### Sauvegarde privée GNOME

Avant toute écriture dconf ou installation d’extension, l’import sauvegarde
localement la sortie de `dconf dump /org/gnome/` sous le HOME cible. Cette
sauvegarde n’est ni ajoutée au manifeste ni exportée. Les composants de son
chemin sont parcourus depuis descripteurs de répertoires sans suivre de lien
symbolique; les répertoires créés par Sava sont privés (`0700`) et le fichier
est créé exclusivement en mode `0600`. Le contenu est synchronisé après
l’écriture, puis la synchronisation du dossier est tentée au mieux. Si le
système de fichiers refuse ce dernier `fsync`, l’exécution conserve le succès
du backup, mais son nom peut ne pas survivre à une panne. Si l’écriture du
backup échoue, GNOME devient `PARTIAL` et aucune écriture dconf ni installation
d’extension n’est lancée. L’absence des primitives `dir_fd` requises échoue
fermée avec un diagnostic générique, sans écriture de configuration.
Si l’identité du fichier ne peut être vérifiée après sa création exclusive,
l’import échoue avant toute écriture système; un fichier vide peut rester avec
le mode demandé `0600`, éventuellement restreint davantage par l’umask, car le
nettoyage ne supprime pas une entrée sans identité confirmée.
[Python 3.11 `os.open`](https://docs.python.org/3.11/library/os.html#os.open),
[chemins relatifs à `dir_fd`](https://docs.python.org/3.11/library/os.html#paths-relative-to-directory-descriptors)
et [`os.supports_dir_fd`](https://docs.python.org/3.11/library/os.html#os.supports_dir_fd)
documentent ces capacités et leur disponibilité dépendante de la plateforme.

### Inventaires Go et RubyGems

Chaque répertoire `GOPATH/bin` et `specifications` RubyGems est borné à 4 096
entrées brutes. Le scan peut consommer une 4 097e entrée pour détecter un
répertoire trop grand; dès sa détection, il ferme l’itérateur et omet le
répertoire entier. Aucun résultat partiel de ce répertoire n’est conservé,
quel que soit l’ordre arbitraire renvoyé par `os.scandir`; le module devient
`PARTIAL`. Au seuil exact de 4 096 entrées ou en dessous, le scan est trié de
façon déterministe et les plafonds de collecte s’appliquent normalement : Go
retient au plus 256 candidats par répertoire et 512 au total; RubyGems conserve
son plafond de 4 096 spécifications. Si un répertoire Go dépasse la limite,
aucune commande `go version -m` n’est lancée pour ses entrées. Ce plafond borne
le nombre d’entrées traitées, pas la durée des appels du système de fichiers.
[Python 3.11 `os.scandir`](https://docs.python.org/3.11/library/os.html#os.scandir)
précise que l’ordre de l’itérateur est arbitraire.

### Réponses du service d’extensions GNOME

Le client Python peut transmettre une requête au curl système après une
erreur de transport. Sava contrôle les destinations de redirection et valide
toujours la compatibilité et le contenu ZIP avant installation. Un blocage
commun aux deux clients, par exemple une panne réseau du poste, reste
bloquant pour les extensions manquantes. Le détail des options de curl
figure dans son [manuel officiel](https://curl.se/docs/manpage.html).

Les réponses d’API de compatibilité et d’archive disposent chacune d’un budget
total de 60 secondes, compté depuis l’ouverture jusqu’à la fin de lecture. Le
délai existant de 20 secondes reste la limite d’une opération bloquante. Le
corps est lu par fragments de 64 Kio. Dans l’opener HTTPS officiel par défaut,
`_DeadlineSocketRaw` recalcule le temps restant avant chaque lecture réseau,
avant le parsing HTTP des lignes d’état et en-têtes, puis pendant la lecture du
corps. En CPython 3.11, `HTTPResponse.read1()` en mode chunked peut traiter la
ligne de taille et les trailers par plusieurs lectures internes avant de
rendre la main; dans cette voie officielle, chaque lecture utilise le même
budget restant, sans le réinitialiser. Les plafonds de taille restent
appliqués; le code vérifie toujours le HTTPS, l’hôte officiel et chaque
redirection, puis ferme la réponse même après une erreur. Une expiration
produit un diagnostic générique et l’extension rend GNOME `PARTIAL`; les autres
modules continuent.

Ce mécanisme borne les lectures socket surveillées, pas la durée absolue du
processus ou de chaque étape du système d’exploitation. DNS/résolveur,
connexion, négociation TLS, E/S noyau non interruptible (état `D`) ou latence
d’ordonnancement peuvent retarder le retour au code Python après l’échéance; au
prochain point de contrôle, une réponse expirée est rejetée génériquement. Le
paramètre `opener` injectable est un crochet de test : un opener personnalisé
peut bloquer pendant son propre `open()` avant le wrapping de sa réponse. La
garantie des en-têtes avant `begin()` décrit l’opener officiel par défaut.

Références : [`urllib.request` Python 3.11](https://docs.python.org/3.11/library/urllib.request.html)
décrit le timeout comme une durée en secondes par opération bloquante;
[`socket.settimeout`](https://docs.python.org/3.11/library/socket.html#socket.socket.settimeout)
porte sur les opérations socket bloquantes, et la
[source CPython 3.11 `HTTPResponse`](https://github.com/python/cpython/blob/3.11/Lib/http/client.py)
montre que `read()` délègue à son flux et que la lecture chunked peut parcourir
plusieurs fragments; `read1()` chunked peut traiter la ligne de taille et les
trailers par plusieurs lectures internes avant de rendre la main. L’opener
officiel surveille chacune de ces lectures socket avec le temps restant.

Chaque commande enfant `mise` reçoit `MISE_SAFE=1` et `MISE_NO_ENV=1` sans reprendre les valeurs de l’environnement parent. Ces réglages empêchent les commandes de Sava de charger l’environnement mise et ses hooks. Ils ne constituent pas une sandbox pour les scripts de construction associés aux versions/backends installés; le contenu des sources et toolchains reste soumis à la confiance accordée aux distributions de ces outils. Voir les [précautions de sécurité mise](https://mise.jdx.dev/security.html), la documentation des [environnements](https://mise.jdx.dev/environments/) et des [hooks](https://mise.jdx.dev/hooks.html).

Les allowlists vides Quadlet et systemd user sont intentionnelles : pour inclure
un fichier texte particulier, ajoutez son chemin exact à la clé du module
concernée et à `dotfiles.allow`. Les contrôles de chemin refusent les liens
symboliques et chaque contenu doit passer l’assainisseur et l’audit.

À la collecte, le HOME canonique est ouvert depuis `/` en parcourant chaque
composant avec `dir_fd`, `O_DIRECTORY` et `O_NOFOLLOW`; les chemins autorisés
sont ensuite lus relativement au descripteur final. Un parent symbolique ou
l’absence d’une primitive requise ferme la lecture sans repli par chemin
absolu. Les fichiers absents restent omis selon le comportement existant; les
allowlists, règles d’assainissement, autres collecteurs et dry-run ne changent
pas. Pour chaque fichier, le collecteur compare sur le même fd `st_dev`,
`st_ino`, `st_size`, `stat.S_IMODE(st_mode)`, `st_mtime_ns` et `st_ctime_ns`
avant et après lecture et vérifie que le nombre d’octets lus est exactement
`st_size`. Une longueur incomplète ou signature divergente omet ce seul
dotfile avec un motif générique, tandis que les autres continuent. Un
renommage du nom après ouverture peut livrer le contenu complet de l’ancien
inode si sa signature reste stable. Ce contrôle ne crée pas de snapshot
transactionnel; la résolution des horodatages varie selon le système de
fichiers et ne rend pas toute mutation concurrente observable. [Python 3.11
`os.fstat`](https://docs.python.org/3.11/library/os.html#os.fstat), [Linux
`inode(7)`](https://man7.org/linux/man-pages/man7/inode.7.html). [Python 3.11 `os.open`](https://docs.python.org/3.11/library/os.html#os.open),
[chemins relatifs à `dir_fd`](https://docs.python.org/3.11/library/os.html#paths-relative-to-directory-descriptors),
[`os.supports_dir_fd`](https://docs.python.org/3.11/library/os.html#os.supports_dir_fd),
[Linux `openat(2)`](https://man7.org/linux/man-pages/man2/openat.2.html).

À l’import, le moteur dotfiles ouvre les répertoires depuis un descripteur du
HOME, puis utilise des opérations fd-relatives avec `O_NOFOLLOW` pour examiner,
lire, sauvegarder et remplacer les destinations. Un échange ultérieur d’un
composant par un lien symbolique ne redirige donc pas ces opérations vers la
cible du lien. L’absence de `dir_fd` ou d’autres primitives POSIX requises
entraîne un échec générique fermé; aucun repli sur des écritures par chemin
n’est effectué. Les descripteurs gardent l’objet répertoire déjà ouvert : cette
mesure ne rend pas l’import transactionnel et ne garantit pas le confinement
contre tout renommage ou déplacement concurrent. [Python 3.11 `os`](https://docs.python.org/3.11/library/os.html)

Les marqueurs `{{HOME}}`, `{{USER}}`, `{{HOSTNAME}}`,
`{{FEDORA_VERSION}}` et les valeurs `{{XDG_*_HOME}}` sont remplacés en une
seule passe à partir du texte source. Un marqueur présent dans une valeur HOME
ou XDG insérée reste donc littéral; les valeurs fournies ne sont pas rescannées.
Si une valeur cible manque, le marqueur correspondant reste lui aussi dans le
texte. Sava n’applique pas d’échappement propre au format avant la substitution.
Pour `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME` et `XDG_STATE_HOME`,
les valeurs absentes, vides ou relatives sont ignorées et donnent les défauts
respectifs `~/.config`, `~/.local/share`, `~/.cache` et `~/.local/state`.
Chaque chemin absolu personnalisé est conservé exactement, sans résolution ni
normalisation, conformément à la [spécification XDG Base Directory
0.8](https://specifications.freedesktop.org/basedir/). [Python 3.11
`re.sub`](https://docs.python.org/3.11/library/re.html#re.sub).

Lorsqu’un fichier existant doit être remplacé, son backup conserve la signature
du descripteur source : `st_dev`, `st_ino`, `st_size`,
`stat.S_IMODE(st_mode)`, `st_mtime_ns` et `st_ctime_ns`.
Le plafond de taille existant s’applique à cette copie, qui est refusée si elle
est plus courte ou si cette signature change pendant la lecture. Juste avant
`os.replace`, le moteur compare par `stat` sans suivi de lien le nom de la cible
à cette signature. Une divergence fait échouer uniquement ce dotfile avec un
état générique; les autres entrées continuent. Le backup est créé avec `O_EXCL` et
son retrait après échec est autorisé seulement si son `dev`/`ino` correspond
toujours au descripteur créé. Si `fstat` du backup échoue, la cible n’est pas
remplacée et le cleanup laisse au besoin le fichier vide faute d’identité
confirmée; ses permissions demandées sont `0600`, éventuellement réduites par
l’umask. La précision des horodatages varie selon le système de fichiers : ces
signatures détectent les changements observables mais ne donnent pas un
instantané atomique. Une mutation après le dernier contrôle no-follow et avant
le remplacement reste possible. Le dry-run quitte avant la création du backup
ou d’un fichier de staging. [Python 3.11 `os.stat_result`](https://docs.python.org/3.11/library/os.html#os.stat_result), [Linux `inode(7)`](https://man7.org/linux/man-pages/man7/inode.7.html).

Les modes portables du manifeste sont `0600` et `0644`. L’import considère un
dotfile inchangé seulement si son contenu et `stat.S_IMODE` correspondent au
mode demandé; un écart de mode seul passe par le même backup et remplacement
atomique que tout autre changement. Le mode est fixé par `fchmod` sur le
descripteur du staging, sans chmod par chemin. Si cette opération échoue, la
cible n’est pas remplacée, l’entrée est `FAILED` avec un motif générique et
les autres dotfiles continuent. Une nouvelle importation d’un mode déjà
conforme ne crée pas de backup. Le dry-run n’applique ni mode ni écriture.
[Python 3.11 `stat.S_IMODE`](https://docs.python.org/3.11/library/stat.html#stat.S_IMODE), [`os.fchmod`](https://docs.python.org/3.11/library/os.html#os.fchmod).

Le staging est synchronisé avant son remplacement : un échec du `fsync` du
fichier conserve la cible précédente et fait échouer ce dotfile. Après un
`os.replace` réussi, le `fsync` du dossier parent est au mieux; son échec ne
transforme pas l’écriture déjà appliquée en `FAILED`. Selon le système de
fichiers, le nom remplacé peut ne pas être durable après une panne. [Python
3.11 `os.replace`](https://docs.python.org/3.11/library/os.html#os.replace),
[Linux `fsync(2)`](https://man7.org/linux/man-pages/man2/fsync.2.html).

Les autres inventaires plafonnés signalent aussi `PARTIAL` lorsqu’ils
tronquent des éléments : plus de 10 000 IDs d’extensions IDE, ou plus de
10 000 unités systemd/polices. Le nombre plafonné n’est jamais présenté comme
un inventaire complet.

## Ce qui ne devient jamais un artefact

Le manifeste ne contient pas de secrets, mots de passe, clés privées, cookies,
comptes ou credentials; ni données de projets ou dépôts, profils de navigateur
ou d’éditeur, médias, documents, modèles ou données applicatives, fichiers de
polices, images ou volumes de conteneurs. Les modules ne répercutent pas les
sorties brutes des commandes dans le manifeste, la console ou le rapport.
