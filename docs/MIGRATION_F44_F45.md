# Migration Fedora 44 vers Fedora 45

Ce document décrit le transfert déclaratif d’une configuration depuis Fedora
44 ou Ultramarine 44 vers Fedora 45, Ultramarine 45 ou un autre système Fedora
dérivé pris en charge. Sava restaure des logiciels et réglages; il ne réalise
jamais la mise à niveau du système d’exploitation.

## Détection de la distribution cible

Sava lit les champs `ID`, `ID_LIKE` et `VERSION_ID` d’`/etc/os-release`. Il
reconnaît Fedora, Ultramarine et les distributions qui déclarent Fedora dans
`ID_LIKE`; le nom de distribution n’a donc pas besoin d’être exactement
`fedora`. La cible doit être Fedora ou un dérivé Fedora en version 44 ou plus
récente. `SAVA_TARGET_FEDORA_VERSION` permet de fournir la version lorsque la
famille Fedora est reconnue mais que `VERSION_ID` manque; cet override ne
remplace pas la détection de la famille.

Les listes de paquets sont résolues sur la cible sans figer les versions de la
source. Les références aux chemins du domicile et à la version Fedora source
sont neutralisées par `{{HOME}}` et `{{FEDORA_VERSION}}` avant l’export.

## Dépôts DNF5 en Fedora 45

Fedora 45 déplace les fichiers de dépôts fournis par la distribution vers
`/usr/share/dnf5/repos.d`. DNF5 charge plusieurs répertoires, dont
`/etc/yum.repos.d`, `/etc/distro.repos.d` et `/usr/share/dnf5/repos.d`; regarder
uniquement `/etc/yum.repos.d` ne décrit donc plus les dépôts actifs. La liste
et la configuration effective doivent être demandées à DNF5 avec
`dnf5 repo list` et `dnf5 --dump-repo-config=ID`.
[Le changement Fedora 45](https://fedoraproject.org/wiki/Changes/RelocateRpmRepoConfigsToUsr)
la [commande repo DNF5](https://dnf5.readthedocs.io/en/latest/commands/repo.8.html)
et la [configuration DNF5](https://dnf5.readthedocs.io/en/latest/dnf5.conf.5.html)
documentent ces répertoires et l’inspection de la configuration effective.

Sava lit l’inventaire et la configuration effective DNF5; il ne recopie pas
les fichiers `.repo` fournis par Fedora. Il n’active pas automatiquement un
dépôt tiers non vérifié et n’accepte pas de nouvelle clé GPG. Les transactions
de paquets gardent la vérification des signatures et utilisent les dépôts
Fedora dont la configuration et les clés locales peuvent être vérifiées.
`install.sh` suit le même principe pour ses prérequis.

## Particularités Ultramarine 45

Ultramarine 45 remplace `system76-scheduler` par `scx-scheds`, ne fournit plus
d’images Budgie et expose la commande
`um system-version-upgrade`. Ces changements sont propres à la distribution;
les [différences Ultramarine/Fedora](https://wiki.ultramarine-linux.org/en/release/diff-fedora/)
et les [consignes de mise à niveau Ultramarine 45](https://wiki.ultramarine-linux.org/en/release/45-upgrades/)
les décrivent. Sava ne traduit pas `system76-scheduler` en `scx-scheds`. Si le
manifeste contient le paquet source absent de la cible, DNF5 traite les autres
paquets disponibles et rapporte `PARTIAL`; Sava n’active aucun dépôt tiers
pour contourner cette différence. Sava ne remplace pas automatiquement le
choix de variante Budgie et n’exécute jamais `um system-version-upgrade`,
`dnf system-upgrade` ou une commande de mise à niveau du système.

Fedora 45 adopte également oo7 comme fournisseur Secret Service par défaut
pour les environnements GNOME concernés. Ce changement est recensé dans le
[Fedora 45 ChangeSet](https://fedoraproject.org/wiki/Releases/45/ChangeSet).
Sava n’exporte ni trousseau, ni compte, ni credential, ni secret; il n’effectue
aucune migration du trousseau GNOME Keyring vers oo7. La migration de ces
données doit rester dans les mécanismes dédiés de la distribution et de ses
applications.

## GNOME 50 vers GNOME 51

Pour Fedora Workstation, les paquets officiels indiquent GNOME Shell 50.6 sur
Fedora 44 et 51.2 sur Fedora 45 au moment de cette documentation. Une variante
peut distribuer une autre version; Sava lit donc la version réelle de la cible
avant de traiter ses extensions. Voir le tableau des versions du
[paquet GNOME Shell Fedora](https://packages.fedoraproject.org/pkgs/gnome-shell/gnome-shell/).

Pour les extensions GNOME, Sava compare l’UUID exporté à la version de GNOME
Shell détectée sur la cible. Il consulte le service officiel
[GNOME Extensions](https://extensions.gnome.org/), ne conserve que les versions
déclarées compatibles et vérifie aussi la
métadonnée `shell-version` de l’archive avant installation. Ce champ déclare
les versions Shell prises en charge selon le
[guide des extensions GNOME](https://gjs.guide/extensions/overview/anatomy.html).
Si aucune version
compatible n’est publiée, si la cible ne peut être déterminée ou si le
téléchargement échoue, l’extension est omise et le module est signalé
`PARTIAL`; les réglages indépendants continuent. Les sources privées
d’extensions ne sont pas importées.

## Procédure

1. Sur la source F44, lancez `./export.sh --dry-run`, puis `./export.sh`.
2. Transférez le dossier autonome, y compris `sava-manifest.json`, vers la
   cible F45.
3. Sur la cible, lancez `./import.sh --dry-run` et examinez
   `RESTORE_REPORT.md`.
4. Lancez `./import.sh` pour appliquer les éléments disponibles. Les modules
   qui requièrent une autorisation système sans `sudo -n` sont ignorés ou
   partiels; Sava ne demandera pas de mot de passe.

Les scripts lancent toujours `install.sh` en premier. Aucun de ces passages ne
met à niveau Fedora ou Ultramarine; il s’agit uniquement d’exporter et de
restaurer une configuration déclarative.
