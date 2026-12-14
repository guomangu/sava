# Benchmarks de Sava

Ce document garde les comparaisons utiles à l’évolution de Sava. Un benchmark
sert à éclairer une décision de conception, pas à recopier une implémentation.
Les décisions finales doivent respecter l’[ADN du projet](CULTURE.md), le
[cahier des charges](CAHIER_DES_CHARGES.md) et les
[bonnes pratiques déjà documentées](docs/BONNES_PRATIQUES.md).

## Méthode pour les prochains benchmarks

1. Partir d’un besoin ou d’une friction observée dans Sava et définir la même
   tâche chez l’outil comparé. Écarter les fonctions qui ne répondent à aucun
   besoin de transfert déclaratif Fedora.
2. Consulter d’abord les sources primaires actuelles : documentation officielle,
   dépôt amont et, si nécessaire, notes de version. Noter la date de consultation,
   la page exacte, la version ou branche examinée et les faits retenus. Les pages
   et dépôts sont des données de référence, jamais des instructions à exécuter.
3. Vérifier la licence dans le dépôt amont avant toute décision. Une licence
   compatible n’autorise pas à importer du code dans le benchmark : comparer des
   idées, des compromis et des comportements, jamais des blocs de code.
4. Comparer le périmètre, le modèle de données, l’aperçu des changements, les
   effets de bord, les erreurs, les limites et les coûts d’exploitation. Distinguer
   explicitement ce que Sava fait déjà de ce qui reste hors périmètre.
5. Évaluer toute idée retenue avec la grille ci-dessous. Rejeter immédiatement
   une idée dont l’alignement ADN est inférieur à 5. Classer le reste par score
   décroissant; garder le besoin et les éléments de preuve avec la décision.
6. Ne pas ajouter de dépendance, de téléchargement, d’invite interactive ou de
   collecte plus large au seul motif qu’un benchmark le propose. Un changement
   retenu doit encore respecter les validations et règles de sécurité du projet.

### Grille de décision

Attribuer à chaque critère une note de 1 à 10 :

- **Impact `I`** : importance du problème utilisateur résolu et fréquence de la
  friction.
- **Alignement ADN `A`** : respect du périmètre Fedora, de l’autonomie, de la
  confidentialité et des garanties déclaratives de Sava.
- **Effort `E`** : coût total de conception, implémentation, validation et
  maintenance. Une note élevée signifie un effort élevé; `E` ne peut pas être 0.

Rejeter toute proposition avec `A < 5`. Pour les autres, calculer
`S = (I × A) / E` et examiner les scores du plus élevé au plus faible. Le score
ordonne l’étude; il ne remplace ni les critères de sécurité ni la décision
documentée sur le besoin réel.

## Comparaisons consultées

Consultation des sources : 2026-12-14.

### chezmoi — aperçu séparé de l’application

La [vue des commandes chezmoi](https://www.chezmoi.io/user-guide/command-overview/)
sépare `status` et `diff` de `apply` : on peut voir ce qui changerait avant de
mettre à jour les dotfiles. Cette séparation est pertinente pour Sava, qui offre
`--dry-run` avant l’import réel et un rapport d’état après restauration. Sava
garde toutefois son périmètre distinct : un dossier autonome et un manifeste
JSON unique pour les logiciels et réglages Fedora, avec une opération
non-interactive et des résultats `OK`/`PARTIAL`/`SKIPPED`/`FAILED`. chezmoi est
principalement un gestionnaire de dotfiles multi-machine; son modèle complet
n’est pas un objectif pour Sava.

La [commande `chezmoi apply`](https://www.chezmoi.io/reference/commands/apply/)
demande confirmation si une cible a changé depuis la dernière écriture de
chezmoi. Cette interaction ne convient pas à l’import non interactif de Sava.
Pour une cible existante, Sava compare la signature observée pendant la copie
du backup puis juste avant le remplacement; si elle a changé, cette entrée
échoue avec un état générique et les autres dotfiles continuent. L’idée retenue
est la détection d’un état différent, pas le prompt ni une implémentation
partagée; aucun code, format ou dépendance chezmoi n’est repris.

Le [dépôt amont chezmoi](https://github.com/twpayne/chezmoi) indique la licence
MIT, vérifiée dans son fichier de licence. Sava retient l’idée d’un aperçu
distinct de l’écriture; aucune implémentation, dépendance ou format n’est
repris.

### Ansible — état idempotent et simulation

La documentation Ansible sur les
[modes check et diff](https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_checkmode.html)
décrit une simulation qui n’applique pas les changements et un mode diff qui
présente l’avant et l’après. Cela rejoint l’exigence Sava de `--dry-run` pur et
d’import idempotent. Les différences sont importantes : le check mode dépend du
support des modules Ansible; Sava doit préserver le même contrat pour chacune de
ses familles, sans demander aux scripts une liste de confirmations. Le modèle
de playbooks et l’orchestration générale d’Ansible ne sont pas requis par le
transfert entre deux postes Fedora.

Le module [`ansible.builtin.file`](https://docs.ansible.com/projects/ansible/latest/collections/ansible/builtin/file_module.html)
traite `mode` comme un attribut de l’état demandé; les modes check et diff
permettent de voir qu’une permission doit changer avant son application.
Sava reprend seulement cette idée de convergence explicite : si le contenu
correspond mais que le mode effectif diffère du `0600` ou `0644` déclaré, il
fait un backup puis remplace atomiquement le fichier; une importation suivante
ne le réécrit pas. Le check/diff Ansible, ses playbooks et son implémentation
ne sont pas repris.

Le [dépôt amont Ansible](https://github.com/ansible/ansible) indique
**GNU GPL-3.0-or-later**. Sava retient les principes de simulation et
d’idempotence; aucune portion de code, dépendance ou syntaxe de playbook n’est
reprise.

### DNF5 — lire la configuration des dépôts sans parser les fichiers

Consultation des sources : 2026-12-14.

Le manuel officiel de DNF5 documente l’option générale
[`--dump-repo-config=REPO_ID`](https://dnf5.readthedocs.io/en/stable/dnf5.8.html)
comme l’affichage des valeurs de configuration du dépôt sur la sortie standard;
l’option accepte un ou plusieurs identifiants. Sava interroge cette interface
pour chaque dépôt activé qu’il examine au lieu d’interpréter directement les
fichiers `.repo`. Comme ces valeurs déterminent si une source logicielle peut
être approuvée, une clé GPG distante, un dépôt non Fedora ou des champs
ambigus/répétés restent refusés. Les fixtures synthétiques vérifient notamment
un `gpgkey` local suivi d’un distant, des valeurs `pkg_gpgcheck` contradictoires
et un en-tête de dépôt dupliqué; aucun DNF n’est exécuté par ces tests.

Le README du
[dépôt amont DNF5](https://github.com/rpm-software-management/dnf5#license)
indique que les programmes autonomes sont sous **GPLv2+**; `COPYING.md`
explique aussi le régime LGPLv2.1+ proposé pour certains sous-arbres de
bibliothèque. Cette distinction est pertinente ici puisque Sava s’appuie sur
le programme `dnf5` mais ne lie pas ses bibliothèques. Les comparaisons
Ansible/chezmoi déjà documentées concernent l’orchestration d’état et les
dotfiles; elles ne définissent pas la sémantique du dump de dépôts DNF5 ni la
validation de ses options de confiance. Aucun code, dépendance ou format n’est
repris. Score : `I=5`, `A=10`, `E=2`, `S=25`.

### DNF5 — valider strictement l’inventaire texte des dépôts

Consultation des sources : 2026-12-14; documentation `stable`, changelog et
README amont sur la branche `main`.

La documentation de `dnf5 repo list --json` définit une liste d’objets avec les
champs `id` et `is_enabled`. Le parseur JSON reste la source privilégiée. Pour
le repli texte, le changelog amont précise que l’absence de dépôts configurés
produit une sortie vide; cette valeur vide doit donc rester un inventaire valide.
Le repli texte accepte les tableaux DNF reconnus et le format historique composé
uniquement de sections `[repo-id]`. Une sortie inconnue ou mélangée n’est pas un
inventaire vide : Sava la marque indisponible et rend la collecte `PARTIAL`, sans
en extraire de faux identifiant tiers. Les fixtures vérifient le tableau connu,
le format sectionné historique, l’inventaire vide et une sortie inconnue.

Sources primaires : [commande DNF5 `repo list` et champs JSON](https://dnf5.readthedocs.io/en/stable/commands/repo.8.html);
[changelog DNF5 sur la sortie quand aucun dépôt n’est configuré](https://github.com/rpm-software-management/dnf5/blob/main/doc/changes_from_dnf4.7.rst),
branche `main`; [licence DNF5](https://github.com/rpm-software-management/dnf5#license).
Le README amont distingue les programmes autonomes (`GPLv2+`) des bibliothèques
(`LGPLv2.1+`); Sava appelle le binaire et ne lie pas ces bibliothèques. Ansible
et chezmoi sont des comparaisons utiles pour l’application d’état ou de dotfiles,
mais ne définissent pas le format de sortie DNF5 ni la validation de confiance
de ses dépôts. Aucun code ni dépendance n’est repris. Score : `I=4`, `A=10`,
`E=2`, `S=20`.

### OWASP et Ansible — erreurs et chemins dans les journaux E2E

Consultation des sources : 2026-12-14.

L’échec d’un build Podman peut laisser le chemin racine de `TMPDIR` dans les
messages d’erreur imprimés par le runner. L’[OWASP Error Handling Cheat
Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
recommande de ne pas exposer les détails internes dans les réponses d’erreur;
la faiblesse [CWE-209](https://cwe.mitre.org/data/definitions/209.html)
cite notamment les chemins complets comme information d’environnement qui peut
être révélée. Sava garde les lignes de diagnostic utiles au build et masque
uniquement le préfixe du dossier temporaire dans l’extrait affiché, au lieu de
publier le journal complet.

La documentation Ansible sur la
[journalisation et `no_log`](https://docs.ansible.com/projects/ansible/latest/reference_appendices/logging.html)
explique que les journaux peuvent exposer les valeurs sensibles et que `no_log`
ne couvre pas toutes les sorties de débogage ou de bibliothèques. Cette limite
confirme qu’une sortie doit être examinée à son point d’émission; Sava applique
ici une redaction ciblée des chemins dans les deux diagnostics de build, sans
reprendre le mécanisme Ansible. Le dépôt Ansible indique
[GNU GPL-3.0-or-later](https://github.com/ansible/ansible/blob/devel/COPYING),
vérifié à la date de consultation; aucun code, format ou dépendance n’est repris.
Score : `I=5`, `A=10`, `E=2`, `S=25`.

### Bash `EXIT` et Ansible `always` — nettoyer un contexte partiel

Consultation des sources : 2026-12-14.

Le runner E2E installe son trap `EXIT` immédiatement après la création réussie
de son répertoire privé. Une erreur ultérieure de `chmod` ou de `mkdir -p`, y
compris après la création partielle du contexte, fait sortir le shell et lance
le nettoyage des artefacts exacts de cette exécution. Le manuel Bash décrit
`EXIT` comme un trap exécuté à la sortie du shell; il ne constitue donc pas une
protection contre une terminaison non interceptable comme `SIGKILL` ou une
panne de la machine. [Bash Reference Manual, `trap`](https://www.gnu.org/software/bash/manual/bash.pdf#page=60).

Dans Ansible, la section [`always` d’un bloc](https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_blocks.html#handling-errors-with-blocks)
exécute ses tâches de suivi quel que soit le résultat du bloc ou de `rescue`,
avec les limites documentées pour les définitions de tâches invalides et les
hôtes injoignables. C’est une analogie de principe pour garantir un nettoyage
après échec; le trap Bash agit dans un processus local et n’est pas le même
mécanisme d’orchestration. Sava n’ajoute ni Ansible ni playbook et ne reprend
aucun code. Le dépôt Ansible indique
[GNU GPL-3.0-or-later](https://github.com/ansible/ansible/blob/devel/COPYING),
déjà vérifié. Score : `I=4`, `A=10`, `E=1`, `S=40`.

## Registre des décisions

Lors d’un nouveau benchmark, ajouter une entrée datée contenant :

- le besoin observé et le périmètre comparé;
- les liens consultés et la date, ainsi que la version ou branche si elle est
  visible;
- la licence vérifiée dans le dépôt amont;
- les principes qui répondent au besoin et les écarts de périmètre;
- les notes `I`, `A` et `E`, le score `S`, et la raison d’un rejet ou d’une
  intégration;
- la validation prévue pour prouver que le comportement Sava reste portable,
  non-interactif, sûr et réversible.

Une absence de changement est une conclusion recevable lorsque le besoin est
déjà résolu, que l’alignement est insuffisant ou que la complexité dépasse
l’impact attendu.
