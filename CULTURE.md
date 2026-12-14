# ADN du projet Sava

## Mission

Sava transfère la configuration utile d’un poste Fedora ou dérivé de Fedora
vers un autre ordinateur à l’aide du même dossier autonome et d’un manifeste
JSON déclaratif. Il vise notamment les migrations entre versions Fedora, sans
copier les données qui appartiennent aux applications ou à la personne.

Le [cahier des charges](CAHIER_DES_CHARGES.md) définit les exigences produit.
Le [README](README.md) décrit l’utilisation et les limites visibles. Les
[bonnes pratiques](docs/BONNES_PRATIQUES.md) donnent les choix techniques et
leurs références.

## Invariants

- **Un état portable et déclaratif.** L’export publie un manifeste versionné,
  déterministe, après assainissement et audit. Il exprime des logiciels et des
  réglages, pas une suite opaque de commandes. Les tableaux conservent leur
  ordre lorsque leur sémantique en dépend.
- **Le dossier fonctionne seul.** Scripts, politiques, configurations, tests
  et documentation voyagent ensemble. L’exécution ne dépend pas du dépôt Git
  de développement. Python n’a pas de dépendance externe.
- **La vie privée passe avant l’exhaustivité.** Aucun secret, compte, identité,
  cookie, trousseau, clé, jeton, profil applicatif, historique, cache,
  document, média, modèle, image ou volume de données n’est transféré. La
  collecte suit des chemins et des formats explicitement autorisés; elle ne
  parcourt pas le HOME pour découvrir des fichiers.
- **Les lancements ne demandent pas d’action en cours d’opération.**
  `export.sh` et `import.sh` démarrent par `install.sh`, n’attendent pas de
  saisie, ferment l’entrée standard des commandes enfants et n’exigent pas de
  mot de passe. Les droits indisponibles deviennent un état explicite.
- **La sécurité échoue fermée.** Valider et assainir avant publication ou
  écriture; borner les entrées; utiliser des chemins sûrs; sauvegarder un
  fichier existant avant de le remplacer; ne jamais imprimer de contenu privé
  dans un diagnostic. Une entrée non sûre est refusée même si cela réduit la
  couverture restaurée.
- **Les erreurs n’effacent pas le progrès indépendant.** Un outil absent ou
  une incompatibilité est `SKIPPED` ou `PARTIAL` avec une explication
  générique. Les modules indépendants continuent. Une erreur de sécurité ou
  d’intégrité ne devient jamais un succès silencieux.
- **Les opérations répétées convergent.** Exporter un état inchangé produit le
  même manifeste. Réimporter un état déjà appliqué ne le modifie pas. Les
  valeurs propres à la machine source sont neutralisées ou omises; on ne les
  remplace pas par une supposition telle que `latest`.
- **La simulation est pure.** `--dry-run` montre le plan sans modifier le
  système, le manifeste, les backups, les rapports ou le dépôt.
- **Les limites sont visibles.** Toute omission pertinente, limite de
  plateforme ou comportement non reproduit est documenté et représenté dans
  l’état du module.

## Choisir une évolution

Une proposition doit répondre à un besoin réel d’export ou de restauration de
configuration. Elle doit préciser les plateformes concernées, les données
lues et écrites, les effets de bord, les cas absents/incompatibles, la manière
de rester non interactive, le signalement des omissions et les tests isolés
possibles.

Rejeter une proposition qui transfère des données applicatives ou des secrets,
élargit une collecte sans allowlist, introduit une action interactive, masque
une erreur, rend le dry-run avec effets de bord, choisit silencieusement une
valeur différente, supprime une sauvegarde, ajoute une dépendance sans besoin
fort ou élargit Sava au-delà de la migration de configuration d’un poste
Fedora.

Noter chaque proposition sur une échelle de 1 à 10 :

- **I — Impact** : valeur pratique pour l’export/import et la migration.
- **A — Alignement ADN** : respect des invariants ci-dessus.
- **E — Effort** : coût de conception, mise en œuvre, maintenance et validation.

Rejeter toute proposition avec **A < 5**. Pour les autres, calculer
**S = (I × A) / E** et examiner les scores les plus élevés d’abord. Le score
guide le choix; il ne justifie jamais une exception de sécurité ni une
fonctionnalité sans besoin concret.

## Valider une évolution

- Couvrir les entrées valides, absentes, malformées, trop grandes, sensibles
  et incompatibles par des fixtures temporaires; ne pas lire le HOME réel pour
  tester.
- Vérifier le refus avant tout effet de bord, l’isolation des modules, le
  backup, l’idempotence et la pureté du dry-run selon le changement.
- Valider les scénarios Fedora source/cible et les versions explicitement
  prises en charge. Une E2E non exécutée faute d’environnement ne compte pas
  comme réussie.
- Mettre à jour README et limitations lorsque le comportement visible ou la
  couverture change; citer les sources primaires pour les faits externes.

## Benchmarks

Comparer des idées et des garanties, jamais des blocs de code à recopier.
Consigner la source consultée, sa date, sa licence et la différence de besoin
entre l’outil comparé et Sava dans [BENCHMARKS.md](BENCHMARKS.md). Réévaluer
les sources avant d’en tirer une conclusion, car pratiques, versions et
licences peuvent changer.
