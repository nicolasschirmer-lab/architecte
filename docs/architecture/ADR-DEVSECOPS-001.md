# ADR-DEVSECOPS-001 — Contrôle transverse préalable (TECH-IND-006)
Date : 01/01/2027. Statut : candidat, recette indépendante à réaliser.

## Décision proposée
Architecte maintient une politique commune, sans imposer Angular aux moteurs. Les profils par projet décrivent les écosystèmes, les sources et les contrôles requis. Un contrôle hors ligne est introduit avant les outils spécialisés ; il analyse exclusivement un instantané Git résolu sur un SHA, ne requiert ni installation de dépendances ni secrets ni service externe. Il n'autorise jamais une livraison.

## Contrat V0.1
- Exécution : `python3 devsecops/preflight.py --repo /chemin/depot --ref SHA`.
- Codes : 0 = READY_FOR_FURTHER_CHECKS (pas de veto détecté dans le périmètre étroit), 1 = REVIEW_REQUIRED (constat ou objet non analysé), 2 = ERROR ; toute erreur d'exécution ou rapport absent bloque l'usage de ce contrôle.
- Rapport JSON : version de schéma, commit et arbre, nombre de blobs réguliers, constats avec emplacement et sans valeur de secret, objets non analysés, inventaire npm partiel, limites.
- Lecture des objets Git sans suivre liens symboliques ni exécuter le code cible; aucune lecture des fichiers non commités. Fichiers binaires, trop grands et types de dépendances non pris en charge exigent revue. Pas de liste blanche automatique.
- Seules quelques signatures de secrets sont reconnues. Ce n'est pas un remplacement de Gitleaks ou d'une analyse d'historique, SAST, SCA ou SBOM conforme. Ne pas publier des rapports contenant des données sensibles sans revue.

## Pipeline cible
1. Épingler source et outils de confiance sur SHA ; permissions minimales, checkout sans persistance des credentials, pas d'exécution privilégiée d'un code non qualifié.
2. Préflight et revue de ses constats. Vérifier lockfiles et installation reproductible. Éviter la création de lockfiles pendant la CI ; documenter les exceptions.
3. Analyse de secrets complète (historique selon périmètre), SAST, SCA sur dépendances et vulnérabilités ; inventaire SBOM standard (CycloneDX ou SPDX) lié à l'artefact. Évaluer les outils gratuits et leurs licences, versions et provenance avant adoption. Toute indisponibilité, erreur, base de vulnérabilités périmée ou résultat incomplet signifie « non qualifié », jamais PASS.
4. Exécuter non-régression et tests d'isolation ; stocker preuves limitées, sans données client, signées/associées au SHA et au périmètre dans le registre. Escalader tout secret potentiel sans recopier sa valeur ; révocation/rotation si confirmé, et traitement de l'historique avec autorisation. Les vulnérabilités hautes/critiques exigent remédiation ou décision de risque explicite, tracée, bornée.
5. Éclaireur exécute les scénarios, Sentinelle vérifie indépendamment contrôles et preuves ; Maestro orchestre, Atlas supervise, BA Banking Assistant enregistre la qualification. Aucun score IQC certifié ni fusion/déploiement du fait du préflight.

## Déploiement progressif
Pilote sur copie du candidat BA Banking Assistant, pas sur la branche R84 utilisée en REC. Conserver les CI existantes. Étendre à Citadel et Atlas, puis aux autres projets par profil. Aucun déclencheur GitHub Actions ajouté par cet incrément ; pas de job supplémentaire, achat ou abonnement engagé. Avant activation, vérifier quotas et obtenir accord sponsor pour tout engagement financier.

## Incrément V0.2 — analyse locale complémentaire
01/01/2027 : module `devsecops.deep_scan` centralisé dans Architecte. Analyse AST Python ciblée, syntaxe JS Node sans exécution du code candidat et indicateurs lexicaux JS/workflow, signatures de secrets étendues et littéraux potentiels masqués. Lecture objets Git, bornes de fichiers/octets/commits/constats, sélection de snapshots ou ancêtres atteignables avec limites explicites. Le rapport est un contrôle de revue, pas une preuve SAST exhaustive ou de validité de secrets. Aucune exclusion générale des fixtures ; qualification indépendante et outils spécialisés restent requis. [Rapport](../qa/TECH-IND-006-deep-scan.md) et candidat BABA PR #38 (épinglage CI) ; Sentinelle doit reprovisionner le profil sur le nouveau SHA, pas transférer un visa.
