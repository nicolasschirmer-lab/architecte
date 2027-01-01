# TECH-IND-006 — Audit initial et prototype V0.1
Date : 01/01/2027. P0, sprint 2. PBI en cours, non clôturée.
Référence : https://github.com/nicolasschirmer-lab/BaBanking/issues/24

## Inventaire vérifié (branches, non exhaustif)
Lecture directe des listes de workflows et des fichiers pertinents aux commits indiqués. Pas d'audit des paramètres de sécurité GitHub, secrets, quotas ou protections de branches.

| Dépôt / référence | Constat |
|---|---|
| BaBanking `d89814d59c59b193c7b16c8e0cb1233751d0aad7` (R84) et `a968fd53d4d42d192e33ab899f607ca499271959` (R85) | Deux workflows de régression et navigateur ; permissions contents:read ; Playwright installé sans lockfile, NPM root sans dépendances déclarées (R84). Pas de contrôle secrets/SAST/SBOM/SCA identifié dans les deux workflows lus. |
| Maestro `1b466cbb97eae52d2eff340ce1ecaab047218e93` | Dépôt de migration / documentation, pas de répertoire workflows à ce SHA. Code historique sur BaBanking convergence `0600db0067f8dfabc3bca633d471c449dfacc3d6` : 9 workflows listés, Angular et Architecte lus ; build/test/e2e et reçus existent, Angular recrée un lockfile s'il est absent et utilise --no-audit. |
| Architecte `457ffa93e0ae22f9d36499e1881070491779638e` | Trois fichiers (README et deux backlogs), pas de workflows ; aucun doublon de PBI créé. |
| Éclaireur `1415f8a6ada1a0980ee433c8addcabea0a82d387` | Branche migration : README/backlog, aucun workflow listé ; ne préjuge pas des intégrations historiques. |
| Sentinelle `cbf3cc0ca929a27f2663ad020d514142be43ef5b` et `50dd73bba65c61fbe0137ba889ff914aade5aa28` | Qualification de candidats épinglés Atlas/Mercure/Modelion/BABA ; npm ci --ignore-scripts ; contrôles de provenance et rapports. Pas de scan général des vulnérabilités/SBOM ou de secrets identifié dans les workflows lus. |
| Citadel `1a4b8099a5d98174f0ca69318957d36f8acb9a4b` et `c922dc39d05e8ad03a2554ecab331145a6488d90` | Branche S0 documentaire ; branche backend-liveness : deux workflows tests, npm audit seuil high et isolation PostgreSQL ; contrôles sécurité existants à conserver. |
| Atlas `29e9061e258d1ad73799a53d8e2db99c529c9e4a` | CI npm ci, check, npm audit --audit-level=high et artefact Angular. |

Tous les workflows lus utilisent des actions référencées par tag majeur et non exclusivement par SHA intégral. Recommandation : évaluer et épingler versions de confiance après revue. Les conclusions sont spécifiques aux fichiers lus, pas une déclaration d'absence à l'échelle de chaque dépôt.

## Éléments implémentés
Préflight Python/Git pur standard : scan de quelques signatures de secrets et fichiers sensibles, suivi des objets non analysés, cohérence déclarations/lock npm v2/v3, inventaire partiel sans URL de registre, preuve SHA/arbre, refus de se prononcer sur une livraison. Pas de scan CVE ni SAST, aucun SBOM normalisé généré.

## Preuves locales
Python 3.12.16 ; Git 2.56.1.
`python3 -m unittest discover -s devsecops/tests -v` : 14/14 tests synthétiques réussis (instantané immuable, secret masqué, fichier exemple, binaire/limite, lien, lock, inventaire, workspace, erreur JSON, SHA antérieur, mauvais ref, masquage chemin et codes CLI).
Reconstitution par le connecteur des trois blobs du dépôt Architecte à `457ffa93e0ae22f9d36499e1881070491779638e` : chaque SHA blob concorde, arbre Git local `05495f3668ccadc6fa2331fc58eb6257a2dd89b7` identique au commit d'origine. Le contrôle a lu cet arbre via un commit local de reconstitution, 3 fichiers, aucun constat ni objet omis, état READY_FOR_FURTHER_CHECKS. Ce n'est pas un verdict sur la sécurité réelle du dépôt ni une analyse historique.

## Reste à faire
Pilote prospectif sur SHA de BA Banking Assistant (hors R84 active), lock reproductible de Playwright, signatures de secrets étendues, SAST/SCA et sources de vulnérabilités maintenues, SBOM CycloneDX/SPDX et preuve du lien à l'artefact, procédures de traitement, CI et qualification indépendante Sentinelle. Étendre l'audit aux autres projets du portefeuille et aux paramètres GitHub accessibles ; ne pas déduire une absence d'un 404.
Verdict : GO prototype local sur périmètre testé ; NO-GO exploitation et NO-GO clôture PBI. Aucune fusion, aucun déploiement, aucun nouveau workflow automatique.

## Complément — incrément 4
[Analyse statique ciblée, secrets et correctif CI](TECH-IND-006-deep-scan.md) : 38/38 tests locaux Architecte, quatre arbres BABA vérifiés, six références d'actions corrigées sur un nouveau candidat, aucun secret littéral confirmé par ce contrôle limité. SAST complet, historique distant et qualification indépendante restent en attente.
