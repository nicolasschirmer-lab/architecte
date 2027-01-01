# TECH-IND-006 — Incrément 4 : SAST ciblé, secrets et durcissement CI
Date : 01/01/2027. P0, PBI ouverte. Ticket [BA Banking #24](https://github.com/nicolasschirmer-lab/BaBanking/issues/24). Outils locaux Gitleaks, Semgrep, Bandit et parseurs JS externes non installés ; aucun téléchargement ni achat. L'outil `devsecops.deep_scan` renforce le préflight V0.1 sans le remplacer et sans l'annoncer comme analyse exhaustive.

## Contrôle
Python AST (résolution simple d'alias d'import, appels sensibles, shell, SQL dynamiques, vérification TLS). JS : analyse de syntaxe par Node --check sans exécution, indicateurs lexicaux de code dynamique, HTML, shell et TLS. Workflows : références non épinglées, événements privilégiés, permissions write et interpolation d'événement à revoir. Secrets : signatures étendues, littéraux génériques, URL avec credentials ; masquage de toute valeur reconnue dans le rapport. Pas de validation de la clé auprès d'un service externe. Les faux positifs restent tracés ; aucun reclassement automatique.
Commandes :
```sh
python3 -m unittest discover -s devsecops/tests -v
python3 -m devsecops.deep_scan --repo /chemin/depot --ref SHA
python3 -m devsecops.deep_scan --repo /chemin/depot --ref SHA --history
```
Le mode history examine les ancêtres atteignables des références sélectionnées, limite de 100 commits, 4 000 entrées, 48 Mio de blobs, 2 Mio par blob et plafonds de constats. Historique shallow/tronqué et limites explicitement marqués. Aucun balayage des autres refs, reflogs, contenus non suivis, archives décompressées ou historiques distants non disponibles. Le mode snapshots ne prétend pas couvrir l'historique ; aucune promotion automatique. Codes 0 (READY_FOR_FURTHER_CHECKS), 1 (REVIEW_REQUIRED), 2 (ERROR) ; qualification toujours NOT_GRANTED.

## Preuves locales exactes
14 tests préflight historiques + 24 nouveaux = 38/38 (signatures/masquage, AST/lexical, syntaxe sans exécution, ancien secret supprimé détecté sur historique synthétique, cap, binaire, symlink, limites, workflow). Python 3.12.16, Git 2.56.1, Node 24.24.0.
Quatre arbres source ont été reproduits et confirmés par SHA de tree Git : R84 3461adcb1decda52cbc6ac97d99591d1f1e2c101, R85 f6f20f876e4ac313973cb606833b6faa425c1568, PR37 b41267f2ea90cbf2e6561cbd91d4923929fb875f, PR38 c01cc667450cf46dfdc58f07ac268c83696e3005. Les commits locaux de matérialisation ne sont pas l'historique GitHub ; les trois versions historiques sont des snapshots distincts vérifiés. [Rapport JSON expurgé](tech-ind-006-deep-scan-evidence.json).

| Instantané | Fichiers réguliers parcourus | Constats à revoir | Binaires hors couverture texte/AST |
|---|---:|---:|---:|
| R84 | 173 | 17 | 2 |
| R85 | 173 | 17 | 2 |
| Pilote PR37 | 176 | 17 | 2 |
| Correctif PR38 | 177 | 11 | 2 |

9 Python, 68 JavaScript et 2 workflows analysés par arbre ; aucune erreur de syntaxe dans le périmètre analysé. Les deux PNG passent la recherche de signatures ASCII mais pas la couverture texte/AST. Aucun motif de jeton reconnu de haute confiance sur ces snapshots ; ne pas conclure à l'absence de secrets.

## Triage manuel du pilote
- **6 alertes littérales** : 3 états d'autorisation, 3 préfixes Bearer sans jeton codé en dur ; aucune valeur de clé réelle identifiée dans ces correspondances. Pas de règle d'exemption générale.
- **2 SQL dynamiques** : initialisation SQLite par concaténation de chaînes de schéma et constantes numériques (baseline.py:143 et store.py:129) ; pas d'entrée utilisateur identifiée sur ces deux sites. Ne vaut pas audit des requêtes globales.
- **3 emplacements HTML** : editor.js:1, finance-ui.js:17, toolbox.js:19. Deux gabarits fixes ; le dernier assemble métriques, nombres formatés et messages via helpers d'échappement. Aucune injection démontrée ; ajouter tests négatifs navigateur ciblés, ne pas déclarer la sécurité de tous les sinks.
- **6 références CI non épinglées** (4 actions officielles) : constat confirmé, quatre tags v5 résolus et vérification de commit GitHub vraie. [PR corrective #38](https://github.com/nicolasschirmer-lab/BaBanking/pull/38) commit aa5a0f1cd6cc67ca2c22936bc7fd5615d4a57015 : références SHA complètes 6/6, checkout sans persistance des credentials, permissions minimales préservées ; recontrôle 0 occurrence non épinglée. 174/174 JS et 61/61 Python/SQLite, aucun changement de registre, lock ou SBOM. CI réelle non exécutée, pas de qualification transférée du SHA PR37.

## Limites / suite
Aucun SAST JavaScript complet, analyse de flux interprocédurale, scanner spécialisé de secrets, historique GitHub intégral ni audit CVE exécuté. Les 11 constats restant ne sont pas 11 vulnérabilités avérées ; triage documenté et tests de sécurité supplémentaires exigés. Le profil indépendant Sentinelle PR6 est épinglé à PR37, à réviser pour PR38 avec une nouvelle preuve, sans modifier R84. Toujours NO_GO exploitation. Aucune dépense, fusion, modification du registre opérationnel, ni déploiement.
