# TECH-IND-002 — Environnements mutualisés
Statut : proposition technique à qualifier. Référence BaBanking #24, #40. 2027-01-01.

## ADR
Docker Compose comme socle initial, sans Kubernetes. Mutualiser les hôtes lorsque capacité et risques le permettent, jamais les secrets ni les données entre environnements. PROD isolée de DEV/INT/REC. Préproduction représentative de PROD. Angular/TypeScript pour interfaces; moteurs existants préservés.

| Environnement | Données | Porte de promotion |
|---|---|---|
| DEV | synthétiques | tests unitaires |
| INT | synthétiques interservices | contrats API et intégration |
| REC | jeux anonymisés ou synthétiques | verdict indépendant Sentinelle |
| PREPROD | jeux représentatifs sans données sensibles par défaut | smoke, restauration, rollback |
| PROD | données réelles isolées | autorisation sponsor et qualification |

## DCT
Projet Compose distinct par application et environnement; réseaux privés, volumes et identités distincts; aucun socket Docker exposé aux applications. Images non-root, versions et digests figés, healthchecks, limites CPU/mémoire, secrets hors Git, TLS aux frontières. PostgreSQL central seulement après ADR et benchmark; bases et rôles séparés, SQLite local si pertinent. Journaux structurés sans secrets; Atlas agrège métriques, Maestro orchestre promotions sans autorisation automatique, Citadel contrôle accès. Mercure et Regula : aucune émission réglementaire réelle en non-production; adaptateurs simulés, archives isolées. 

## Livraison
Construire une fois, promouvoir le même digest; SBOM, analyse dépendances et secrets, tests de contrats; migrations compatibles et sauvegarde restaurée avant promotion. Rollback image et procédure de restauration données documentés. Pas de dépense sans sponsor, pas de fusion ni déploiement sans qualification et autorisation.

## Backlog et acceptation
- ENV-01 inventaire hôtes, services, ports, dépendances et capacité mesurée.
- ENV-02 prototype Compose local : deux environnements isolés, healthchecks et démarrage reproductible.
- ENV-03 pipeline CI : digest, SBOM, tests, preuves.
- ENV-04 tests négatifs : accès inter-environnement, secrets, volumes, identités.
- ENV-05 sauvegarde/restauration et rollback chronométrés.
- ENV-06 profil Sentinelle et registre Atlas : verdict lié au SHA/digest.
- ENV-07 plan de capacité et coût : aucune commande ni abonnement sans sponsor.

## STG / STD
Tester redémarrage, indisponibilité dépendance, saturation, accès interdit, absence de secrets dans logs, restauration et rollback. Attendus : aucun mélange de données, refus par défaut, preuves horodatées, reprise vérifiée. Aucun test exécuté à ce stade. Les cinq environnements sont une cible, non des installations existantes. Dimensionnement et choix d'hébergement restent ouverts.
