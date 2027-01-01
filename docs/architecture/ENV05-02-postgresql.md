# ENV05-02 PostgreSQL
Prototype de sauvegarde logique pg_dump/pg_restore sur deux instances jetables, sans ports publics, données synthétiques, vérification checksum et préservation source. Exécuter uniquement sur runner autorisé et isolé: sh prototypes/env-05/postgres/verify.sh. Images à épingler par digest avant qualification. Mot de passe fictif, non réutilisable en production.
## PITR cible (non implémenté)
Sauvegarde physique cohérente pg_basebackup, archivage WAL continu vers stockage séparé chiffré, contrôle de continuité WAL et manifeste, restauration sur instance isolée avec recovery.signal et recovery_target_time explicite, validation transactions avant/après cible et mesure RPO/RTO. Ne jamais écraser source. Rotation, rétention, permissions et coûts par profil client. Validation humaine avant restauration destructive. PV Sentinelle et événements Maestro.
## Limites
Aucun test Docker exécuté; aucune preuve PITR, chiffrement ou performance. Aucun déploiement, fusion ni dépense. Le test SQLite précédent ne doit pas être considéré exécuté sans journal probant.
