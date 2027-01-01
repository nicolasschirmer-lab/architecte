# ENV-05 — Backup, restauration et rollback
Statut: prototype non qualifié. Références ADR-self-healing-lifecycle, BaBanking #41, Sentinelle #9, Maestro #1.
## Politique
Séparer rollback applicatif (digest précédent, compatibilité schéma vérifiée) et restauration données (opération potentiellement destructive). Sauvegarde chiffrée, contrôle intégrité, stockage isolé, rétention et RPO/RTO par profil client à valider. PostgreSQL: sauvegarde cohérente et PITR à concevoir et tester. SQLite: API backup, pas de copie brute active.
## Portes
DEV/INT/REC tests automatisés; PREPROD répétition de restauration isolée, vérification migrations et validation humaine. PROD autorisation explicite; rollback selon procédure préautorisée et bornée, restauration destructive sous décision humaine spécifique. Aucun écrasement automatique de données clients. Maestro attend avis API signés et corrélés; Sentinelle PV indépendant; Atlas audit; Citadel habilitations; Mercure coûts.
## Prototype
python3 prototypes/env-05/verify.py : données fictives, fichiers temporaires, restauration vers cible distincte, contrôle intégrité et préservation source. Ne valide ni PostgreSQL, ni Docker, ni rollback applicatif, ni RPO/RTO. Ne pas exécuter contre PROD.
## Reste à faire
ENV05-02 sauvegarde PostgreSQL/PITR; ENV05-03 rollback image par digest et migrations; ENV05-04 API événements et preuves; ENV05-05 tests négatifs corruption, perte accès, incompatibilité; ENV05-06 qualification et procédures client. Aucun coût ni déploiement autorisé.
