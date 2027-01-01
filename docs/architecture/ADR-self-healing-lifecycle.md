# ADR — Self-Healing Lifecycle
Date: 2027-01-01. Décisions sponsor consolidées. Implémentation non qualifiée.
Références: BaBanking #41, Sentinelle #9, Maestro #1; ENV-03/04/05/06.
## Décisions
TEC-01 cycle PROD incident -> DEV -> INT -> REC -> PREPROD -> PROD.
TEC-02 capture minimale anonymisée et rejeu; aucun clonage brut PROD.
TEC-03 correction Architecte sur branche dédiée.
TEC-04 qualification et validation automatiques DEV/INT/REC, Sentinelle indépendante, refus par défaut.
TEC-05 PV automatiques JSON canonique et rendus PDF/HTML, preuves et verdict y compris échec.
TEC-06 validation humaine PREPROD obligatoire.
TEC-07 autorisation humaine PROD préalable distincte; aucune fusion ou mise en production non autorisée.
TEC-08 API/webhooks versionnés, adaptateurs CI/CD clients; aucune infrastructure imposée.
TEC-09 Maestro workflow durable, reprise, idempotence, réconciliation, retries bornés, délais sans approbation tacite.
TEC-10 profils tenant/projet, référentiels et circuits configurables sans affaiblir portes obligatoires.
TEC-11 promotion même digest; modification invalide preuves aval et retour DEV.
TEC-12 Citadel isolation, identités de service, signature, anti-rejeu, habilitations temporaires.
TEC-13 sauvegarde/restauration/rollback testé et autorisé; contrôles post-déploiement.
TEC-14 preuves intègres, audit append-only, corrélation, rétention configurée.
TEC-15 aucun engagement financier sans accord préalable explicite sponsor.
## Responsabilités
Maestro orchestration; Architecte correction; Éclaireur recette; Sentinelle qualification indépendante; Argos surveillance; Citadel habilitations; Atlas pilotage; Mercure coûts; BA registre.
## Roadmap proposée
S0 contrats et profils, S1 workflow durable et PV, S2 adaptateurs et simulateur client, S3 portes humaines et sécurité, S4 tests bout en bout et rollback, S5 qualification indépendante. Dépendances ENV-03/04/05/06. Pas de nouveau dépôt.
## Limites
ADR documentaire uniquement. Aucun test, déploiement, fusion ni engagement financier réalisé. SFG/SFD/STG/STD et backlogs individuels à synchroniser. La promotion automatique hors production suppose autorisation du périmètre client et critères conformes.
