# TECH-IND — Reprise de la recette technique
Statut P0 / NO_GO. Les résultats locaux précédemment annoncés sans journaux ne sont pas des preuves recevables.
1. Citadel: campagne unique des 49 tests du prototype patrimony, commit source 22bf9634244fc17c186ab1d574823dbeb5d45c75; Node 24 cible; seuils lignes/fonctions 90%, branches 85%.
2. Modelion: campagne PostgreSQL ENV-PG, migrations et isolation, image approuvée par digest.
3. Preuves: commit, empreintes, version runtime, commande, code retour, TAP/logs, couverture hors tests, horodatage, statut NOT_RUN si absent.
4. Sentinelle: contrôle indépendant, refus par défaut. Atlas et BA registre: statut et liens de preuve.
5. Exécution CI uniquement après vérification des quotas et autorisation financière si nécessaire. Aucun merge ni déploiement. Priorité à une exécution locale reproductible si runtime disponible.
Critère de sortie: preuves vérifiables des deux campagnes, anomalies consignées, PV indépendant. Aucun résultat de test revendiqué par ce document.