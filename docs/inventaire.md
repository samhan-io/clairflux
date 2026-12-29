# Inventaire par technologie

Le [catalogue](../static/targets.json) définit 66 profils, dont les gestionnaires et variantes historiques. Le champ versions indique les cibles de qualification du projet au 29 décembre 2026. Aucune garantie de fonctionnement par version. Voir la [matrice](compatibilite.md) pour les lecteurs natifs et les preuves. Les profils décrivent des rôles possibles. Un gestionnaire central ne doit figurer dans le chemin que s’il traite effectivement le trafic.

## Depuis Cartographie

Choisir **Proposer une topologie** puis **Ajouter un équipement du catalogue**. Sélectionner la technologie, saisir un identifiant unique, le modèle et la version réellement relevés. Ajouter au JSON, vérifier le rôle kind, compléter les routes et soumettre pour revue. Le filtrage initial unknown arrête le trajet. Renseigner les règles et choisir rules pour les évaluer. Réserver none aux transits sans filtrage confirmé. Le [moteur](../ROUTING.md) prend en charge les profils inconnus par déclaration manuelle.

## Depuis une source normalisée

Un [relevé JSON](../examples/snapshot.json) rassemble le profil, les règles et la topologie d’un seul équipement. Dans Importer, choisir **Relevé multiconstructeur**. Pour automatiser avec un [compte technique](collecte.md) :

~~~sh
python collect.py --db policies.sqlite --account svc-collecte --kind snapshot --device FW-01 --file examples/snapshot.json
~~~

Utiliser --url à la place de --file pour un dépôt HTTPS de confiance. La conversion d’une configuration propriétaire vers ce format reste à la charge de l’intégration quand aucun client natif ne figure dans la matrice. Une déclaration d’inventaire ne reproduit pas les fonctions propres à un SD-WAN, un proxy, un contrôleur ou un moteur de microsegmentation.

Chaque rubrique fournie remplace la rubrique de cet équipement dans une seule demande. Une rubrique absente est conservée. Le premier relevé exige profile avec technology, kind et filter. Les lignes rules, routes, nat et virtuals omettent device, imposé par la commande. Les listes vides de routes, traductions ou VIP effacent la rubrique correspondante après approbation. Une politique vide est refusée. Les autres équipements restent inchangés. Déclarer les prochains sauts avant la collecte. Voir [fusion](../inventory.py) et [tests](../test_inventory.py).
