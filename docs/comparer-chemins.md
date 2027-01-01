# Comparer les chemins avant et après un changement

Depuis la racine du dépôt, fournir pour chaque état une topologie puis un tableau de règles au format JSON de ClairFlux. Cet exemple compare la démonstration à elle-même. La réponse attendue contient `"changed": false` et une branche livrée dans chaque état.

```sh
python -m tools.compare_paths --before examples/topology.json demo.json --after examples/topology.json demo.json --src 10.90.0.5 --dst 192.0.2.200 --proto tcp --port 443
```

Remplacer les deux fichiers après `--after` par les versions proposées. Utiliser `--device` pour imposer le départ et `--src-port` pour préciser un port source, notamment avec le CGNAT. L’outil lit uniquement les fichiers fournis. Le rapport contient des adresses et identifiants internes à protéger.

- `changed` vaut `true` si les ensembles de branches diffèrent, `false` s’ils sont identiques et `null` si une décision manque ou si l’exploration est tronquée. Vérifier `complete`, `truncated` et `statuses` dans chaque état.
- `only_before` et `only_after` décrivent les branches observées dans un seul état. Si `changed` vaut `null`, ces écarts restent provisoires. Ne pas conclure à un retrait ou à un ajout.
- La comparaison porte sur la décision, les équipements traversés, contextes, étapes, identifiants et actions des règles, routes, traductions, VIP, membres et flux obtenus. Elle ignore l’ordre des branches ECMP, les doublons, les horodatages de route et la provenance des règles.

Le code de sortie zéro indique que le rapport a été produit. Lire le champ `changed` pour interpréter le résultat. Par défaut, la comparaison porte uniquement sur l’aller. Les limites de [routage](../ROUTING.md) s’appliquent.

## Inclure le retour

Ajouter `--roundtrip` pour comparer les retours L3 calculés à partir du dernier équipement de chaque aller livré. Cet exemple de démonstration donne deux allers distincts, des retours symétriques et asymétriques et `"changed": false`.

```sh
python -m tools.compare_paths --before examples/topology.json demo.json --after examples/topology.json demo.json --src 198.18.53.5 --dst 198.18.54.10 --proto tcp --port 443 --src-port 51000 --roundtrip
```

Le rapport résume les verdicts dans `return_verdicts`. Dans les différences, chaque aller livré conserve ses propres branches `returns`, y compris les traductions inversées. Une modification du seul retour suffit à faire apparaître l’aller dans les deux listes. Un aller refusé ne nécessite aucun retour.

Le [moteur de retour](../return_path.py) partage ses limites entre les allers d’un même état. Il repart avec un budget neuf pour l’autre état. Une exploration interrompue, une route retour absente ou un retour indéterminé sur un répartiteur imposent `"changed": null`. Les branches simulées ne démontrent ni la sélection réelle d’un trajet, ni la présence d’une session, ni la réussite de TLS.

Les [tests reproductibles](../test_compare_paths.py) couvrent notamment le remplacement d’un membre BIG-IP à décision identique, le refus sur une seule branche ECMP, les changements de retour et les limites partagées. Lancer `python -m unittest -v test_compare_paths`.

## Comparer une demande à sa base

Lors de la création d’une demande, le champ facultatif Ticket accepte jusqu’à 80 caractères ASCII. Commencer par une lettre ou un chiffre. Les séparateurs autorisés sont le point, le tiret, le soulignement, les deux-points et la barre oblique. La référence est affichée comme texte dans l’historique et la revue. Elle ne déclenche aucun appel vers un gestionnaire de tickets. Les anciennes demandes conservent une référence vide après mise à jour de la base par le serveur.

Sur l’hôte, remplacer 17 par le numéro de la demande à examiner.

~~~sh
python -m tools.compare_paths --db instance.sqlite --candidate 17 --src 198.18.53.5 --dst 198.18.54.10 --proto tcp --port 443 --src-port 51000 --roundtrip
~~~

La lecture SQLite utilise une seule transaction en lecture seule. La comparaison porte sur la version de départ de la demande, même si une autre version a été acceptée entre-temps. Le champ request rappelle le numéro, la base, le statut et le ticket. Cette simulation ne prouve aucun déploiement.

## Exceptions et justificatifs

Une date facultative de fin d’exception s’applique à la demande entière, jusqu’à la fin du jour indiqué en UTC. Une demande échue reste consultable et peut être refusée. Le serveur bloque son acceptation même si la page était déjà ouverte avant minuit. Actualiser le journal pour voir les échéances. Une version déjà acceptée reste active après sa date de fin. Examiner les règles encore présentes puis proposer le retrait ou une nouvelle version. Aucune commande n’est envoyée aux équipements.

Depuis le journal, ouvrir une demande acceptée. Un administrateur ou un décideur peut y ajouter la référence d’un justificatif externe selon le même format que le ticket. Le journal conserve l’auteur et l’heure UTC de chaque ajout. Une référence identique ne peut être ajoutée deux fois à la même demande. La date affichée est celle de l’enregistrement dans ClairFlux. L’application ne vérifie ni la pièce externe ni la réalisation du déploiement. Ces références sont visibles par les lecteurs. Ne pas saisir de secret.
