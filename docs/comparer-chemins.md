# Comparer les chemins aller avant et après un changement

Depuis la racine du dépôt, fournir pour chaque état une topologie puis un tableau de règles au format JSON de ClairFlux. Cet exemple compare la démonstration à elle-même. La réponse attendue contient `"changed": false` et une branche livrée dans chaque état.

```sh
python -m tools.compare_paths --before examples/topology.json demo.json --after examples/topology.json demo.json --src 10.90.0.5 --dst 192.0.2.200 --proto tcp --port 443
```

Remplacer les deux fichiers après `--after` par les versions proposées. Utiliser `--device` pour imposer le départ et `--src-port` pour préciser un port source, notamment avec le CGNAT. L’outil lit uniquement les fichiers fournis. Le rapport contient des adresses et identifiants internes à protéger.

- `changed` vaut `true` si les ensembles de branches diffèrent, `false` s’ils sont identiques et `null` si une décision manque ou si l’exploration est tronquée. Vérifier `complete`, `truncated` et `statuses` dans chaque état.
- `only_before` et `only_after` décrivent les branches observées dans un seul état. Si `changed` vaut `null`, ces écarts restent provisoires. Ne pas conclure à un retrait ou à un ajout.
- La comparaison porte sur la décision, les équipements traversés, contextes, étapes, identifiants et actions des règles, routes, traductions, VIP, membres et flux obtenus. Elle ignore l’ordre des branches ECMP, les doublons, les horodatages de route et la provenance des règles.

Le code de sortie zéro indique que le rapport a été produit. Lire le champ `changed` pour interpréter le résultat. Cette simulation d’un flux aller ne prédit ni le chemin effectivement choisi, ni le retour, ni la réussite de la négociation TLS. Les limites de [routage](../ROUTING.md) s’appliquent.

Les [tests reproductibles](../test_compare_paths.py) couvrent notamment le remplacement d’un membre BIG-IP à décision identique et le refus sur une seule branche ECMP. Lancer `python -m unittest -v test_compare_paths`.
