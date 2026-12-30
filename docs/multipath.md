<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Tous les chemins

Dans **Cartographie**, saisir la source, la destination, le protocole et le port, puis activer **Tous les chemins**. Chaque résultat décrit un trajet aller dans la topologie chargée. Sélectionner une branche pour voir ses équipements, ses traductions, ses règles de sécurité et son éventuel point d’arrêt. Activer aussi **Calculer le retour** pour explorer les branches retour de chaque aller et comparer leurs verdicts. [Calcul du retour et limites](retour.md) · [Démo des retours multiples](https://samhan-io.github.io/clairflux/demo/#carte/retours).

La simulation peut développer plusieurs équipements de départ en mode automatique, plusieurs prochains sauts au préfixe le plus spécifique et plusieurs membres de pool dont l’état est disponible ou inconnu. Un membre d’état inconnu donne une branche indéterminée. À chaque saut, la recherche de route s’effectue dans la table du contexte courant avec la destination utilisée à cette étape. Une route moins spécifique ne devient pas une branche supplémentaire parce qu’une politique bloque le chemin le plus spécifique. Les liens entre contextes et les politiques de chaque saut s’appliquent séparément à chaque branche.

[Comparer les deux branches de la démo IPv6](https://samhan-io.github.io/clairflux/demo/#carte/ecmp). Dans **Topologie**, les routes explorées sont surlignées ensemble. Le sélecteur au-dessus de la carte ouvre la vue **Chemin** de chaque branche. L’export JSON contient la branche affichée sous `result` et les ensembles sous `branches.current` et `branches.future` si une comparaison est demandée.

## Exemple

Un pare-feu possède deux routes actives vers `198.51.100.0/24`, via `RTR-A` et `RTR-B`, et une route par défaut via `RTR-C`. Pour une requête TCP vers `198.51.100.20:443`, le moteur conserve les deux routes `/24`. Si la politique d’un équipement sur la branche A autorise le flux et qu’une règle sur la branche B le refuse, la carte montre les deux décisions. Le défaut via `RTR-C` est écarté par la sélection du préfixe le plus long.

## Requête API

Envoyer la requête JSON à `POST /api/trace` dans une session autorisée. Remplacer `base` par la version courante. `device` est facultatif pour le départ automatique.

```json
{
  "base": 1,
  "device": "FW-01",
  "src": "192.0.2.10",
  "dst": "198.51.100.20",
  "proto": "tcp",
  "port": 443,
  "multipath": true
}
```

Le résultat contient `paths`, une liste de résultats détaillés, et les indicateurs `complete` et `truncated`. Le moteur renvoie jusqu’à 32 branches. Il arrête la recherche à 2 048 sauts cumulés, préfixes rejoués compris, ou lorsque le budget de 2 secondes contrôlé à chaque saut est écoulé. Au-delà du premier résultat, il limite les chemins cumulés à 4 Mio de JSON compact. Une interruption avant le premier résultat peut laisser `paths` vide. [Implémentation et constantes](../routing.py) · [Tests de limites](../test_multipath.py). `truncated` vaut `true` lorsqu’une limite arrête l’exploration. `complete` vaut `true` si l’exploration s’achève et si toutes les branches ont un résultat déterminé. Un refus, une absence de route, une absence de membre ou une boucle peuvent faire partie d’un résultat complet. Consulter le statut de chaque branche. Une branche livrée atteint un réseau déclaré connecté. Elle ne confirme pas que la machine répond ou que le trajet retour existe. Sans `multipath: true`, la forme habituelle d’un résultat unique reste disponible.

Avec `multipath: true` et `roundtrip: true`, les analyses de retour détaillées de chaque aller sont sous `return_paths.paths`, avec leurs propres indicateurs `complete` et `truncated`. Le champ `return_analysis` reste disponible en mode simple. L’exploration des retours dispose d’un budget partagé sur l’ensemble de la requête. [Champs et limites du retour](retour.md#requête-api).

## Sources de routes et limites

| Source | Choix représentables |
| --- | --- |
| Topologie déclarée | Plusieurs prochains sauts au même préfixe. L’opérateur fournit les routes qui sont utilisables simultanément. |
| Linux `fib.py` | Une entrée active comportant `nexthops` à poids égaux, avec une passerelle mappée par prochain saut distinct. [Importer une table Linux](fib.md) |
| PAN-OS | Plusieurs lignes actives du même préfixe avec des prochains sauts distincts et résolus, sur un Virtual Router classique. [Collecte PAN-OS](api-panroutes.md) |
| FortiOS | Avec `ecmp: true`, plusieurs lignes Monitor du même préfixe et du même protocole sont conservées si distance, métrique et priorité concordent explicitement et que les prochains sauts sont distincts et résolus dans le même VDOM. [Collecte FortiOS](api-fortiroutes.md) |
| BIG-IP | Routes statiques configurées et membres de pool collectés. Une route statique configurée ne confirme pas qu’elle participe à un ECMP actif. [Collecte BIG-IP](api-bigip.md) |
| Stormshield SNS | Routes statiques configurées et activées. Le collecteur refuse les préfixes répétés et les configurations de répartition de charge. [Collecte SNS](api-snsroutes.md) |

Les routes BGP, OSPF ou IS-IS du relevé sont traitées comme des routes déjà observées. La simulation ne calcule pas l’élection des routes ni la convergence. Elle ne résout pas la priorité administrative, les métriques, le hachage ECMP, la persistance du pool, le routage par politique ou les décisions SD-WAN. Si deux routes sont en secours l’une de l’autre, représenter seulement la route active pour l’état simulé, ou séparer les deux états dans des versions distinctes.

Le résultat dépend de la fraîcheur des relevés et des équipements couverts. Une branche peut rester indéterminée si un contexte, une route, une liaison NAT ou un état de membre manque. La liste représente les branches modélisables avec les données chargées. Elle ne garantit pas l’exhaustivité des chemins physiques.
