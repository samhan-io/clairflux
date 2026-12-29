# Cartographie et parcours IPv4

ClairFlux utilise une topologie JSON déclarée pour suivre un flux à travers plusieurs pare-feu. Les règles de filtrage restent dans la politique sélectionnée. Le moteur travaille hors ligne à partir de ces deux entrées.

## Topologie JSON

Le fichier [examples/topology.json](examples/topology.json) accompagne la politique [demo.json](demo.json). Pour les deux fichiers de démonstration, partez de `FW-PAR-01` avec la source `10.10.1.5`, la destination `10.20.0.10`, le protocole TCP et le port `443`. Le parcours applique un SNAT à Paris, puis un DNAT à Nantes. Le réseau de destination déclaré est `10.40.0.0/16`.

| Champ | Format |
|---|---|
| `devices` | Liste de noms d’équipements. Les équipements référencés par la politique sont inclus automatiquement. |
| `routes` | Liste d’objets avec `device`, `prefix` (IPv4/CIDR, adresse IPv4 ou `any`) et `next_hop` (nom d’un équipement ou `null` pour un réseau directement connecté). |
| `nat` | Liste d’objets avec `device`, `id` unique sur cet équipement, `type` (`dnat` ou `snat`) et `translated_ip` (adresse IPv4). Les critères facultatifs `src`, `dst`, `proto` et `port` acceptent les formats de la politique et valent `any` par défaut. Le DNAT accepte en plus `translated_port` de 1 à 65535. |

Les trois listes sont facultatives. Tous les équipements utilisés par les routes et le NAT doivent apparaître dans `devices` ou dans les règles. Une route utilise la destination du flux. Une traduction NAT utilise les critères source, destination, protocole et port de destination.

## Ordre de simulation

1. Appliquer le DNAT correspondant, le cas échéant.
2. Évaluer les règles actives de l’équipement dans l’ordre de la politique avec le flux obtenu. La première règle qui correspond décide. Le filtrage refuse le flux en l’absence de règle correspondante.
3. Sélectionner la route qui couvre la destination avec le préfixe le plus long. Des prochains sauts différents pour le même meilleur préfixe arrêtent le parcours. Des routes strictement identiques sont dédupliquées.
4. Appliquer le SNAT correspondant, le cas échéant.
5. Si le réseau est déclaré directement connecté, terminer le parcours. Si un prochain saut est renseigné, reprendre au premier point sur cet équipement.

Les traductions simultanément applicables qui produisent le même flux sont équivalentes. Des traductions applicables qui produisent des flux différents arrêtent la simulation et les résultats candidats figurent sur le saut. Une boucle est détectée si le flux revient sur un équipement avec les mêmes adresses, le même protocole et le même port. La simulation est bornée à 512 sauts.

Ce modèle représente un trajet unidirectionnel TCP ou UDP avec NAT statique. Il s’appuie sur la topologie fournie, sans table d’état, NAT inverse implicite, métriques ni validation de l’accessibilité d’un hôte. Un résultat livré signifie que la simulation a atteint une route déclarée directement connectée.

## Utilisation Python

`routing.normalize(topology, rules)` renvoie une copie JSON validée. `routing.graph(topology, rules)` renvoie les nœuds, les arêtes et les avertissements. La carte montre les équipements, les préfixes des règles actives et les éléments de topologie déclarés. Une arête de politique représente un critère de règle. Le parcours du flux tient compte de l’ordre des règles, de la destination et des traductions à chaque équipement.

`routing.trace(topology, rules, device, src, dst, proto, port)` renvoie le statut, un message, le dernier état du flux et la liste des sauts. Chaque saut contient le flux entrant et sortant, la décision de filtrage, la route choisie et les étapes NAT exécutées. Les champs non évalués valent `null`. Les arrêts possibles sont `delivered`, `denied`, `no_route`, `ambiguous_route`, `ambiguous_nat`, `loop` et `hop_limit`.

Tests depuis le répertoire ClairFlux avec `python -m unittest -v test_routing`.
