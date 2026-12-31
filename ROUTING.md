# Cartographie et parcours IPv4 et IPv6

ClairFlux utilise une topologie JSON déclarée pour suivre un flux à travers plusieurs équipements. Les règles de filtrage restent dans la politique sélectionnée. Le moteur travaille hors ligne à partir de ces deux entrées.

## Carte interactive

[Essayer les vingt et un scénarios](https://samhan-io.github.io/clairflux/demo/#carte). Le premier présente les deux traductions à Paris et Nantes. Le septième montre le refus HTTPS à Lyon par la règle n° 38 (LYS-010). Les scénarios suivants présentent Central NAT et un transit LAN vers DMZ sur le même FortiGate, le [routage entre contextes](docs/contextes.md) puis [plusieurs chemins IPv6](docs/multipath.md).

- **Chemin** suit chaque passage, même en cas de boucle. Les flèches indiquent la progression calculée. Les encadrés affichent la règle, les traductions et la route. Le rouge signale un refus et l’orange une incertitude ou un arrêt du calcul. Le segment pointillé ne confirme aucune connectivité.
- **Topologie** replace le chemin dans l’inventaire actif. Les couches NAT et VIP et Politiques révèlent des liens supplémentaires. Une route propre à une demande ne figure que dans sa vue Chemin tant qu’elle reste en attente.
- Cliquer sur un équipement du trajet affiche les flux en entrée et en sortie. Utiliser la recherche dans la vue courante et Entrée pour parcourir les correspondances. Glisser pour déplacer, utiliser la molette ou les boutons pour zoomer, puis Recentrer pour ajuster tout le dessin. Au clavier, utiliser les flèches et les touches + et − dans la carte.
- L’export du chemin conserve le résultat JSON avec la requête et la version. Traiter ces fichiers comme des données réseau sensibles. Le changement de requête invalide le dessin précédent.

## Topologie JSON

Le fichier [examples/topology.json](examples/topology.json) accompagne la politique [demo.json](demo.json). Pour les deux fichiers de démonstration, partez de `FW-PAR-01` avec la source `10.10.1.5`, la destination `10.20.0.10`, le protocole TCP et le port `443`. Le parcours applique un SNAT à Paris, puis un DNAT à Nantes. Le réseau de destination déclaré est `10.40.0.0/16`.

| Champ | Format |
|---|---|
| `devices` | Liste de noms d’équipements. Les équipements référencés par la politique sont inclus automatiquement. |
| `routes` | Liste d’objets avec `device`, `prefix` (IPv4 ou IPv6, CIDR, any ou any6) et `next_hop` (nom d’un équipement ou `null` pour un réseau directement connecté). |
| `nat` | Liste d’objets avec `device`, `id` unique sur cet équipement, `type` (`dnat`, `snat` ou `cgnat`) et `translated_ip` (même famille). Les critères facultatifs `src`, `dst`, `proto` et `port` acceptent les formats de la politique et valent `any` par défaut. Le DNAT et le SNAT acceptent en plus `translated_port` de 1 à 65535. |
| `profiles` | Dictionnaire par équipement avec kind (firewall, router, switch_l3, bigip, load_balancer, gateway, other, unknown), filter (rules, none, unknown) et label facultatif. |
| `virtuals` | Liste de services avec device, id, vip, port, proto, pool et members (ip, port, state). Voir [BIG-IP](docs/api-bigip.md). |

Les listes sont facultatives. Tous les équipements utilisés par les routes et le NAT doivent apparaître dans `devices` ou dans les règles. Une route utilise la destination du flux. Une traduction NAT utilise les critères source, destination, protocole et port de destination.

## Suivre un flux depuis un poste

Dans Cartographie, saisir les IP du poste et de la cible, TCP ou UDP et le port cible. Le départ automatique cherche le réseau connecté le plus spécifique de la source, hors route par défaut. En cas d’ambiguïté, choisir l’équipement. Une demande en attente permet de comparer les chemins avant et après approbation sans modifier la version active.

Avec le jeu de démonstration, essayer en TCP 443 :

| Source | Cible | Résultat simulé |
|---|---|---|
| 2001:db8:10::5 | 2001:db8:20::10 | Deux sauts, route BGP observée |
| 100.64.1.5 | 192.0.2.10 | Port source 41234 traduit en 203.0.113.8 port 53412. Sans ce port, liaison inconnue |
| 10.90.0.5 | 192.0.2.200 | Switch L3, routeur, VIP vers 10.91.0.8 port 8443 |
| 10.90.0.5 | 192.0.2.201 | Arrêt au transit de filtrage inconnu |

Sans profil, le comportement historique de pare-feu à refus implicite s’applique. Déclarer explicitement `{"kind":"unknown","filter":"unknown"}` sur un équipement non qualifié. Utiliser none seulement après vérification de l’absence de filtrage. Pour un répartiteur, le serveur virtuel peut substituer la destination avant recherche de route. Un choix de membre incertain suspend le trajet.

Les routes portent un protocol. Pour bgp, ospf et isis, renseigner observed_at au format ISO 8601 avec fuseau. [Importer une table active](docs/fib.md). Vérifier que les relevés sont contemporains. Les sessions de routage ne sont pas établies par ClairFlux.

## Étapes internes et contextes

Sur la carte, cocher **Étapes internes** pour lire les contrôles exécutés par saut, y compris les recherches sans traduction. Le tableau JSON `steps` s’arrête au premier échec. Une traduction de source à Paris peut précéder une traduction de destination à Nantes car le traitement recommence sur chaque équipement.

Pour modéliser une nouvelle session FortiGate avec Central NAT, définir `pipeline: "fortigate_central_nat"` dans un profil de pare-feu de technologie `fortinet-fortigate` avec filtrage `rules`. Le moteur recherche le DNAT, puis la route vers la destination traduite, puis la règle de sécurité et enfin le SNAT si autorisé. Déclarer les traductions dans la topologie. Cette simulation L3/L4 ne reproduit ni les sessions existantes ni tous les contrôles FortiOS. [Fortinet, hamidr, 11 août 2025](https://community.fortinet.com/fortigate-3/troubleshooting-tip-central-nat-packet-processing-troubleshooting-steps-and-traffic-flow-211869).

Déclarer un équipement logique par VDOM, chacun avec son propre jeu de règles et de routes. Renseigner un même `chassis`, un `vdom` distinct et une route portant `vdom_link` et le `next_hop` du pair. Voir FG-LAN et FG-DMZ dans l’exemple. Une cible sur le préfixe de transit seul donne `unknown_transit`. Il faut associer les interfaces explicitement lors de la [collecte des routes](docs/api-fortiroutes.md). [Comparaison des contextes par constructeur](docs/contextes.md).

Les règles et traductions peuvent porter une référence facultative telle que `"origin":{"vendor":"FortiGate","number":"731","ref":"WEB"}`. Le numéro est une chaîne de 1 à 20 chiffres, indépendante de la position de la règle. En son absence, la carte indique la référence fournie ou l’identifiant local. Les références de démonstration sont fictives.

## Ordre de simulation du pare-feu générique

1. Appliquer le DNAT correspondant, le cas échéant.
2. Évaluer les règles actives de l’équipement dans l’ordre de la politique avec le flux obtenu. La première règle qui correspond décide. Le filtrage refuse le flux en l’absence de règle correspondante.
3. Sélectionner la route qui couvre la destination avec le préfixe le plus long. Des prochains sauts différents pour le meilleur préfixe arrêtent le parcours simple. Activer **Tous les chemins** pour explorer les branches concurrentes. Des routes strictement identiques sont dédupliquées.
4. Appliquer le SNAT correspondant, le cas échéant.
5. Si le réseau est déclaré directement connecté, terminer le parcours. Si un prochain saut est renseigné, reprendre au premier point sur cet équipement.

Les traductions simultanément applicables qui produisent le même flux sont équivalentes. Des traductions applicables qui produisent des flux différents arrêtent la simulation et les résultats candidats figurent sur le saut. Une boucle est détectée si le flux revient sur un équipement avec les mêmes adresses, le même protocole et le même port. La simulation est bornée à 512 sauts.

Par défaut, la simulation suit l’aller TCP ou UDP avec traductions explicites de même famille. L’option **Calculer le retour** ajoute une [analyse du routage inverse](docs/retour.md) à chaque branche aller. Elle compare les équipements traversés et inverse les traductions connues sans examiner les sessions. Avec **Tous les chemins**, chaque branche aller possède sa propre liste de retours possibles. [Essayer les quatre combinaisons de la démo](https://samhan-io.github.io/clairflux/demo/#carte/retours). Le PAT utilise translated_port. Le CGNAT requiert une liaison connue avec src_port et translated_port. Aucune allocation de pool, NAT64 ou NAT46. Il s’appuie sur la topologie fournie, sans table d’état, métriques ni validation de l’accessibilité d’un hôte. Un résultat livré signifie que la simulation a atteint une route déclarée directement connectée.

## Utilisation Python

`routing.normalize(topology, rules)` renvoie une copie JSON validée. `routing.graph(topology, rules)` renvoie les nœuds, les arêtes et les avertissements. La carte montre les équipements, les préfixes des règles actives et les éléments de topologie déclarés. Une arête de politique représente un critère de règle. Le parcours du flux tient compte de l’ordre des règles, de la destination et des traductions à chaque équipement.

`routing.trace(topology, rules, device, src, dst, proto, port, src_port=None)` renvoie le statut, un message, le dernier état du flux et la liste des sauts. Chaque saut contient le flux entrant et sortant, la décision de filtrage, la route choisie et les étapes NAT exécutées. Les champs non évalués valent `null`. Les résultats incluent notamment `delivered`, `denied`, `no_route`, `ambiguous_route`, `ambiguous_nat`, `loop` et `hop_limit`.

Tests depuis le répertoire ClairFlux avec `python -m unittest -v test_routing test_paths test_fib`.
