# Importer des routes actives Linux

Exporter une table principale sur le routeur autorisé. Reporter la date réelle du relevé avec son fuseau. Fournir une topologie complète contenant tous les équipements dans devices. Dans gateways.json, associer chaque passerelle à un équipement déclaré, par exemple `{"192.0.2.1":"RTR-01","fe80::1%eth0":"SW-01"}`.

~~~sh
ip -j -4 route show table main > routes4.json
ip -j -6 route show table main > routes6.json
python fib.py --topology topo.json --device A --gateways gateways.json --observed-at 2026-12-29T12:00:00Z --ipv4 routes4.json --ipv6 routes6.json --output revue.json
~~~

Relire le remplacement des routes de A pour chaque famille fournie. Proposer le nouveau fichier depuis Cartographie. Un préfixe avec plusieurs prochains sauts peut rendre le trajet indéterminé. Les protocoles bgp, ospf et isis doivent être identifiés dans l’export. Une route non représentable ou une passerelle non associée bloque la conversion. Pour un équipement non identifié, créer un profil unknown et lui associer explicitement sa passerelle.

Le relevé ne reproduit ni convergence, ni règles de routage par politique, ni autres tables ou VRF. Vérifier la fraîcheur au moment de la simulation. Sources consultées le 29 décembre 2026 • iproute2, [ip-route](https://man7.org/linux/man-pages/man8/ip-route.8.html) • ClairFlux, [convertisseur](../fib.py) et [tests](../test_fib.py).
