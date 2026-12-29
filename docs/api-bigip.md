# F5 BIG-IP LTM · bigip

[Procédure HTTPS](collecte.md) avec jeton X-F5-Auth-Token. Déclarer les serveurs virtuels à lire. Seuls les noms présents remplacent leurs homologues dans la proposition. Examiner séparément les suppressions.

~~~json
{"virtuals":["/Common/web"],"gateways":{"10.0.0.1":"RTR-01"}}
~~~

Déclarer RTR-01 dans la topologie au préalable. Omettre gateways conserve les routes. Le fournir demande la lecture de net/route et remplace les routes statiques de ce BIG-IP. Les passerelles doivent être connues. Aucune lecture des routes apprises.

La collecte lit le pool par défaut et ses membres. Le filtre initial inconnu arrête le chemin. Décrire le filtrage dans la topologie après vérification. Pour une VIP hôte, un seul membre disponible sans autre membre indéterminé permet de poursuivre. Contrôler manuellement les profils, les restrictions de VLAN et le comportement du proxy. Le lecteur consulte ltm/snatpool pour une traduction snat. Un pool réduit à une seule IP de même famille donne la nouvelle adresse source, avec port source inconnu. Plusieurs adresses ou automap produisent unknown_binding. Aucune règle NAT locale supplémentaire sur ce répartiteur. F5, [snatpool](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_snatpool.html), consulté le 29 décembre 2026. Le modèle ne reproduit ni la persistance, ni les domaines de routage, ni AFM, ni les décisions des iRules.

F5, documentation iControl REST consultée le 29 décembre 2026 • [virtual](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_virtual.html) • [members](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_pool_members.html) • [route](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_net_route.html). ClairFlux, [client](../connectors/bigip.py) et [test HTTPS](../test_https.py).
