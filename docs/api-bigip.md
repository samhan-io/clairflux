# F5 BIG-IP LTM · bigip

[Procédure HTTPS](collecte.md) avec jeton X-F5-Auth-Token. Déclarer les serveurs virtuels à lire. Seuls les noms présents remplacent leurs homologues dans la proposition. Examiner séparément les suppressions.

~~~json
{"virtuals":["/Common/web"],"gateways":{"10.0.0.1":"RTR-01"}}
~~~

Déclarer RTR-01 dans la topologie au préalable. Omettre `gateways` conserve les routes. Le fournir demande la lecture de `net/route` et remplace les routes statiques de l’équipement d’inventaire sélectionné. Les passerelles doivent être connues.

La collecte lit le pool par défaut et ses membres. Le filtre initial inconnu arrête le chemin. Décrire le filtrage dans la topologie après vérification. Pour une VIP hôte, un seul membre disponible sans autre membre indéterminé permet de poursuivre. Contrôler manuellement les profils, les restrictions de VLAN et le comportement du proxy. Le lecteur consulte `ltm/snatpool` pour une traduction SNAT. Un pool réduit à une seule IP de même famille donne la nouvelle adresse source, avec port source inconnu. Plusieurs adresses ou automap produisent `unknown_binding`. La modélisation se limite aux services LTM déclarés, sans persistance, AFM, iRules (sauf [télémétrie vérifiée](f5-tls-events.md)) ni traduction SNAT supplémentaire sur le répartiteur. [F5, API iControl REST de snatpool](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_snatpool.html)

## Collecter un Route Domain

Créer un équipement logique par table sur le même `chassis`, avec un `route_domain` distinct. Déclarer les profils des pairs, y compris le parent éventuel, dans la topologie avant la collecte. Exécuter un relevé avec le nom du domaine logique comme valeur de `--device`. Indiquer dans `domains` les correspondances entre ID BIG-IP et équipements. Le collecteur lit `net/route-domain` et `auth/partition`, vérifie ces correspondances et propose la valeur de `strict_isolation` et l’équipement parent pour le domaine sélectionné. `virtuals` peut être vide pour un domaine utilisé uniquement comme transit. [F5, API iControl REST des Route Domains](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_net_route-domain.html) · [Partitions administratives](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_auth_partition.html)

~~~json
{
  "virtuals": ["/Tenant/web"],
  "chassis": "F5-LAB",
  "route_domain": 12,
  "domains": {"0": "F5-COMMON", "12": "F5-CUSTOMER", "17": "F5-BACKEND"},
  "gateways": {
    "192.0.2.1": "RTR-CUSTOMER",
    "2001:db8:17::1%17": "F5-BACKEND"
  }
}
~~~

Le suffixe `%ID` est résolu en IPv4 et IPv6. Une IP iControl REST sans suffixe appartient au domaine par défaut de la partition de l’objet. Dans les options `gateways`, une clé sans suffixe désigne le domaine sélectionné. La collecte retient les routes statiques de ce domaine et les VIP sélectionnées qui y appartiennent. Si la passerelle ou le membre du pool appartient à un autre domaine, il doit être déclaré dans `domains`. Une passerelle inter-domaines indique le contexte d’arrivée et son adresse figure sur la liaison. Compléter le chemin dans le domaine cible avec les routes correspondant au transfert réel. [F5, guide TMOS sur les identifiants de domaine](https://techdocs.f5.com/en-us/bigip-14-1-0/big-ip-tmos-routing-administration-14-1-0/route-domains/about-route-domain-ids.html) · [Routes statiques et passerelles](https://techdocs.f5.com/en-us/bigip-14-1-0/big-ip-tmos-routing-administration-14-1-0/static-routes.html)

Cette collecte couvre les routes statiques à passerelle IP. Les routes de rejet, les groupes de passerelles et les routes par interface du domaine sélectionné interrompent la collecte. Compléter la topologie avec les réseaux directement connectés et les routes apprises avant de valider un repli vers le parent. Un relevé statique incomplet peut omettre une route locale effective et déclencher un repli uniquement dans la simulation. Les paramètres et décisions de traversée se vérifient dans [la documentation des contextes réseau](contextes.md).

Références constructeur consultées le 30 décembre 2026. [F5 iControl REST, serveurs virtuels](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_virtual.html) · [Membres de pool](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_pool_members.html) · [Routes](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_net_route.html). [Tests sur réponses synthétiques](../test_api_bigip.py) · [Test HTTPS local](../test_https.py).

[Terminaison TLS, rechiffrement et diagnostic des certificats](bigip-tls.md)
