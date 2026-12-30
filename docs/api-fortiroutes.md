<!-- SPDX-License-Identifier: GPL-3.0-only -->
# FortiGate · Routes actives

La collecte lit le moniteur FortiOS sur le FortiGate désigné. Elle utilise `GET /api/v2/monitor/router/ipv4/select` ou `GET /api/v2/monitor/router/ipv6/select`, avec le VDOM choisi et `count=-1`. Le jeton d’un administrateur REST API autorisé à lire le moniteur est transmis dans l’en-tête `Authorization`. Le certificat HTTPS est vérifié par le [client commun](collecte.md).

~~~json
{
  "vdom": "root",
  "families": [4, 6],
  "gateways": {
    "192.0.2.1": "RTR-01",
    "fe80::1%port2": "RTR-02"
  },
  "vdom_links": {
    "vlink0": "FG-B"
  }
}
~~~

`vdom` et `families` sont facultatifs. Les valeurs par défaut sont `root` et `[4]`. Une passerelle doit désigner un équipement de la [topologie ClairFlux](../ROUTING.md). Pour une passerelle IPv6 locale au lien, le suffixe `%interface` doit reprendre l’interface de sortie FortiOS. Chaque route contient l’équipement, le préfixe, le prochain saut, le protocole et `observed_at` en UTC à la réception de sa table. Une route directement connectée sur un réseau local a pour prochain saut `null`.

`vdom_links` associe explicitement une interface de sortie du VDOM interrogé à l’équipement d’inventaire qui représente le VDOM pair. Cette option couvre les routes avec ou sans adresse de passerelle. `gateways` peut être vide si toutes les routes de transit passent par des liens déclarés. Lorsque la passerelle est aussi associée dans `gateways`, le pair doit être identique. Pour chaque route utilisant le lien, le relevé ajoute `vdom_link` et indique le pair dans `next_hop`. Un préfixe connecté de liaison est conservé avec le protocole `vdom_transit`. Une destination dans ce préfixe arrête la simulation avec un transit indéterminé.

Le [connecteur](../connectors/fortiroutes.py) accepte les routes connectées, statiques, BGP, OSPF et IS-IS du VRF 0. Une passerelle inconnue, une table vide ou partielle, un tunnel, un type de route ou un champ de route inconnu arrêtent la collecte. Les règles de routage par politique et les décisions SD-WAN ne font pas partie du relevé. Les deux familles font l’objet de requêtes distinctes et peuvent être observées à des instants différents. Les [tests](../test_fortiroutes.py) utilisent des réponses synthétiques.

## Routes actives de coût égal

Ajouter `"ecmp": true` aux options pour conserver plusieurs entrées Monitor actives de même préfixe dans le VDOM interrogé. Ce mode s’applique aux réponses IPv4 et IPv6 qui renvoient une ligne par passerelle. Pour chaque préfixe répété, toutes les lignes doivent fournir les mêmes `type` de protocole normalisé, `distance`, `metric` et `priority`. Les passerelles doivent être renseignées, distinctes et résolues en prochains sauts ClairFlux distincts. Pour les passerelles IPv6 locales au lien, le couple adresse et interface sert à distinguer les sauts. Un groupe comportant une route connectée, des attributs de coût incomplets ou divergents ou un saut non résolu bloque le relevé. Par défaut, `ecmp` vaut `false` et un préfixe répété bloque la collecte.

Le relevé conserve les prochains sauts séparés pour le mode [Tous les chemins](multipath.md). Il ne reproduit ni l’algorithme de choix d’un prochain saut pour une session, ni le format d’une route à plusieurs passerelles imbriquées. Le format testé reste à valider sur FortiGate. [Fortinet, FortiOS 7.6.6, routage ECMP et influence de la distance et de la priorité](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/626338/routing) · [FortiOS 7.2.3, sélection des routes et métriques](https://docs.fortinet.com/document/fortigate/7.2.3/administration-guide/139692/routing-concepts).

Sources consultées le 29 décembre 2026.

- Fortinet, FortiOS 7.4.3, [authentification de l’API par en-tête](https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/940602/using-apis).
- Fortinet, FortiOS 7.2.10, [moniteur des routes statiques et dynamiques](https://docs.fortinet.com/document/fortigate/7.2.10/administration-guide/655407/static-dynamic-routing-monitor).
- Fortinet, FortiOS 7.6.6, [liens inter-VDOM avec ou sans adressage](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/32293/general-configurations).
- FortiManager API Guide, édition du 18 décembre 2026, [appel Monitor pour lire les routes et exemple de réponse IPv4](https://how-to-fortimanager-api.readthedocs.io/en/latest/007_device_management/007_device_management.html#how-to-get-kernel-routes-from-a-managed-fortigate-device).
- Collection Ansible Galaxy FortiOS 1.0, [sélecteurs Monitor IPv4 et IPv6](https://ansible-galaxy-fortios-docs.readthedocs.io/en/latest/fortios_monitor_fact.html).
