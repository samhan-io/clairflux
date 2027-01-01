# Compatibilité par technologie

ClairFlux 0.3.10 • 1er janvier 2027 • [Collecte](collecte.md) • [Laboratoire](lab.md)

Les versions indiquent les références de conception. **Aucun modèle matériel, firmware ou abonnement cloud validé en conditions réelles.** Les tests HTTPS utilisent des réponses synthétiques. [SSH FortiGate expérimental](collecte-ssh.md). Aucune découverte automatique ni écriture sur les équipements. « Manuel » signifie que l’opérateur décrit la topologie JSON. Une API de politique ne collecte pas forcément les routes.

| Technologie | Configuration | Routage | Référence | Périmètre et limites | Fiche |
|---|---|---|---|---|---|
| F5 BIG-IP LTM | API iControl REST HTTPS | API statique facultative | Référence iControl REST | [Alertes LTM par API ou syslog](f5-tls-events.md) et profils TLS expérimentaux, Route Domains, parent et isolation stricte, VIP, membres, IPv4/IPv6 et pools SNAT. Automap et sélection incertaine suspendent le calcul. | [BIG-IP](api-bigip.md) |
| Fortinet FortiGate | API REST HTTPS et SSH expérimental | API Monitor séparée | FortiOS 7.4.3 | VDOM, règles IPv4/IPv6, objets et services. NAT de politique exclu. | [FortiGate](api-fortigate.md) |
| Fortinet FortiGate Monitor | API HTTPS | Routes actives | FortiOS 7.2.10 et 7.4.3 | VRF 0. IPv4 et IPv6, connecté, statique, BGP, OSPF et IS-IS. ECMP sur lignes distinctes compatibles avec l’option `ecmp`. | [Routes](api-fortiroutes.md) |
| Fortinet FortiManager | API JSON-RPC HTTPS | Manuel | FortiManager 7.4.7 | Proxy CMDB vers un FortiGate géré. Les paquets de politiques en attente sont exclus. | [FortiManager](api-fortimanager.md) |
| Palo Alto Networks NGFW | API XML HTTPS | API opérationnelle séparée | PAN-OS 10.1 et 11.1 | VSYS, règles Security IPv4/IPv6 et objets. Zones à fournir. Relais Panorama par numéro de série, règles héritées exclues. | [PAN-OS](api-panos.md) |
| Palo Alto Networks PAN-OS et Panorama | API XML HTTPS | Routes actives | Routeur virtuel classique | Connecté, statique, BGP, OSPF et liens inter-VSYS déclarés. Interrogation directe ou via target. | [Routes](api-panroutes.md) |
| Stormshield SNS | API SERVERD HTTPS | API statique séparée | Guides v4 et v5 | Filtrage explicite local actif. Correspondances d’objets à fournir. Format expérimental. | [SNS](api-stormshield.md) |
| Stormshield SNS routage | API SERVERD HTTPS | Routes statiques configurées | Commandes de configuration SNS | IPv4 ou IPv6. Table dynamique exclue. | [Routes](api-snsroutes.md) |
| Check Point Security Management | Management API HTTPS | Manuel | R82 | Couche d’accès et dictionnaire, une famille par collecte. Pas de table Gaia. | [Check Point](api-checkpoint.md) |
| Amazon AWS EC2 | API SDK boto3 | Manuel | DescribeSecurityGroups | Un groupe de sécurité, un sens et des CIDR locaux déclarés. | [AWS](api-aws.md) |
| Cisco IOS XE | API RESTCONF HTTPS | Manuel | Modèle 17.12.1 | Une ACL IPv4 étendue nommée. | [IOS XE](api-ios.md) |
| Cisco Meraki MX | API Dashboard HTTPS | Manuel | API v1 | Filtrage L3 sortant. | [Meraki](api-meraki.md) |
| Microsoft Azure Firewall Policy | API ARM HTTPS | Manuel | API 2026-03-01 | Politique autonome, règles réseau IPv4. Héritage, DNAT, règles applicatives et routes effectives exclus. | [Azure](api-azure.md) |
| Cisco ASA | Fichier ACL | Manuel | ASA 9.20 | ACL IPv4 isolée, sans associations aux interfaces. | [ASA](../IMPORTS.md) |
| Linux iptables | Fichier iptables-save | Fichier JSON séparé | Version non qualifiée | Chaîne FORWARD IPv4. | [iptables](../IMPORTS.md) |
| Linux iproute2 | Fichier JSON | Fichier de routes actives | Version non qualifiée | Table principale IPv4/IPv6, connexes, statiques, BGP, OSPF et IS-IS selon le champ protocol. | [FIB](fib.md) |
| Routeur ou switch L3 | Manuel | Manuel | Profil générique | Sauts et filtrage déclarés. Aucun client natif de routage IOS XE, NX-OS, Junos, EOS ou AOS-CX. | [Profils](../ROUTING.md) |
| Équipement inconnu | Manuel | Manuel | Profil générique | Déclarer le saut et conserver le filtrage inconnu pour interrompre la simulation. | [Transit](../ROUTING.md) |

Les [66 profils d’inventaire](../static/targets.json) reprennent les familles et versions visées. Le [relevé normalisé](inventaire.md) reste disponible pour chaque profil. Le mode API exige un connecteur explicite dans le tableau.

## Qualifier un modèle

Relever famille, modèle, build, mode de gestion, contexte et droits. Sur une maquette, comparer les objets, l’ordre des règles, les routes et les traductions avec les vues natives horodatées. Vérifier flux accepté, refusé, ambigu et retour, puis modifier une règle et contrôler la différence proposée. Joindre des données expurgées et les écarts au rapport. Une qualification concerne uniquement le périmètre démontré.

Preuves du projet au 29 décembre 2026 • [clients](../connectors/) • [essais HTTPS](../test_https.py) • [chemins](../test_paths.py) • [routes](../test_fib.py). Les [lecteurs de fichiers historiques](../VENDORS.md) ont leur propre périmètre.
