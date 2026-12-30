# Fortinet FortiGate · fortigate

[Relevé SSH expérimental](collecte-ssh.md) · [Registre des équipements](equipements.md)

[Procédure HTTPS](collecte.md) avec jeton REST Bearer dédié. Fichier d’options pour une vue limitée à un trajet donné :

~~~json
{"vdom":"root","src_interfaces":["lan"],"dst_interfaces":["wan1"]}
~~~

Les deux listes vont ensemble. Choisir un identifiant distinct par VDOM et trajet. Vérifier les correspondances d’interfaces avant approbation. La lecture CMDB paginée conserve l’ordre et développe adresses IPv4/IPv6, groupes et services TCP/UDP. Les règles utilisant notamment NAT, négation ou UTM peuvent bloquer la collecte. Collecter les [routes actives](api-fortiroutes.md) séparément et renseigner les traductions dans la topologie. Voir également le [proxy FortiManager](api-fortimanager.md). La présence d’un objet dans la configuration ne prouve pas l’accès effectif.

Sources consultées le 29 décembre 2026 • Fortinet, [API FortiOS 7.4.3](https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/940602/using-apis) et [politique](https://docs.fortinet.com/document/fortigate/latest/cli-reference/333889629/config-firewall-policy) • ClairFlux, [client](../connectors/fortigate.py) et [tests](../test_api_fortigate.py).
