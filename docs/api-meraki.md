# Cisco Meraki MX · Règles L3 sortantes

La collecte lit les règles sortantes d’un réseau MX par un GET sur /api/v1/networks/{networkId}/appliance/firewall/l3FirewallRules. Renseigner CLAIRFLUX_API_SECRET via le gestionnaire de secrets avec une clé autorisée en lecture. Le client transmet la clé dans X-Cisco-Meraki-API-Key et refuse les redirections.

Exemple de fichier options.json

```json
{"network_id":"L_123456789012345678"}
```

```console
python collect.py --db clairflux.sqlite --account collecte --device MX-sortie --kind meraki --api https://api.meraki.com --options options.json
```

Adapter le nom de la base, le compte ClairFlux, l’équipement et l’identifiant du réseau. Le lecteur accepte les identifiants commençant par L_ ou N_ suivis de 1 à 32 chiffres. La soumission locale reste à examiner.

Le lecteur conserve l’ordre et développe les listes d’adresses ou de CIDR en couples de même famille. Any couvre IPv4 et IPv6. Les règles TCP et UDP acceptent un port de destination, une liste de ports simples, une plage unique ou Any. Le protocole any exige un port Any. Le port source doit rester Any. Les objets, noms DNS, critères inconnus et couples exclusivement entre familles différentes interrompent la collecte.

L’API exclut la règle par défaut. ClairFlux ajoute deux autorisations finales, une par famille, même pour une liste vide. Ces deux lignes comptent dans la limite de 1 000 règles après développement. Leur champ log à false ne confirme pas l’état de la journalisation du défaut sur le MX. Les autres lignes reprennent syslogEnabled si présent. Les identifiants dépendent de la position de la règle et de la variante.

Une autorisation L3 ne garantit pas la livraison du trafic. Le lecteur ne couvre ni les politiques de groupe, ni le filtrage L7, ni les règles VPN, ni le suivi des connexions.

## Vérification et sources

Tests sur réponses synthétiques dans test_meraki.py. Aucun appel à un réseau Meraki réel.

- Cisco Meraki, Dashboard API v1.77.0 du 2 décembre 2026, [lecture des règles L3 et exclusion du défaut](https://developer.cisco.com/meraki/api-v1/get-network-appliance-firewall-l-3-firewall-rules/).
- Cisco Meraki, documentation consultée le 29 décembre 2026, [ordre de traitement et comportement sortant par défaut](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Design_and_Configure/Configuration_Guides/Routing_and_Firewall/Layer_3_and_7_Firewall_Processing_Order).
