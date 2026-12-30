# Routes actives PAN-OS

Le connecteur interroge un routeur virtuel classique par un seul GET HTTPS sur /api/ avec type=op et la commande show routing route virtual-router. La clé fournie par CLAIRFLUX_API_SECRET passe dans X-PAN-KEY. Utiliser un compte autorisé en lecture. Aucune commande de configuration.

Exemple de fichier d’options

    {"virtual_router":"default","gateways":{"192.0.2.1":"R1","192.0.2.2":"R2"}}

Les noms désignent des équipements de la topologie. Les adresses de passerelles doivent être canoniques. Le champ observed_at indique la réception en UTC, sans indiquer l’âge de la route.

Le lecteur retient les entrées actives A, connectées C ou locales H (prochain saut nul), statiques S, BGP B ou OSPF O, Oi, Oo, O1, O2. Les suffixes ~ et E sont acceptés. Les chemins à coût égal vers des équipements distincts restent séparés. Une passerelle sans correspondance, une route active récursive ?, RIP ou un format inconnu interrompent la collecte. Les entrées doivent porter le nom exact du routeur demandé. Hors transit statique déclaré, le prochain saut doit être une adresse IP.

Il s’agit de la table de routage active. La commande ne vérifie ni la programmation matérielle ni le routage par politique. Sans compteur, une omission silencieuse du serveur ne peut pas être détectée. Tests synthétiques uniquement, sans validation sur équipement.

## Transit entre VSYS

Employer un équipement logique par VSYS dans la topologie. Pour une route active qui mène au VSYS pair, renseigner une association dans `context_links`. Utiliser les valeurs de `destination`, `nexthop` et `interface` retournées par l’API du routeur virtuel concerné. Dans l’exemple fictif, `198.51.100.0/24` est directement connecté à une interface du VSYS DMZ dans un routeur virtuel partagé.

```json
{
  "virtual_router": "vr-partage",
  "gateways": {},
  "context_links": [{
    "prefix": "198.51.100.0/24",
    "observed_next_hop": "198.51.100.1",
    "interface": "ethernet1/2",
    "next_hop": "FW-DMZ",
    "context_link": "prod-dmz",
    "source_zone": "external-dmz",
    "target_zone": "external-prod"
  }]
}
```

`next_hop` identifie le VSYS pair dans la topologie ClairFlux. `source_zone` est la zone **External** de sortie du VSYS interrogé, `target_zone` est la zone **External** d’entrée du pair. Déclarer les sens séparément. Vérifier les correspondances dans la configuration active. La collecte du VSYS pair doit conserver sa route connectée pour ce préfixe si son interface de sortie est locale.

Collecter également la politique Security de chaque VSYS pour le sens simulé. Pour l’exemple, déclarer `to_zone: "external-dmz"` à la collecte des règles de départ et `from_zone: "external-prod"` à celle du pair. Compléter chacune avec la zone d’interface d’entrée ou de sortie de son propre côté. Le nom de zone peut différer d’un VSYS à l’autre. [Options de collecte des politiques PAN-OS](api-panos.md).

Le lecteur apparie exactement le préfixe normalisé, le prochain saut et l’interface après suppression des espaces aux extrémités. Utiliser une chaîne vide quand le champ observé est vide. Une association doit désigner une unique route active statique dans le cas **Next VR** ou une unique route active connectée sur une interface du pair dans le cas du routeur partagé. Une association sans route active correspondante ou avec plusieurs correspondances arrête la collecte. Le lecteur transmet le lien et les deux zones avec la route et représente le transit par un prochain saut statique dans la topologie.

Les associations restent déclaratives. La collecte ne découvre pas les zones External et ne vérifie pas leur visibilité mutuelle. Les Logical Routers de l’Advanced Routing Engine et le Shared Gateway nécessitent des traitements dédiés. Les essais du transit couvrent les familles IPv4 et IPv6 sur des réponses XML synthétiques.

## Références

- Palo Alto Networks, mise à jour du 5 août 2019, [indicateurs du routeur virtuel](https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClZGCA0).
- Communauté NAPALM, révision du 11 juin 2026, [exemple XML avec légende et entrée BGP récursive](https://github.com/napalm-automation-community/napalm-panos/blob/f064d62b695af93a81ea4ee6c08462ee119d2e24/test/unit/mocked_data/test_get_route_to/one_route/_show__routing__route__type_bgp__type__destination_1.0.4.0_24__destination___route___routing___show_.xml). Cette entrée récursive est volontairement refusée.
- Palo Alto Networks, consulté le 30 décembre 2026, [Communication Between Virtual Systems](https://docs.paloaltonetworks.com/ngfw/administration/virtual-systems/communication-between-virtual-systems) et [Static Routes, PAN-OS 12.1](https://docs.paloaltonetworks.com/ngfw/help/12-1/network/network-virtual-routers/static-routes).

## Relais Panorama

Ajouter le champ target contenant le numéro de série explicite du pare-feu et utiliser Panorama comme origine HTTPS. Les requêtes ciblent ce pare-feu. Les politiques héritées des groupes d’équipements, Prisma Access et Strata Cloud Manager ne sont pas collectées. Vérifier la configuration effective avant toute décision. Palo Alto Networks, [Query a Firewall from Panorama](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-use-cases/query-a-firewall-from-panorama-api), consulté le 29 décembre 2026.
