# Routes actives PAN-OS

Le connecteur interroge un routeur virtuel classique par un seul GET HTTPS sur /api/ avec type=op et la commande show routing route virtual-router. La clé fournie par CLAIRFLUX_API_SECRET passe dans X-PAN-KEY. Utiliser un compte autorisé en lecture. Aucune commande de configuration.

Exemple de fichier d’options

    {"virtual_router":"default","gateways":{"192.0.2.1":"R1","192.0.2.2":"R2"}}

Les noms désignent des équipements de la topologie. Les adresses de passerelles doivent être canoniques. Le champ observed_at indique la réception en UTC, sans indiquer l’âge de la route.

Le lecteur retient les entrées actives A, connectées C ou locales H (prochain saut nul), statiques S, BGP B ou OSPF O, Oi, Oo, O1, O2. Les suffixes ~ et E sont acceptés. Les chemins à coût égal vers des équipements distincts restent séparés. Une passerelle sans correspondance, une route active récursive ?, RIP ou un format inconnu interrompent la collecte. Les entrées doivent porter le nom exact du routeur demandé et un prochain saut IP, y compris les routes connectées.

Il s’agit de la table de routage active. La commande ne vérifie ni la programmation matérielle ni le routage par politique. Sans compteur, une omission silencieuse du serveur ne peut pas être détectée. Tests synthétiques uniquement, sans validation sur équipement.

## Références

- Palo Alto Networks, mise à jour du 5 août 2019, [indicateurs du routeur virtuel](https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClZGCA0).
- Communauté NAPALM, révision du 11 juin 2026, [exemple XML avec légende et entrée BGP récursive](https://github.com/napalm-automation-community/napalm-panos/blob/f064d62b695af93a81ea4ee6c08462ee119d2e24/test/unit/mocked_data/test_get_route_to/one_route/_show__routing__route__type_bgp__type__destination_1.0.4.0_24__destination___route___routing___show_.xml). Cette entrée récursive est volontairement refusée.

## Relais Panorama

Ajouter le champ target contenant le numéro de série explicite du pare-feu et utiliser Panorama comme origine HTTPS. Les requêtes ciblent ce pare-feu. Les politiques héritées des groupes d’équipements, Prisma Access et Strata Cloud Manager ne sont pas collectées. Vérifier la configuration effective avant toute décision. Palo Alto Networks, [Query a Firewall from Panorama](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-use-cases/query-a-firewall-from-panorama-api), consulté le 29 décembre 2026.
