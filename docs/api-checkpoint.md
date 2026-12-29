<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Check Point Management API

Le connecteur lit une couche Access Control par nom sur le serveur de gestion. Une couche ne suffit pas pour déterminer la politique effectivement installée sur une passerelle. Les règles implicites, les autres couches, le NAT et les états de connexion ne sont pas simulés.

Utiliser une clé API dédiée avec droits de lecture uniquement, fournie par le client HTTPS dans `client.secret`. Le connecteur ne lit pas le nom d’utilisateur. Il demande une session `read-only`, puis transmet le SID en en-tête. Les seules requêtes sont des POST JSON vers `/web_api/login`, `/web_api/show-access-rulebase` et `/web_api/logout`. La fermeture est tentée dès lors qu’un SID valide a été obtenu, même si une page échoue. Une erreur de fermeture interrompt aussi la collecte.

Référence documentaire • Check Point, [Security Management R82](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_SecurityManagement_AdminGuide/CP_R82_SecurityManagement_AdminGuide.pdf#page=58), consulté le 29 décembre 2026. Utiliser un identifiant distinct par famille.

## Options de fetch

```json
{"layer":"Network","domain":"Lab","page_size":50,"family":"ipv4"}
```

- `layer` est le nom obligatoire de la couche. `domain` est facultatif. En son absence, le connecteur omet ce paramètre à la connexion. Les noms doivent comporter de 1 à 160 caractères imprimables sans espaces périphériques.
- `page_size` vaut 50 par défaut et accepte un entier de 1 à 100.
- `family` vaut `ipv4` par défaut. Choisir `ipv6` pour collecter le volet IPv6, y compris les règles Any vers Any. Un objet double pile contribue uniquement par son adresse dans la famille choisie. Une adresse requise absente dans cette famille entraîne le rejet de toute la couche. Effectuer deux collectes distinctes pour analyser les deux familles.

## Périmètre et refus

Le connecteur demande les détails complets avec dictionnaire d’objets par page. Il vérifie la continuité des pages et des numéros, le total, l’identité de la couche, l’unicité des UID de règles et la stabilité des objets répétés. Ces contrôles ne garantissent pas un instantané transactionnel. Éviter les modifications simultanées. Les sections simples conservent l’ordre. Une couche vide est refusée.

Les hôtes, réseaux CIDR, plages décomposées en CIDR et groupes simples sont acceptés si tous les UID nécessaires figurent dans le dictionnaire de la page. Pour chaque liste, la profondeur maximale de groupe est 16 et le nombre maximal de références parcourues est 4 000. Le produit des sources, destinations et services est développé dans l’ordre avec les suffixes `#1`, `#2`, etc. si nécessaire. Le plafond de 1 000 règles s’applique avant et après développement. Le champ propriétaire reste vide.

Les services acceptés sont Any, TCP et UDP par numéro ou plage de ports de destination de 1 à 65535, ainsi que leurs groupes. Le moteur représente seulement la décision de filtrage. Accept donne `allow`, Drop et Reject donnent `deny` sans distinction de réponse réseau. Les types Log, Detailed Log et Extended Log donnent un indicateur vrai, None donne faux. Les détails de journalisation et les métadonnées administratives sont ignorés.

Le connecteur refuse notamment les négations, les couches internes, les actions paramétrées, les restrictions de temps, VPN ou contenu, les cibles autres que Policy Targets, les services avec signature active, gestionnaire de protocole ou restriction de port source, les références manquantes et les champs inconnus au niveau de la règle. Une incompatibilité annule la collecte entière.

## Vérification et références

Tests sur réponses synthétiques uniquement, sans validation sur une appliance réelle. Depuis la racine du projet, exécuter `python -m unittest test_api_checkpoint`.

Sources consultées le 29 décembre 2026. La date de publication des pages évolutives n’est pas précisée.

- Check Point Software Technologies, [Management API Reference](https://sc1.checkpoint.com/documents/latest/APIs/) et [SDK Python officiel, gestion de la session](https://github.com/CheckPointSW/cp_mgmt_api_python_sdk/blob/master/cpapi/mgmt_api.py).
- Check Point, collection Ansible `check_point.mgmt`, [lecture des règles, pagination et dictionnaire](https://docs.ansible.com/projects/ansible/latest/collections/check_point/mgmt/cp_mgmt_access_rule_facts_module.html), [réseaux](https://docs.ansible.com/projects/ansible/latest/collections/check_point/mgmt/cp_mgmt_network_module.html), [plages](https://docs.ansible.com/projects/ansible/latest/collections/check_point/mgmt/cp_mgmt_address_range_module.html), [services TCP](https://docs.ansible.com/projects/ansible/latest/collections/check_point/mgmt/cp_mgmt_service_tcp_module.html) et [services UDP](https://docs.ansible.com/projects/ansible/latest/collections/check_point/mgmt/cp_mgmt_service_udp_module.html).

Les seuils, refus et conversions ci-dessus sont les choix de ClairFlux, définis dans [le connecteur](../connectors/checkpoint.py) et [ses tests](../test_api_checkpoint.py).
