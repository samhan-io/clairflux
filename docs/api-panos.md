<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Collecte de la politique Security PAN-OS

Le connecteur interroge directement le pare-feu ou utilise le relais Panorama. Il lit la politique Security locale active d’un système virtuel au moyen de l’API XML. Les politiques poussées par Panorama et la configuration active fusionnée des pare-feu gérés restent hors de ce périmètre. [Palo Alto Networks, configuration par l’API XML, consulté le 29 décembre 2026](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/configuration-api). [Palo Alto Networks, configuration fusionnée Panorama, consulté le 29 décembre 2026](https://docs.paloaltonetworks.com/panorama/administration/administer-panorama/preview-validate-or-commit-configuration-changes).

## Accès et options

Utiliser une clé API délivrée à un compte dédié disposant des droits de lecture nécessaires. Le transport vérifie le certificat et le nom du serveur. Le connecteur transmet la clé dans l’en-tête HTTPS `X-PAN-KEY`. Sa seule opération API est un GET `type=config&action=show`. La requête sélectionne le VSYS demandé et les sections partagées `address`, `address-group`, `service` et `service-group` au moyen d’une union XPath. [Palo Alto Networks, authentification API, consulté le 29 décembre 2026](https://docs.paloaltonetworks.com/ngfw/api/api-authentication-and-security). [Palo Alto Networks, accès API par rôle, consulté le 29 décembre 2026](https://docs.paloaltonetworks.com/ngfw/api/api-authentication-and-security/pan-os-api-authentication). [Palo Alto Networks, actions de l’API XML, consulté le 29 décembre 2026](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions).

Exemple de fichier JSON passé à `--options` avec le connecteur `panos`.

~~~json
{
  "vsys": "vsys1",
  "from_zone": "trust",
  "to_zone": "untrust"
}
~~~

- `vsys` sélectionne le système virtuel. Valeur par défaut `vsys1`.
- `from_zone` et `to_zone` fixent une paire orientée de zones existantes. Fournir les deux clés ensemble. Pour le [transit inter-VSYS](api-panroutes.md), employer un équipement par VSYS sur le châssis et une seule projection orientée par VSYS. La collecte vérifie le VSYS et la paire déjà déclarée. À la première collecte zonée, les zones et la politique sont proposées ensemble. Si plusieurs couples sont nécessaires pour un même VSYS, préparer des simulations séparées.
- Avec une paire de zones, le connecteur retient les règles `universal`, `intrazone` ou `interzone` applicables à cette paire. Il ajoute en fin de liste la règle prédéfinie applicable, avec ses paramètres locaux lorsqu’ils sont redéfinis.
- Sans paire de zones, la collecte accepte uniquement des règles explicites universelles dont les deux zones valent `any`. La simulation applique alors le refus par défaut de ClairFlux en l’absence de correspondance. Pour simuler la règle prédéfinie du pare-feu, fournir la paire de zones.

Les zones sont fournies par l’opérateur. La projection ne calcule pas les zones à partir du routage, du NAT ou des interfaces. [Palo Alto Networks, types de règles et règles prédéfinies, consulté le 29 décembre 2026](https://docs.paloaltonetworks.com/network-security/security-policy/administration/security-rules).

## Représentation dans ClairFlux

- Adresses IPv4 et IPv6 littérales, préfixes, plages d’adresses et objets statiques locaux ou partagés. Une plage est décomposée en préfixes CIDR. Les groupes statiques imbriqués sont résolus, avec détection des cycles. Une adresse source et une destination sont appariées dans la même famille.
- Services TCP et UDP, listes et plages de ports de destination et groupes statiques imbriqués. Le port de destination 0 se situe hors du domaine du simulateur. Les services prédéfinis `service-http` et `service-https` couvrent respectivement TCP 80/8080 et TCP 443.
- L’action `allow` et les actions de blocage sont ramenées aux décisions `allow` et `deny`. La colonne journal indique si un journal de début ou de fin de session est activé. La colonne propriétaire est vide. Les profils de sécurité, options d’inspection et profils de transfert des journaux restent hors du modèle.
- Les variantes produites par une règle restent contiguës et les règles gardent l’ordre du pare-feu. Les variantes supplémentaires reçoivent un suffixe numérique.
- La collecte échoue si une règle applicable porte un filtre actif d’application, d’utilisateur, d’appareil, de catégorie URL ou de profil HIP, une négation d’adresse, un horaire ou une restriction de port source. Elle échoue également pour les objets dynamiques, les FQDN, `application-default`, les protocoles de service hors TCP/UDP, les références introuvables et les champs de règle inconnus. La limite du moteur s’applique après expansion.

[Palo Alto Networks, objets Adresse, consulté le 29 décembre 2026](https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/addresses/use-address-object-to-represent-ip-addresses). [Palo Alto Networks, services prédéfinis, consulté le 29 décembre 2026](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/policy-objects). [Palo Alto Networks, journalisation par défaut, consulté le 29 décembre 2026](https://docs.paloaltonetworks.com/best-practices/10-1/data-center-best-practices/data-center-best-practice-security-policy/log-and-monitor-data-center-traffic/what-data-center-traffic-to-log-and-monitor). [Palo Alto Networks, structure XML des règles prédéfinies, exemple PAN-OS 10.1 consulté le 29 décembre 2026](https://github.com/PaloAltoNetworks/ironskillet-components/blob/main/panos_v10.1/ngfw/panos_ngfw_rulebase_default_security_rules_10_1.skillet.yaml).

`python -m unittest -v test_api_panos` vérifie la requête, la transformation et les cas de refus sur des réponses XML simulées. La collecte reste à valider sur un pare-feu autorisé.

## Relais Panorama

Ajouter le champ target contenant le numéro de série explicite du pare-feu et utiliser Panorama comme origine HTTPS. Les requêtes ciblent ce pare-feu. Les politiques héritées des groupes d’équipements, Prisma Access et Strata Cloud Manager ne sont pas collectées. Vérifier la configuration effective avant toute décision. Palo Alto Networks, [Query a Firewall from Panorama](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-use-cases/query-a-firewall-from-panorama-api), consulté le 29 décembre 2026.

La collecte refuse une réponse contenant des couches `pre-rulebase` ou `post-rulebase` au niveau de la réponse, du VSYS ou de sa politique locale. Ces couches peuvent changer la décision effective. Une projection locale réussie ne permet pas de savoir si le pare-feu applique aussi des règles poussées par Panorama. [Palo Alto Networks, Device Groups, consulté le 1er janvier 2027](https://docs.paloaltonetworks.com/panorama/getting-started/panorama-overview/centrally-manage-firewall-configuration-and-updates-with-panorama/device-groups).

`python -m unittest -v test_panorama_scope` vérifie les refus sur réponses XML synthétiques avec des couches héritées, un VSYS différent ou plusieurs VSYS et une table contenant des routes d’un autre routeur virtuel.
