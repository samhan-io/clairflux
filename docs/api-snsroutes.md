# Stormshield SNS • Lecture des routes statiques configurées

Le connecteur lit les routes statiques configurées et activées d’une seule famille. Cette vue décrit la configuration SNS. Elle ne permet pas de confirmer l’installation d’une route dans le noyau, son utilisation effective ou sa disponibilité. Les routes connectées, les routes apprises par BGP, OSPF ou IS-IS, les routes de retour et la passerelle par défaut configurée séparément restent hors périmètre. [Stormshield, manuel SNS v4, Configuration des routes statiques](https://documentation.stormshield.eu/SNS/v4/en/Content/User_Configuration_Manual_SNS_v4/Routing/Static_routes_tab.htm).

## Accès

Utiliser un compte SNS dédié avec le niveau `base` requis par les commandes de lecture et les paramètres TLS du [connecteur SNS](api-stormshield.md). Un appel lance `CONFIG NETWORK ROUTE SHOW useclone=0` en IPv4 ou `CONFIG NETWORK ROUTE IPV6 SHOW` en IPv6. Le connecteur ferme la session après la lecture, y compris si le décodage échoue. [Stormshield, référence SERVERD v5, IPv4 (2026)](https://documentation.stormshield.eu/SNS/v5/en/Content/CLI_Serverd_Commands_reference_Guide_v5/Commands/serverd/CONFIG.NETWORK.ROUTE.SHOW.htm), [référence IPv6 (2025)](https://documentation.stormshield.eu/SNS/v5/en/Content/CLI_Serverd_Commands_reference_Guide_v5/Commands/serverd/CONFIG.NETWORK.ROUTE.IPV6.SHOW.htm) et [SDK Python SNS 1.1.2, 6 juillet 2026](https://pypi.org/project/stormshield.sns.sslclient/1.1.2/).

## Options

```json
{
  "family": "ipv6",
  "gateways": {"2001:db8::1": "routeur-amont"},
  "gateway_objects": {"RouteurIPv6": "2001:db8::1"},
  "networks": {"DistantIPv6": "2001:db8:20::/64"}
}
```

- `family` vaut `ipv4` par défaut. Choisir `ipv6` si la famille est activée sur le firewall.
- `gateways` associe chaque adresse IP de passerelle retenue à un équipement ClairFlux.
- `gateway_objects` est facultatif. Il associe un nom de passerelle SNS renvoyé par la commande à une adresse IP littérale.
- `networks` est facultatif. Il donne le préfixe d’un objet de destination lorsque la réponse fournit seulement son nom. Renseigner une correspondance unique pour chaque objet retenu.

Vérifier ces correspondances contre la configuration du firewall. Le connecteur n’effectue aucune résolution DNS. Dans le résultat, `protocol` vaut `static` et `observed_at` indique l’instant UTC où le collecteur a reçu la configuration. Les lignes `State=0` sont ignorées. Une section présente sans route activée donne une liste vide.

## Validation

Une section `StaticRoutes` et les marqueurs SERVERD de début et de fin sont exigés. La collecte échoue notamment sur une passerelle manquante ou inconnue, une adresse de famille incohérente, une plage de destinations, une route blackhole, une répartition de charge ou un préfixe actif répété. Le collecteur ne demande aucun filtre ni pagination et refuse les autres sections. Une troncature silencieuse côté serveur ne peut pas être détectée sans un total indépendant.

Les tests reproduisent le format XML `section_line` lu par le SDK à partir des champs documentés. Aucun firewall SNS n’a été contacté. Le format effectivement émis doit être vérifié sur l’appliance de recette.

Stormshield annonce `MONITOR ROUTETABLE` pour afficher les tables noyau dans les notes de version SNS v5.1.5. Le 29 décembre 2026, la page de référence liée renvoyait HTTP 404. Le format de sa réponse reste à confirmer avant d’ajouter une collecte des routes installées. [Stormshield, notes de version SNS v5.1.5, 8 décembre 2026, p. 42](https://documentation.stormshield.eu/SNS/v5/fr/Content/PDF/ReleaseNotesSNS/sns-fr-notes_de_version-v5.1.5.pdf#page=42).
