# Microsoft Azure Firewall Policy · azure

[Procédure HTTPS](collecte.md) avec --api https://management.azure.com et un jeton Bearer ARM temporaire autorisé à lire la politique et ses groupes. Fichier d’options fictif :

~~~json
{"policy":"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/lab/providers/Microsoft.Network/firewallPolicies/edge"}
~~~

Le [client](../connectors/azure.py) relit la politique pour comparer son ETag, vérifie les groupes référencés et classe groupes et collections par priorité croissante. La lecture ne constitue pas un instantané transactionnel. Héritage, pagination, groupes IP, FQDN, DNAT et règles applicatives interrompent la collecte. Le moteur analyse TCP/UDP IPv4. Le champ log faux signale ici une journalisation non vérifiée. Vérifier les diagnostics Azure séparément.

Utiliser une identité d’équipement dédiée à cette politique. Renseigner les routes et les autres sauts dans la [topologie](../ROUTING.md). Comparer la demande à la politique active avant approbation. Les associations aux pare-feu, NSG, routes effectives, journaux Azure et changements intermédiaires entre collectes restent hors périmètre.

Microsoft Learn, consulté le 29 décembre 2026 • [groupes de collections](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/firewall-policy-rule-collection-groups/list?view=rest-virtualnetwork-2026-03-01) • [ordre des règles](https://learn.microsoft.com/azure/firewall/infrastructure-fqdns). Contexte hybride • Yuval Pery, Microsoft, [gestion d’Azure Firewall Policy](https://azure.microsoft.com/en-us/blog/enhance-azure-firewall-policy-management-with-tufin-securetrack-integration/), 25 août 2022.
