# Revue d’un changement réseau

Exemple reproductible avec les [données de démonstration](../examples/topology.json). Pour les contrôles de rôles, utiliser le [mode serveur](exploitation.md).

1. Le demandeur précise dans le motif le ticket, la durée prévue, les propriétaires et le flux attendu. Exemple fictif : maintenance du membre 10.91.0.8 port 8443, VIP 192.0.2.200 port 443 depuis 10.90.0.5.
2. Dans Cartographie, exporter la topologie. Vérifier la fraîcheur des routes et des états. Conserver la version de référence. Proposer le passage du membre actif à down.
3. Tracer le même flux TCP sur la version active et la demande. Sur cet exemple, le chemin traverse SW-01 et RTR-01. ADC-01 ne dispose plus de membre disponible dans la demande. Examiner aussi les flux qui doivent rester interdits. Une étape inconnue nécessite une vérification manuelle.
4. Le relecteur vérifie les différences et la justification. Refuser si la continuité de service est requise. L’acceptation change la référence locale. Le [test de chemin](../test_paths.py) contrôle cette transition et le rejet d’une base périmée.
5. Le déploiement sur les équipements relève du processus d’exploitation externe. Après intervention, refaire la collecte et confronter le résultat à la référence et aux observations réseau. Conserver les preuves dans le ticket. Reprendre une version dans Journal crée une demande locale. Un retour arrière sur les équipements reste une opération séparée.

## Repères documentaires

Les références suivantes décrivent les produits de leurs éditeurs. Les fonctions disponibles dans ClairFlux sont détaillées dans les [fiches de compatibilité](compatibilite.md).

- Tufin, [cycle de changement](https://forum.tufin.com/support/kc/latest/Content/UseCases/SecurityPolicyChangeAutomation.htm), [inventaire](https://forum.tufin.com/support/kc/latest/Content/Suite/supported_devices.htm), [SecureTrack](https://forum.tufin.com/support/kc/latest/Content/Suite/3619.htm), [SecureChange](https://forum.tufin.com/support/kc/latest/Content/Suite/9509.htm) et [intégration F5](https://lp.tufin.com/rs/769-ICF-145/images/F5_solution_brief.pdf), consultés le 29 décembre 2026.
- Yuval Pery, Microsoft, [gestion des politiques Azure Firewall en environnement hybride](https://azure.microsoft.com/en-us/blog/enhance-azure-firewall-policy-management-with-tufin-securetrack-integration/), 25 août 2022.
