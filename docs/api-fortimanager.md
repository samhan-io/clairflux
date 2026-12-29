<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Fortinet FortiManager · fortimanager

La collecte lit la configuration active d’un FortiGate géré par FortiManager via le tunnel FGFM. Le connecteur interroge le proxy JSON-RPC avec l’action `get` sur les tables CMDB de filtrage du FortiGate. Le périmètre couvre les politiques présentes sur le FortiGate au moment de la lecture. Les paquets de politiques en préparation dans FortiManager sont hors périmètre.

## Accès et exemple

Créer un compte REST API dédié sur le FortiManager avec l’accès JSON API et le profil d’administration nécessaires à la lecture par proxy pour l’ADOM choisi. Définir l’hôte de confiance du collecteur. Injecter le jeton FortiManager dans `CLAIRFLUX_API_SECRET` selon la [procédure HTTPS](collecte.md). Vérifier que le FortiGate est joignable depuis FortiManager via le tunnel FGFM.

~~~sh
python collect.py --db policies.sqlite --account svc-collecte --kind fortimanager --device paris-lan-wan --api https://fmg.example.org --options fortimanager.json --ca-file autorite.pem
~~~

~~~json
{
  "device_name": "FGT-Paris",
  "adom": "Europe",
  "vdom": "production",
  "src_interfaces": ["lan"],
  "dst_interfaces": ["wan1"]
}
~~~

`device_name` est le nom de l’équipement dans FortiManager. `--device` est l’identifiant local ClairFlux. Choisir un identifiant distinct par équipement, VDOM et trajet. L’ADOM et le VDOM valent `root` par défaut. Les deux listes d’interfaces vont ensemble.

La lecture paginée conserve l’ordre et applique les [mêmes limites de modélisation que FortiGate](api-fortigate.md). Un échec du proxy, de la cible ou de la réponse CMDB interrompt la collecte. La commande soumet les règles à l’approbation locale. Les [tests synthétiques](../test_fortimanager.py) couvrent le format des requêtes, la pagination et le rejet des erreurs. La collecte reste à valider sur un équipement réel.

## Sources

- Fortinet, FortiManager 7.4.10, guide d’administration, consulté le 29 décembre 2026. [Administrateurs de l’API FortiManager et authentification Bearer](https://docs.fortinet.com/document/fortimanager/7.4.10/administration-guide/797124).
- Fortinet, FortiManager 7.4.7, référence CLI, consultée le 29 décembre 2026. [Requête et réponse du proxy dans `diagnose dvm device monitor`](https://docs.fortinet.com/document/fortimanager/7.4.7/cli-reference/140839/dvm).
- tnesh, Fortinet Community, 6 novembre 2023. [Lecture d’une table d’adresses CMDB via le tunnel FGFM](https://community.fortinet.com/fortimanager-27/technical-tip-how-to-run-a-proxy-api-call-from-fortimanager-to-a-managed-fortigate-149078).
- Fortinet, atelier FortiSOAR, juillet 2026. [Lecture de la table des politiques actives et exemple de réponse CMDB](https://ftnt-dspille.github.io/fsr-noc-automation/chapter-02-ftnt-apis/45-fmg-provisioning-ladder.html#rung-4-verify-the-config-on-the-fortigate).
