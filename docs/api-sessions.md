# Observation de sessions

Le relevé utilise les [clients HTTPS en lecture](collecte.md). Choisir l’équipement d’inventaire correspondant au membre et au contexte interrogés. Le relevé retient les sessions TCP ou UDP correspondant aux deux adresses et aux deux ports demandés. Il conserve l’identifiant de session fourni par l’équipement et l’heure UTC de réception. Une réponse vide laisse la décision indéterminée. La présence d’une session ne démontre ni sa réplication sur le pair HA ni la livraison à l’hôte final.

## FortiGate

Utiliser le pilote `fortigate` avec le VDOM voulu. Un VDOM absent des options vaut `root`. Le pilote appelle `GET /api/v2/monitor/firewall/session` pour ce VDOM. Sur FortiOS 7.4 et 7.6, le filtre d’adresses de cet endpoint peut être ignoré. Le pilote filtre le relevé localement et conserve la ligne correspondante sans enregistrer le reste de la table. Le serveur fixe une limite à la taille des réponses HTTPS. [Fortinet, sbrooks1, 26 février 2026](https://community.fortinet.com/fortigate-3/troubleshooting-tip-not-able-to-use-formatting-filter-for-firewall-session-lists-224183)

~~~json
{
  "vdom": "LAN",
  "flow": {"src": "192.0.2.2", "dst": "198.51.100.10", "proto": "tcp", "src_port": 43210, "port": 443}
}
~~~

## PAN-OS

Utiliser le pilote `panos` et un `vsys` explicite sur un équipement multicontexte. La valeur par défaut est `vsys1`. Le pilote interroge le XML API avec `show session all filter` en utilisant les adresses, les ports, le protocole et le VSYS, ainsi que l’état actif et le type `flow`. Le champ optionnel `target` désigne le numéro de série du membre visé lorsque la requête passe par Panorama. Le pilote lit les résultats XML structurés. [Palo Alto Networks, hiérarchie des commandes PAN-OS 11.2](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-11-2-cli-ops-command-hierarchy) · [Guide des commandes opérationnelles XML API](https://docs.paloaltonetworks.com/pan-os/11-2/pan-os-panorama-api/pan-os-xml-api-request-types/run-operational-mode-commands)

~~~json
{
  "vsys": "vsys2",
  "flow": {"src": "2001:db8::2", "dst": "2001:db8::10", "proto": "tcp", "src_port": 43210, "port": 443}
}
~~~

## Validation et limites

Les [tests](../test_sessions_api.py) utilisent des réponses synthétiques, avec IPv6, contrôle du contexte, correspondance des ports et authentification par en-tête. Les variantes XML PAN-OS et les tailles de table FortiOS restent à valider sur équipements. Le collecteur de sessions BIG-IP et SNS reste à qualifier. Les références documentent le point d’accès iControl de BIG-IP et la consultation de table par la console SNS. Le format opérationnel doit être vérifié avant intégration au client HTTPS. [F5, API iControl REST](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_connection.html) · [Stormshield, guide console SNS 4.3](https://documentation.stormshield.eu/SNS/v4/en/Content/PDF/SNS-UserGuides/sns-en-cli_console_ssh_commands_reference_guide-v4.3-QS.pdf#page=125)

[Importer ou collecter le relevé pour la carte](collecte-ha.md)
