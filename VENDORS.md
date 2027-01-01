<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Lecture locale de politiques IPv4

Ces lecteurs expérimentaux acceptent des **extraits**. Les exemples de [fixtures/vendors](fixtures/vendors) sont synthétiques. Aucune compatibilité avec une version matérielle ou un export intégral n’a été validée sur équipement. Ne pas exécuter les exemples sur un pare-feu.

Utiliser une copie expurgée, sans secrets. Conserver l’ordre, les conditions, les indicateurs explicites et les dépendances des règles. Ne jamais retirer un critère pour contourner un refus. Un extrait ne permet pas de déduire le comportement global du pare-feu, notamment les règles implicites, les traductions, le routage ou les politiques héritées.

Depuis la racine du projet, après installation des dépendances, vérifier les lecteurs avec `python -m unittest -v test_vendors`. Exemple en Python :

~~~python
from pathlib import Path
from vendors import parse

texte = Path("fixtures/vendors/fortigate.conf").read_text(encoding="utf-8-sig")
regles = parse("fortigate", texte, "lab")
~~~

Chaque appel concerne un seul équipement. Limites du lecteur de 2 000 000 caractères et de 1 000 règles, sous réserve de limites supplémentaires de l’application. Une anomalie annule tout l’import. Le propriétaire est vide. Le champ log reflète l’option de la règle, sans garantie de collecte effective. Les commentaires, descriptions et métadonnées administratives ne sont pas importés.

## Profils et références

Références éditeurs consultées le 29 décembre 2026. Les noms et restrictions ci-dessous décrivent le code de ce projet. Les liens documentent les formats et commandes, sans certifier les exemples.

### FortiGate · fortigate

[Exemple CLI](fixtures/vendors/fortigate.conf). Sections config firewall address (ipmask et masque décimal), service custom (une plage TCP ou UDP sans port source) puis policy (edit numérique). Tout objet référencé doit précéder son emploi, sauf all et ALL supposés universels. Action accept ou deny, état enable ou disable, logtraffic all ou disable, horaire always, interfaces any. Refus des groupes, des champs inconnus, du NAT activé et des valeurs implicites de statut, d’action ou de journalisation. Une sauvegarde complète ou un affichage omettant ces valeurs ne convient pas.

Fortinet, FortiOS, [référence des politiques](https://docs.fortinet.com/document/fortigate/latest/cli-reference/333889629/config-firewall-policy), [adresses](https://docs.fortinet.com/document/fortigate/7.2.3/cli-reference/254620/config-firewall-address) et [services](https://docs.fortinet.com/document/fortigate/7.6.0/administration-guide/656084/firewall-policy).

### PAN-OS · panos

[Exemple XML](fixtures/vendors/panos.xml). Extraire le seul élément rules de rulebase/security/rules, sans enveloppe API, déclaration, commentaire, espace de noms ni DTD. Règles universal, un membre par champ, adresses IPv4 littérales alignées ou any. Zones, utilisateur, application, service et catégorie doivent valoir any. Refus de application-default, des négations et des objets nommés. disabled, log-start et log-end explicites. Une journalisation au début ou à la fin suffit. deny et drop deviennent deny.

Palo Alto Networks, [configuration XML](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/configuration-api) et [hiérarchie PAN-OS 12.1](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-12-1-configure-cli-command-hierarchy).

### Check Point · checkpoint

[Exemple JSON](fixtures/vendors/checkpoint.json). Profil restreint de show-access-rulebase, objets intégrés, numérotation continue de 1 à total, sans section ni couche imbriquée. Une seule source et destination chacune, host IPv4 ou CpmiAnyObject Any. Service, VPN, temps et contenu éventuel universels. Installation sur Policy Targets seulement. Accept ou Drop, suivi Log ou None. L’identifiant est le champ uid. Les options supplémentaires et les exports sur plusieurs pages sont refusés. Pour les pages avec dictionnaire, utiliser le [profil IPv4 avec groupes et sections](docs/checkpoint-dictionnaire.md) et son [exemple JSON](examples/checkpoint-dictionary.json). Le détail des champs varie selon la réponse. Le schéma intégral n’a pas pu être vérifié dans la documentation interactive.

Check Point, [Management API Reference](https://sc1.checkpoint.com/documents/latest/APIs/#web/show-access-rulebase) et [implémentation du client de gestion](https://github.com/CheckPointSW/mcp-servers/blob/main/packages/management/src/index.ts).

### Stormshield · stormshield

[Exemple SERVERD](fixtures/vendors/stormshield.txt). Lecture de lignes CONFIG FILTER RULE INSERT en majuscules, ajout en fin de liste à partir d’une politique locale vide. Un index pour tout le fichier. Identifiant synthétique index-position. Seuls pass et block, état on ou off, loglevel none ou log, ipproto TCP, UDP ou any, cibles et ports any, horaire anytime. Aucun envoi ni exécution. Le CSV brut de CONFIG FILTER EXPORT n’est pas pris en charge. Les en-têtes de ce CSV restent à confirmer selon la version.

Stormshield, SNS 5, [INSERT](https://documentation.stormshield.eu/SNS/v5/en/Content/CLI_Serverd_Commands_reference_Guide_v5/Commands/serverd/CONFIG.FILTER.RULE.INSERT.htm) et [UPDATE](https://documentation.stormshield.eu/SNS/v5/en/Content/CLI_Serverd_Commands_reference_Guide_v5/Commands/serverd/CONFIG.FILTER.RULE.UPDATE.htm), SNS 4, [EXPORT](https://documentation.stormshield.eu/SNS/v4/en/Content/CLI_Serverd_Commands_reference_Guide_v4/Commands/serverd/CONFIG.FILTER.EXPORT.htm).
