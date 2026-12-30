<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Chemin retour et asymétrie

Dans **Cartographie**, activer **Calculer le retour** puis tracer le flux. Après un aller livré, passer de **Aller** à **Retour** pour lire le chemin de routage de la réponse. Par défaut, le retour part du dernier équipement de l’aller. Choisir un équipement de retour explicite lorsque la passerelle utilisée par la destination est connue. La [démo Asymétrie](https://samhan-io.github.io/clairflux/demo/#carte/asymetrie) permet de comparer ces deux vues.

Le calcul inverse les adresses et ports du flux arrivé, puis consulte la table de routage de chaque équipement traversé. Quand le retour repasse par l’équipement qui a traduit le flux aller, il inverse la traduction si ses valeurs sont connues. Cela couvre les DNAT et SNAT et les PAT ou CGNAT dont les ports nécessaires sont connus. Un aller terminé sur un réseau connecté indique où commencer la simulation. Il ne prouve pas quelle passerelle utilise réellement l’hôte.

ClairFlux compare la suite des équipements visités au retour avec l’ordre inverse des sauts aller. Un retour par un routeur, un pare-feu ou un contexte différent peut être signalé comme asymétrique. Cette vérification porte sur les équipements et contextes modélisés. Les interfaces empruntées, les états de session et les politiques de retour restent hors du calcul.

## Reproduire une divergence

Dans [l’exemple asymétrique](https://samhan-io.github.io/clairflux/demo/#carte/asymetrie), le client `198.18.51.5` atteint `198.18.52.10` via RTR-LAN, FW-Centre et RTR-DMZ. Au retour, RTR-DMZ choisit le préfixe `198.18.51.0/25` via RTR-Sud, plus spécifique que `198.18.51.0/24` via FW-Centre. La carte souligne le premier équipement différent. Dans [l’exemple symétrique](https://samhan-io.github.io/clairflux/demo/#carte/symetrie), le client `198.18.51.150` se trouve hors de ce /25 et le retour repasse par FW-Centre. [Topologie utilisée](../examples/topology.json) · [Tests de routage](../test_return_path.py).

La démo publique propose des résultats précalculés. Sur une installation locale, le champ **Départ retour** permet de saisir la passerelle réelle de la cible. La vue Topologie surligne les routes du sens choisi. L’export du retour inclut le chemin aller sous `forward` et le trajet affiché sous `result`.

## Lire le résultat

| Verdict | Signification |
| --- | --- |
| `symmetric` | Le retour est résolu et traverse les équipements de l’aller dans l’ordre inverse. |
| `asymmetric` | Le retour est résolu et sa liste d’équipements diffère du chemin inverse attendu. |
| `unknown` | Le retour ne peut être résolu avec les données et le modèle disponibles. Consulter le message et le parcours partiel, lorsqu’il existe. |

Un aller bloqué, un prochain saut ambigu au retour, une boucle, une route manquante, un refus d’isolation entre contextes ou une traduction non inversable peuvent rendre le verdict indéterminé. Un VIP BIG-IP en mode proxy constitue une autre limite, car les connexions côté client et côté serveur ne forment pas un retour unique. Même lorsque **Tous les chemins** est activé pour l’aller, les alternatives ECMP du retour restent indéterminées. Le retour est borné à 128 sauts et 8 192 entrées de route consultées, et expose au plus 32 candidats.

Un trajet symétrique ne garantit pas l’établissement d’une session. Un trajet asymétrique ne suffit pas à conclure au blocage du trafic. FortiOS peut traiter le trafic asymétrique différemment selon la présence d’une session et la configuration. PAN-OS peut modifier le trajet effectif au moyen de l’option **Symmetric Return** d’une règle de routage par politique. Le modèle ne simule ni ces mécanismes ni la synchronisation d’état entre équipements. [Fortinet, FortiOS 7.2.3, Routing concepts](https://docs.fortinet.com/document/fortigate/7.2.3/administration-guide/139692/routing-concepts) · [Palo Alto Networks, PAN-OS 11.1, Egress Path and Symmetric Return](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/policy-based-forwarding/pbf/egress-path-and-symmetric-return). Références consultées le 30 décembre 2026.

## Requête API

Envoyer le flux à `POST /api/trace` dans une session autorisée. Remplacer `base` par la version courante. `return_device` est facultatif. Pour un flux avec PAT ou CGNAT, renseigner `src_port` si le port source initial est connu.

```json
{
  "base": 1,
  "device": "FW-01",
  "src": "192.0.2.10",
  "dst": "198.51.100.20",
  "proto": "tcp",
  "port": 443,
  "roundtrip": true
}
```

Le champ `return_analysis` est associé au résultat de l’aller. Avec `multipath: true`, il est associé à chaque élément de `paths`. L’indicateur `complete` de la réponse multichemin décrit l’exploration de l’aller. [Mode Tous les chemins](multipath.md).

| Champ de `return_analysis` | Contenu |
| --- | --- |
| `verdict` | `symmetric`, `asymmetric` ou `unknown`. |
| `message` | Explication du verdict. |
| `expected` | Liste des identifiants d’équipement attendus, dans l’ordre inverse de l’aller. |
| `observed` | Liste des identifiants d’équipement effectivement parcourus par la simulation de retour. |
| `divergence` | Index de la première divergence en partant de zéro, ou `null`. |
| `path` | Trace du retour, éventuellement partielle. Peut valoir `null` lorsqu’aucun retour ne peut être calculé. |
