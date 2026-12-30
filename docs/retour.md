<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Chemin retour et asymétrie

Dans **Cartographie**, activer **Calculer le retour** puis tracer le flux. Après un aller livré, passer de **Aller** à **Retour** pour lire le chemin de routage de la réponse. Par défaut, le retour part du dernier équipement de l’aller. Choisir un équipement de retour explicite lorsque la passerelle utilisée par la destination est connue. La [démo Asymétrie](https://samhan-io.github.io/clairflux/demo/#carte/asymetrie) permet de comparer ces deux vues.

Le calcul inverse les adresses et ports du flux arrivé, puis consulte la table de routage de chaque équipement traversé. Quand le retour repasse par l’équipement qui a traduit le flux aller, il inverse la traduction si ses valeurs sont connues. Cela couvre les DNAT et SNAT et les PAT ou CGNAT dont les ports nécessaires sont connus. Un aller terminé sur un réseau connecté indique où commencer la simulation. Il ne prouve pas quelle passerelle utilise réellement l’hôte.

ClairFlux compare la suite des équipements visités au retour avec l’ordre inverse des sauts aller. Un retour par un routeur, un pare-feu ou un contexte différent peut être signalé comme asymétrique. Cette vérification porte sur les équipements et contextes modélisés. Le calcul des routes ne détermine ni les interfaces physiques réellement empruntées ni la politique de retour. Un relevé de session peut compléter le résultat.

## Reproduire une divergence

Dans [l’exemple asymétrique](https://samhan-io.github.io/clairflux/demo/#carte/asymetrie), le client `198.18.51.5` atteint `198.18.52.10` via RTR-LAN, FW-Centre et RTR-DMZ. Au retour, RTR-DMZ choisit le préfixe `198.18.51.0/25` via RTR-Sud, plus spécifique que `198.18.51.0/24` via FW-Centre. La carte souligne le premier équipement différent. Dans [l’exemple symétrique](https://samhan-io.github.io/clairflux/demo/#carte/symetrie), le client `198.18.51.150` se trouve hors de ce /25 et le retour repasse par FW-Centre. [Topologie utilisée](../examples/topology.json) · [Tests de routage](../test_return_path.py).

La démo publique propose des résultats précalculés. Sur une installation locale, le champ **Départ retour** permet de saisir la passerelle réelle de la cible. La vue Topologie surligne les routes du sens choisi. L’export du retour inclut le chemin aller sous `forward` et le trajet affiché sous `result`.

## Comparer plusieurs retours

Activer **Tous les chemins** en plus de **Calculer le retour** pour explorer les prochains sauts de même préfixe lors du retour. Choisir d’abord une branche aller, puis afficher **Retour** pour sélectionner l’un de ses trajets retour. Chaque verdict compare ce retour à l’ordre inverse du même aller. Deux retours d’un même aller peuvent donc donner deux verdicts différents. [Démo des retours multiples](https://samhan-io.github.io/clairflux/demo/#carte/retours).

Dans cette démo, `198.18.53.5:51000` atteint `198.18.54.10:443` de RTR-LAN à RTR-DMZ via FW-Centre ou RTR-Sud. Pour l’aller via FW-Centre, le retour via FW-Centre est symétrique et le retour via RTR-Sud est asymétrique. Pour l’autre aller, les verdicts s’inversent.

L’exploration conserve jusqu’à 32 retours par aller. La requête partage un budget retour de 128 résultats, 4 096 sauts cumulés avec les préfixes rejoués, 4 Mio de JSON compact et 2 secondes à partir du début de l’analyse des retours. Chaque retour reste borné à 128 sauts et 8 192 entrées de route consultées.

## Lire le résultat

| Verdict | Signification |
| --- | --- |
| `symmetric` | Le retour est résolu et traverse les équipements de l’aller dans l’ordre inverse. |
| `asymmetric` | Le retour est résolu et sa liste d’équipements diffère du chemin inverse attendu. |
| `unknown` | Le retour ne peut être résolu avec les données et le modèle disponibles. Consulter le message et le parcours partiel, lorsqu’il existe. |

Un aller bloqué, une boucle, une route manquante, un refus d’isolation entre contextes ou une traduction non inversable peuvent rendre le verdict indéterminé. Un VIP BIG-IP en mode proxy constitue une autre limite, car les connexions côté client et côté serveur ne forment pas un retour unique. Avec **Calculer le retour** seul, un prochain saut ambigu au retour donne un résultat indéterminé et expose au plus 32 candidats.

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

Avec `roundtrip: true` seul, le résultat de l’aller contient `return_analysis`. Pour explorer les deux sens, ajouter `"multipath": true` à la même requête. Chaque élément aller de `paths` conserve `return_analysis` calculé en mode simple pour compatibilité. Lire `return_paths` en priorité pour examiner les retours détaillés.

| Champ de `return_paths` | Contenu |
| --- | --- |
| `paths` | Liste des analyses de retour au format `return_analysis`. Elle peut être vide si le budget est déjà épuisé. |
| `complete` | Vaut `true` si l’exploration des retours s’achève et que chaque verdict est déterminé. |
| `truncated` | Vaut `true` lorsqu’une limite interrompt l’exploration. |

Les indicateurs `complete` et `truncated` à la racine restent propres aux allers. [Mode Tous les chemins](multipath.md).

| Champ de `return_analysis` | Contenu |
| --- | --- |
| `verdict` | `symmetric`, `asymmetric` ou `unknown`. |
| `message` | Explication du verdict. |
| `expected` | Liste des identifiants d’équipement attendus, dans l’ordre inverse de l’aller. |
| `observed` | Liste des identifiants d’équipement effectivement parcourus par la simulation de retour. |
| `divergence` | Index de la première divergence en partant de zéro, ou `null`. |
| `path` | Trace du retour, éventuellement partielle. Peut valoir `null` lorsqu’aucun retour ne peut être calculé. |

## Corrélation des sessions

Avec un [relevé HA](collecte-ha.md) sur la version active, chaque analyse de retour expose également `stateful`. La comparaison porte sur les adresses, le protocole et les deux ports, en tenant compte des traductions observables dans le modèle. Les observations futures ou vieilles de plus de cinq minutes sont ignorées. Une simulation de changement ne reprend aucune session de la version active.

| État | Interprétation |
| --- | --- |
| `observed` | Présence de session signalée sur chaque membre vérifié du trajet complet. La remise finale reste à vérifier. |
| `blocked` | Refus observé sur le tuple de retour à ce saut. |
| `risk` | Session signalée absente ou synchronisation indisponible. |
| `unknown` | Preuves absentes, insuffisantes ou contradictoires. |

Une synchronisation active à elle seule ne garantit aucune réplication. Les observations de synchronisation et de réplication viennent de l’import. Les collecteurs HTTPS actuels relèvent uniquement la présence locale. Un tuple peut être réutilisé pendant la fenêtre de cinq minutes. Confirmer l’heure et la référence dans les journaux avant d’attribuer un incident au flux étudié.
