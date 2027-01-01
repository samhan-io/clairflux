# Revue des références aux objets FortiGate

Préparez un extrait UTF-8 d’un seul VDOM IPv4. Gardez les sections suivantes lorsqu’elles existent.

- Adresses et groupes — `config firewall address` et `config firewall addrgrp`.
- Services et groupes — `config firewall service custom` et `config firewall service group`.
- Règles — `config firewall policy`.

Retirez les autres sections et les lignes qui encadrent le VDOM. L’outil refuse les commandes ou champs qu’il ne reconnaît pas. Pour essayer avec les données fictives du dépôt, lancez cette commande.

```sh
python -m tools.review_objects --config fixtures/vendors/fortigate.conf
```

Le rapport JSON indique l’empreinte SHA-256 de l’extrait, l’heure UTC de la revue, la ligne de chaque définition et les lignes où le nom est référencé. Les adresses et les services ont chacun leur espace de noms. Les noms intégrés `all` pour les adresses et `ALL` pour les services sont reconnus. Les autres noms sans définition dans l’extrait figurent dans `unresolved`.

| État | Référence dans l’extrait |
|---|---|
| `direct` | Le nom figure dans `srcaddr`, `dstaddr` ou `service` d’une politique. |
| `indirect` | Le nom est accessible depuis une politique via un ou plusieurs groupes. `group_depth` compte le nombre de liens et `policy` indique l’un des chemins les plus courts. |
| `groupe_seul` | Un groupe cite le nom. Aucun chemin depuis une politique n’a été trouvé. |
| `sans_reference_dans_export` | Aucun champ examiné ne cite le nom dans cet extrait. |

Les politiques désactivées et les membres d’exclusion comptent comme références configurées. Le parcours des groupes traite chaque définition atteinte une seule fois. La présence d’une référence ne mesure aucun trafic. Avant d’envisager une suppression, confronter le rapport aux autres sections de configuration et aux autres usages du VDOM. L’outil ne lit ni état matériel ni compteur.

Sources ClairFlux consultées le 1er janvier 2027, [export de recette](../fixtures/vendors/fortigate.conf), [collecteur FortiGate](api-fortigate.md), [analyseur local](../tools/review_objects.py) et [tests](../test_review_objects.py).
