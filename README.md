# ClairFlux

Un projet de **Thomas SAUTIER [@Samhan](https://github.com/samhan-io)**.

Retrouver la règle qui décide d’un accès, suivre le trajet d’un flux IPv4 ou IPv6 entre commutateurs L3, routeurs, pare-feu et répartiteurs et faire relire une modification avant de l’accepter dans l’inventaire. ClairFlux s’installe sur un poste ou sur un serveur de l’équipe réseau.

**[Essayer la démo](https://samhan-io.github.io/clairflux/demo/)** · [Compatibilité par technologie](docs/compatibilite.md) · [Contextes réseau](docs/contextes.md) · [Laboratoires](docs/lab.md) · [Changements](docs/changements.md) · [Manuel](https://samhan-io.github.io/clairflux/manuel/) · [Installer le serveur](docs/exploitation.md) · [Feuille de route officielle](ROADMAP.md) · [Nouveautés](NOUVEAUTES.md)

[![Tests](https://github.com/samhan-io/clairflux/actions/workflows/tests.yml/badge.svg)](https://github.com/samhan-io/clairflux/actions/workflows/tests.yml) [![Licence GPLv3](https://img.shields.io/badge/licence-GPLv3-007b70)](LICENSE)

[Collecte automatique des alertes TLS](docs/f5-tls-events.md) · [TLS BIG-IP](https://samhan-io.github.io/clairflux/demo/#carte/tls) · [Stockage et rôles](docs/registre-postgresql.md) · [Registre permanent et collecte SSH/API](docs/equipements.md) · [Session répliquée](https://samhan-io.github.io/clairflux/demo/#carte/ha) · [Refus au retour](https://samhan-io.github.io/clairflux/demo/#carte/ha-refus) · [Collecte HA](docs/collecte-ha.md) · [Laboratoire KVM](docs/lab-ha.md) · [Diagnostic TLS BIG-IP et limites](docs/bigip-tls.md)

> **Bêta 0.3.10.** Les tests utilisent des configurations fictives. Validez les résultats sur une maquette de votre infrastructure avant toute décision opérationnelle. ClairFlux ne modifie aucun équipement.

*English — Self-hosted firewall policy review, IPv4/IPv6 path tracing, NAT, change approval and audit reports. French interface. The public demo uses synthetic data and precomputed flows.*

![Tableau de bord de démonstration](site/dashboard.png)

[**Explorer la carte interactive**](https://samhan-io.github.io/clairflux/demo/#carte) · [Lire les chemins et les blocages](ROUTING.md) · [Tous les chemins](docs/multipath.md)

Exemples interactifs · [Allers et retours multiples](https://samhan-io.github.io/clairflux/demo/#carte/retours) · [Retour asymétrique](https://samhan-io.github.io/clairflux/demo/#carte/asymetrie) · [Retour symétrique](https://samhan-io.github.io/clairflux/demo/#carte/symetrie) · [Interpréter le retour](docs/retour.md) · [Palo Alto inter-VSYS](https://samhan-io.github.io/clairflux/demo/#carte/vsys-refus) · [BIG-IP et domaine parent](https://samhan-io.github.io/clairflux/demo/#carte/parent) · [Isolation stricte](https://samhan-io.github.io/clairflux/demo/#carte/isolation) · [Deux branches ECMP en IPv6](https://samhan-io.github.io/clairflux/demo/#carte/ecmp)

[![Chemin simulé entre Paris et Nantes avec SNAT et DNAT](site/chemin.png)](https://samhan-io.github.io/clairflux/demo/#carte)

## Où en est le projet ?

Les [cinq niveaux](FEUILLE-DE-ROUTE.md) indiquent les vérifications réalisées, indépendamment du nombre de fonctions couvertes.

| Fonction | Validation | Périmètre |
|---|---|---|
| [Inventaire et règles](IMPORTS.md) | ![4 sur 5](docs/jauges/4.svg) 4/5 | JSON, CSV, ACL Cisco ASA et chaîne FORWARD iptables |
| [Lecteurs constructeurs](VENDORS.md) | ![4 sur 5](docs/jauges/4.svg) 4/5 | Extraits FortiGate, PAN-OS, Check Point et scripts Stormshield |
| [Collecte](docs/collecte.md) | ![4 sur 5](docs/jauges/4.svg) 4/5 | [API et profils](docs/compatibilite.md), [inventaire normalisé](docs/inventaire.md) et revue sur données synthétiques |
| [Carte et chemins](ROUTING.md) | ![4 sur 5](docs/jauges/4.svg) 4/5 | IPv4/IPv6, routes actives importées, SNAT, DNAT, PAT, liaisons CGNAT et VIP |
| [Rapport](COMPLIANCE.md) | ![4 sur 5](docs/jauges/4.svg) 4/5 | Constats par règle et références NIST indicatives |
| [Revue en équipe](docs/exploitation.md) | ![4 sur 5](docs/jauges/4.svg) 4/5 | Quatre rôles, double contrôle, journal et reprise de version |
| [Annuaire](docs/exploitation.md) | ![4 sur 5](docs/jauges/4.svg) 4/5 | Liaison LDAPS testée sur OpenLDAP. UPN testé sur Samba AD, à confirmer sur domaine Windows |

## Essayer en trois minutes

Avec Python 3.14, depuis la racine du dossier, après activation d’un environnement virtuel. Sous Windows, [Lancer.cmd](Lancer.cmd) prépare cet environnement et ouvre la démonstration.

```sh
python -m pip install -r requirements.txt
python app.py --demo --open
```

1. Dans **Alertes**, ouvrir PAR-008. L’autorisation PAR-005 prend la décision avant ce refus.
2. Dans **Cartographie**, tracer le flux proposé. Paris traduit la source, Nantes la destination. Examiner les règles et les adresses à chaque étape.
3. Dans **Règles**, proposer un refus TCP 443 de 10.10.1.5 à 10.20.0.10 avant PAR-001 sur FW-PAR-01. Dans **Simulateur**, comparer la proposition à la version active.
4. Dans **Changements**, contrôler le détail puis accepter ou refuser. Le **Journal** conserve les versions précédentes. Reprendre une version crée une nouvelle demande.

La démo Web propose les mêmes écrans en lecture seule avec des scénarios précalculés. Pour essayer ses propres flux et imports, utiliser la version installée. Réserver le mode démonstration sans authentification à des données fictives.

## Installer pour une équipe

Configurer une origine publique HTTPS, un proxy TLS et un stockage persistant. [Le guide d’exploitation](docs/exploitation.md) détaille les certificats, le provisionnement des comptes, les sauvegardes et la restauration.

```sh
export CLAIRFLUX_ORIGIN=https://clairflux.example.net
docker compose up -d --build
docker compose exec clairflux python app.py --account camille --role editor
docker compose exec clairflux python app.py --account morgan --role reviewer
```

Aucun compte initial. Le serveur démarre avec un inventaire vide. Chaque approbation exige un compte différent du demandeur, même pour un administrateur. Les mots de passe locaux sont hachés avec Argon2id. Les règles et les motifs sont conservés en clair dans SQLite. Protéger l’hôte, les volumes et les sauvegardes.

## Limites à connaître

- Un import remplace la politique entière de chaque équipement fourni. Le remplacement global efface aussi la topologie. Relire les suppressions proposées. Utiliser un identifiant par contexte de filtrage.
- Les profils constructeurs sont partiels. Les API lisent des sous-ensembles documentés. Aucune découverte automatique.
- IPv4/IPv6 TCP et UDP, 1 000 règles par version, 2 000 équipements, 2 000 routes, 1 000 entrées NAT. Les POST JSON sont limités à 2 000 000 octets, enveloppe comprise.
- Le calcul applique la première règle active correspondante. Le masquage requiert une règle antérieure couvrant seule tous les critères. Le retour compare les itinéraires et inverse les traductions connues. La convergence dynamique et l’état des sessions restent hors modèle. Une simulation ne prouve pas qu’un service est accessible.
- Serveur unique, base SQLite locale. Prévoir des essais de charge, un contrôle des journaux, un exercice de restauration et une revue de sécurité avant mise en service. Les références NIST ne constituent pas une certification.

## Tester et participer

```sh
python -m unittest discover -v
python build_demo.py
python -m pip install ruff==0.17.8 playwright==1.66.1
ruff check .
python -m playwright install chromium
python tools/browser.py
```

Le projet recherche des **cas reproductibles de laboratoire**, en particulier des exports constructeur accompagnés de la version logicielle et du résultat attendu. Lire [les précautions de partage](CONTRIBUTING.md) avant de [déposer un ticket](https://github.com/samhan-io/clairflux/issues/new/choose). Pour une vulnérabilité, utiliser [le canal privé](SECURITY.md).

## Licence

Copyright © 2026 Thomas SAUTIER. [GNU GPL version 3 uniquement](LICENSE), identifiant SPDX `GPL-3.0-only`. Projet indépendant de [Samhan](https://samhan.fr).
