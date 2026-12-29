# Nouveautés

## 0.3.0 — Bêta du 29 décembre 2026

- Clients HTTPS et profils d’inventaire en lecture avec proposition de changement. [Matrice et limites](docs/compatibilite.md).
- Calcul du chemin depuis une adresse source, comparaison de versions, IPv6, PAT, CGNAT sur liaison connue, VIP et profils de transit.
- Conversion de tables de routage Linux et six parcours de démonstration.
- Cache de la version active, [essais Samba AD et charge](docs/lab.md).

## 0.2.0 — Bêta du 29 décembre 2026

- Inventaire IPv4, alertes et comparaison de règles ordonnées.
- Carte interactive, traduction d’adresses et suivi du chemin entre équipements.
- Quatre profils constructeur expérimentaux et collecte d’exports.
- Rapport JSON avec références de contrôles, journal de versions et revue à deux comptes.
- Service Docker, sessions révocables, comptes locaux et LDAPS.
- Démonstration publique sur maquette fictive, manuel et parcours automatiques dans Chromium.

### Depuis la version locale 0.1

Exporter les règles au format JSON et commencer avec une base serveur vierge. Importer le fichier et faire relire la proposition. Les décisions antérieures restent dans l’ancienne base. Conserver cette dernière hors du dépôt. Le nouveau serveur refuse de réutiliser une base de démonstration en mode authentifié.
