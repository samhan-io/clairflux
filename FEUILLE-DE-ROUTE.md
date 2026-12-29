# Feuille de route

Mise à jour du 29 décembre 2026. La jauge porte sur un périmètre précis. Un lecteur validé sur un exemple ne prend pas nécessairement en charge toutes les versions du produit.

| Niveau | Preuve |
|---|---|
| ![1 sur 5](docs/jauges/1.svg) | Format ou comportement étudié et documenté |
| ![2 sur 5](docs/jauges/2.svg) | Lecture des données ou premier fonctionnement local |
| ![3 sur 5](docs/jauges/3.svg) | Fonction reliée au parcours d’utilisation |
| ![4 sur 5](docs/jauges/4.svg) | Tests automatisés sur données synthétiques |
| ![5 sur 5](docs/jauges/5.svg) | Résultat reproduit et documenté sur infrastructure représentative, versions identifiées |

## Prochaines validations

[État des connecteurs](docs/compatibilite.md) · [Résultats Samba AD et charge locale](docs/lab.md)

- [ ] Qualifier chaque client HTTPS sur une maquette constructeur avec version, contexte et comparaison des décisions.
- [ ] Vérifier les routes effectives Azure et les tables de transit des pare-feu.

- [ ] Comparer les décisions du simulateur à celles d’une maquette FortiOS et PAN-OS, en documentant les zones et services non représentables.
- [ ] Caractériser les variantes CSV Stormshield et les règles avec dictionnaire d’objets Check Point.
- [ ] Tester sur Windows Server Active Directory les comptes UPN, la désactivation et le renouvellement des certificats.
- [ ] Mesurer les temps de calcul aux plafonds annoncés avec proxy TLS, lectures et écritures simultanées.
- [ ] Vérifier les procédures de restauration chez un exploitant et conduire une revue de sécurité indépendante.

## Évolutions envisagées

La priorité est de lire davantage de configurations sans perdre les conditions de filtrage. Viennent ensuite les connecteurs directs en lecture seule, l’import des tables de routage, la gestion des objets et groupes et les comparaisons de chemins aller-retour.

## Aider à valider un cas

Fournir le modèle, la version, un scénario synthétique minimal, un flux et la décision attendue. Consulter [CONTRIBUTING.md](CONTRIBUTING.md) avant tout partage. Les validations de terrain devront préciser les délimitations de leur périmètre.
