# Nouveautés

## 0.3.11 — Bêta du 2 janvier 2027

- Les fiches API BIG-IP, FortiGate, PAN-OS et SNS permettent de [conserver des identifiants chiffrés](docs/equipements.md) et de les réutiliser pour les tests et les collectes manuelles.
- Les configurations et les routes ont chacune leur intervalle, leur dernier résultat et leur prochaine échéance. Les changements restent soumis à revue.

## 0.3.10 — Bêta du 1er janvier 2027

### Équipements

- [Tester la connexion et collecter maintenant](docs/equipements.md) depuis les fiches API BIG-IP LTM, FortiGate, PAN-OS et SNS. Le diagnostic indique l’étape, la durée et les contrôles à effectuer. Une configuration différente reste soumise à revue.
- Le panneau de collecte TLS BIG-IP peut tester sa source enregistrée ou récupérer immédiatement les nouvelles alertes.

### Carte et démo

- [Rejouez quatre trajets](https://samhan-io.github.io/clairflux/#demo) depuis l’accueil. Dans le [scénario HA](https://samhan-io.github.io/clairflux/demo/#carte/ha-refus), le flux passe à l’aller et le second pare-feu le refuse au retour.
- La carte distingue [l’état du cluster, la synchronisation de la configuration et la présence d’une session](docs/collecte-ha.md).
- Sur BIG-IP, la carte signale les [certificats qui expirent dans les 30 jours](docs/bigip-tls.md). Le collecteur reconnaît les noms SNI comme `*.vip.test`. Si le profil hérite de sa chaîne de certificats, l’échéance reste inconnue.
- La fiche BIG-IP conserve la [dernière lecture réussie](docs/f5-tls-events.md) après un échec. La recherche dans les journaux LTM reste limitée à la fenêtre de corrélation, même quand plusieurs connexions réutilisent un port.

### Changements et accès

- Associez un ticket à une demande, fixez une date de fin d’exception et consignez un justificatif après déploiement. [Comparez les trajets avant et après le changement](docs/comparer-chemins.md). L’option `--roundtrip` inclut le retour.
- Les administrateurs peuvent [consulter les accès](docs/exploitation.md) depuis la vue d’ensemble. Chaque fiche affiche les [vingt dernières comparaisons de configuration](docs/collecte.md).
- Les éditeurs locaux dont le nom commence par `svc-` sont réservés aux collectes. [Vérifiez les comptes personnels avant la mise à jour](docs/exploitation.md). Modifier un compte interrompt toute tentative de connexion en cours.

### Imports et contrôles

- Check Point accepte les [dictionnaires IPv4 et les groupes imbriqués](docs/checkpoint-dictionnaire.md). Les collecteurs refusent les couches Panorama héritées visibles dans un export local et les lignes SERVERD de structure inconnue.
- Retrouvez les [règles qui citent un objet FortiGate](docs/revue-objets.md), directement ou via un groupe. Vous pouvez aussi [rapprocher les compteurs d’un export](docs/revue-compteurs.md).
- Le [catalogue](docs/catalogue.md) recense 66 profils et précise les données que chaque pilote sait lire.

### Tests et restauration

- [Comparez le journal SQLite aux révisions PostgreSQL](docs/registre-postgresql.md) après une interruption. Les essais couvrent la restauration des deux bases, le renouvellement du certificat PostgreSQL et la reprise avec le coffre BIG-IP.
- Les [tests de charge](docs/charge.md) mesurent la mémoire, le débit et les temps de réponse pendant les lectures et écritures simultanées.
- Les tests hors ligne couvrent aussi les [droits](test_role_matrix.py), les [plans du laboratoire](test_appliances_roadmap.py) et le [traitement des flux FortiGate](docs/fortigate-scenarios.md).

## 0.3.9 — Bêta du 31 décembre 2026

- [Configuration des collectes TLS depuis la fiche BIG-IP](docs/f5-tls-events.md) pour les administrateurs, en API ou syslog. Démarrage avec le serveur, suivi des tentatives et désactivation depuis l’interface.
- Jeton chiffré par équipement, effacement à la désactivation et contrôle des droits et révisions avant et après lecture. Tests sur données synthétiques.

## 0.3.8 — Bêta du 31 décembre 2026

- [Collecte automatique des échecs TLS BIG-IP](docs/f5-tls-events.md) par lecture iControl REST expérimentale ou suivi d’un fichier syslog dédié. Le service fonctionne en lecture seule sur le BIG-IP.
- Dans Cartographie, ouvrir Alertes TLS puis Tracer ce flux. La carte distingue un échec observé, un indice de vérification X.509 et une attribution incertaine. L’association côté serveur après SNAT demande une télémétrie complémentaire.
- Tests sur journaux synthétiques et réponses simulées. Qualification sur appliance à effectuer.

## 0.3.7 — Bêta du 31 décembre 2026

- Diagnostic TLS BIG-IP sur la carte, profils Client SSL et Server SSL, certificats, SNI et observations par membre. Deux exemples fictifs distinguent les échecs côté VIP et côté serveur.
- Registre interne SQLite ou externe PostgreSQL, migration explicite des fiches et historique. Rôle de gestionnaire d’inventaire indépendant des changements de politique.
- [Feuille de route officielle](ROADMAP.md) et correction du contrôle des chemins temporaires Windows dans le test OpenSSH.

## 0.3.6 — Bêta du 30 décembre 2026

- Vue d’ensemble filtrable par site, constructeur et équipement, avec règles à examiner et historique des fiches.
- Rapport de revue étendu à sept contrôles NIST avec éléments disponibles et vérifications à effectuer.
- Registre persistant des équipements, gestion des adresses IPv4, IPv6 et DNS, historique des révisions, archivage et restauration.
- Préremplissage des propositions de topologie depuis le registre et contrôle de la révision pour les collectes.
- Sélection du transport API ou SSH. Premier profil SSH en lecture pour FortiGate, avec vérification de la clé hôte, du numéro de série et du VDOM.

## 0.3.5 — Bêta du 30 décembre 2026

- Chaque retour peut afficher les observations de session par membre HA, les refus localisés et les incertitudes de synchronisation.
- Collecte HTTPS ciblée FortiGate et PAN-OS, import transactionnel des observations horodatées et plans de laboratoire KVM pour quatre constructeurs.
- Deux démonstrations fictives illustrent la réplication et le refus. La validation de basculement sur équipements reste ouverte.

## 0.3.4 — Bêta du 30 décembre 2026

- [Retours multiples par chemin aller](docs/retour.md) en combinant les options **Tous les chemins** et **Calculer le retour**.
- Verdict par paire de trajets, sélection sur la carte, comparaison des versions et export des branches. Les limites de calcul sont signalées.
- [Démonstration ECMP](https://samhan-io.github.io/clairflux/demo/#carte/retours) avec deux allers et deux retours par aller.

## 0.3.3 — Bêta du 30 décembre 2026

- [Calcul du routage retour](docs/retour.md) par branche aller, avec départ configurable et inversion des traductions connues.
- Comparaison des équipements et des contextes, premier écart signalé sur la carte, choix du sens et export JSON. Deux scénarios supplémentaires illustrent l’effet d’une route plus spécifique.
- Les retours ambigus, les VIP en mode proxy et les correspondances NAT incomplètes restent indéterminés. Aucune vérification d’état de session.

## 0.3.2 — Bêta du 30 décembre 2026

- [Contextes réseau](docs/contextes.md) pour FortiGate, PAN-OS et BIG-IP. La carte et l’export identifient les passages autorisés ou bloqués.
- [Tous les chemins](docs/multipath.md) pour les départs multiples, les prochains sauts au même préfixe et les membres de pool. Comparaison des branches et de leurs décisions dans l’inventaire et les demandes.
- Collecte des liaisons PAN-OS déclarées et des Route Domains F5. Contrôle du contexte avant proposition. Quatorze exemples interactifs sur données fictives.

## 0.3.1 — Bêta du 30 décembre 2026

- [Carte interactive](ROUTING.md) avec panneau de recherche, zoom, déplacement et inspection des équipements.
- Chemin surligné, traductions avant et après, distinction entre refus explicite et trajet indéterminé.
- Comparaison graphique avec une demande et export JSON du chemin. Neuf scénarios publics.
- Étapes internes, références constructeur et [liens inter-VDOM](ROUTING.md) déclarés sur FortiGate.
- [Revue de provenance](docs/provenance.md) avant publication.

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
