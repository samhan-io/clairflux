# Feuille de route officielle de ClairFlux

État du 2 janvier 2027 · Bêta 0.3.11 · [Compatibilité par technologie](docs/compatibilite.md) · [Versions livrées](NOUVEAUTES.md) · [Contribuer](CONTRIBUTING.md)

Ce document centralise les travaux connus. Les priorités indiquent un ordre de travail, sans date de livraison promise. Un test sur données synthétiques ne qualifie aucun firmware. Les changements proposés restent soumis à une revue humaine. Le logiciel n’écrit pas sur les équipements.

## Ce qui fonctionne et ce qui reste à prouver

| Domaine | Disponible en bêta | Preuve et limite |
| --- | --- | --- |
| Inventaire | [Test de connexion et collecte à la demande sur quatre familles API](docs/equipements.md), fiches versionnées, sites, modèles, contextes, transport, archivage et historique. SQLite ou PostgreSQL pour les fiches. | [Tests du registre](test_equipment.py) et [migration PostgreSQL](test_equipment_pg.py). Une instance applicative garde sa base locale. |
| Accès | Comptes locaux et LDAPS, rôles, séparation demandeur et décideur, gestionnaire d’inventaire. | [Droits](docs/registre-postgresql.md). Les autorisations sont globales. |
| Carte | IPv4 et IPv6, règles d’origine quand connues, NAT, routes, contextes, ECMP aller et retour et divergences. | [Modèle de routage](ROUTING.md). Les branches sont bornées et les données manquantes doivent rester visibles. |
| Sessions | Corrélation par tuple et par membre, réplication ou refus signalé, observabilité des incertitudes. | [Relevés HA](docs/collecte-ha.md). La santé du cluster ne prouve pas la présence d’une session. |
| BIG-IP TLS | Profils Client SSL et Server SSL, SNI, échéances, analyse par membre et [alertes LTM automatiques](docs/f5-tls-events.md). | [Protocole de validation](docs/bigip-tls.md). Réponses iControl simulées et essais TLS locaux. |
| Revue | Alertes, doublons, règles masquées, changements, tableau de bord, export de revue NIST. | [Périmètre du rapport](COMPLIANCE.md). Aucune certification. |

## Avancées locales en cours de validation

- **F5-01 et TLS-03** · [Préavis de 30 jours](docs/bigip-tls.md), [rotation et réutilisation de ports sur données synthétiques](test_tls_watch.py). Il reste à comparer avec les événements TMOS réels.
- **IAM-01** · [Cinq rôles et sept opérations](test_role_matrix.py), [comptes de service et révocation en cours de connexion](test_service_identity.py). Le bind LDAP est simulé.
- **OPS-01** · [Mémoire et seuils HTTP, collecte syslog simultanée aux écritures, historiques et chemins multiples](docs/charge.md). Définir les objectifs de production sur machine cible.
- **LAB-01 et FGT-01** · [Plans des quatre paires](test_appliances_roadmap.py) et [ordre des traductions IPv4 et IPv6](docs/fortigate-scenarios.md) vérifiés hors équipement.
- **PAN-01 et SNS-01** · [Couches Panorama visibles](docs/api-panos.md) et [lignes SERVERD non reconnues](docs/api-stormshield.md) refusées dans les cas testés sur réponses synthétiques.
- **NET-02 et CHG-02** · [Comparaison aller-retour d’une demande à sa base et référence facultative de ticket](docs/comparer-chemins.md). [Échéance des exceptions et justificatifs déclaratifs](docs/comparer-chemins.md). La vérification externe du déploiement reste ouverte.
- **AUD-02** · [Rapprochement de compteurs horodatés avec un export de règles](docs/revue-compteurs.md). [Revue des références directes et indirectes](docs/revue-objets.md) sur extraits FortiGate IPv4.
- **HA-02** · La carte distingue [santé du cluster, synchronisation de configuration et état des sessions](docs/collecte-ha.md). Les collectes automatiques BIG-IP et SNS restent ouvertes.
- **COL-02 et IAM-02** · Les [collectes de configuration](docs/collecte.md) alimentent la revue des accès et les vingt dernières comparaisons sont visibles depuis la fiche.
- **IAM-02** · [Revue des accès en console ou dans l’interface administrateur](docs/exploitation.md) à la demande. Les droits par site et les groupes AD restent à traiter.
- **TLS-03 et COL-02** · [SNI générique et détection de chaîne héritée](docs/bigip-tls.md) et [dernière lecture automatique réussie](docs/f5-tls-events.md) pour BIG-IP. La priorité réelle des profils reste à vérifier sur TMOS.
- **DB-01 et SEC-01** · [Restauration coordonnée, arrêt, renouvellement du certificat et rotation du mot de passe](docs/registre-postgresql.md) sur boucle locale. [Coffre BIG-IP restauré séparément](docs/f5-tls-events.md) avec transport simulé. Les essais distants et la revue indépendante restent ouverts.
- **HA-01 et HA-02** · [Matrice synthétique](test_ha_matrix.py) sur les preuves de session en retour asymétrique. Les relevés en basculement réel restent à effectuer.
- **P2** · [Fiches générées depuis le catalogue](docs/catalogue.md) avec transports et périmètre des pilotes du registre. Les firmwares restent à qualifier.

## P0 · Conditions à satisfaire avant qualification en production

| Référence | Travail restant | Critère de clôture |
| --- | --- | --- |
| LAB-01 | Réunir les droits d’usage des paires et l’image VM-Series. Préparer clients et serveurs Linux isolés. | Quatre paires inventoriées avec mode, ressources, image, licence et procédure de remise à zéro. [Lab HA](docs/lab-ha.md) |
| F5-01 | Qualifier iControl et les scénarios L4, terminaison seule et rechiffrement sur BIG-IP VE. | Comparer séparément les deux négociations, les certificats, le SNI, le membre et les alertes, avec expiration, refus et expiration tolérée. Inclure les Route Domains. |
| FGT-01 | Valider politiques, routes, SSH, ordre DNAT, routage, filtrage, SNAT et inter-VDOM sur FortiOS. | Vérifier les numéros de règles, les valeurs par défaut omises en SSH, IPv4 et IPv6, NAT central et refus sans traduction partielle. |
| PAN-01 | Qualifier PAN-OS et Panorama, VSYS, routeurs virtuels, zones et politiques héritées. | Comparer les routes, les règles effectives et les sessions observées sur les deux membres, avec et sans asymétrie. |
| SNS-01 | Valider les variantes SERVERD, objets, règles et routes de SNS. | Comparer l’ordre et les décisions à la console sur versions identifiées. Documenter les données non modélisables. |
| HA-01 | Tester un flux TCP établi, le retour asymétrique et le basculement avec puis sans reprise de session sur chaque paire. | Captures horodatées, identifiant de session, état de chaque pair, pertes mesurées et diagnostic de la carte comparés. |
| DB-01 | Qualifier PostgreSQL distant avec certificats, panne, rotation des secrets et restauration coordonnée des deux bases. | Aucun repli implicite. Vérifier la réconciliation du journal local et des révisions distantes après interruption. |
| IAM-01 | Tester Windows Server AD, renouvellement LDAPS, révocation et séparation des droits. | Matrice des accès positifs et négatifs testée pour tous les rôles, y compris les comptes de service. |
| OPS-01 | Rejouer les essais de charge avec collectes, écritures, historiques et chemins multiples simultanés. | Publier machine, jeu de données, débit, erreurs, p95, mémoire et seuils acceptés. [Protocole](docs/lab.md) |
| SEC-01 | Auditer l’accès aux secrets, les sauvegardes, les exports, les dépendances et la provenance visuelle. | Revue indépendante, corrections vérifiées et exercice de restauration documenté. |

## P1 · Étendre les analyses et l’exploitation

- [x] **TLS-02** Corréler les échecs BIG-IP 01260013 aux flux TCP par API ou syslog. [Limites et procédure](docs/f5-tls-events.md).
- [x] **TLS-04** Configurer et arrêter la collecte automatique depuis la fiche BIG-IP, conserver le réglage et consulter le dernier état.
- [ ] **TLS-03** Qualifier les formats par version TMOS sur appliance, tester les rotations sous charge et les réutilisations de ports sur équipement. Traiter héritage, certificats multiples, SNI générique, mTLS, chaînes intermédiaires, révocation, profils dynamiques et politiques L7.
- [ ] **NET-02** Étendre les décisions par zones, applications, VRF, PBR et routes apprises. Identifier les ambiguïtés de ports, bindings CGNAT et traductions intercontextes. Comparer les chemins avant et après changement.
- [ ] **HA-02** Automatiser les relevés de synchronisation et de sessions BIG-IP et SNS. Distinguer santé du cluster, synchronisation de configuration et état de session.
- [x] **COL-04** [Enregistrer les identifiants et planifier séparément configuration et routage](docs/equipements.md) pour les fiches API BIG-IP LTM, FortiGate, PAN-OS et SNS.
- [ ] **COL-02** Étendre les pilotes SSH et API, suivre dernière réussite, erreurs et ancienneté, étendre la planification aux autres technologies et historiser les écarts détectés. Séparer configuration déclarée et état effectif.
- [ ] **IAM-02** Ajouter droits par site et groupe, attribution par groupes AD, gestion des comptes depuis l’interface et revue périodique des accès.
- [ ] **CHG-02** Relier demandes, tickets, expiration des exceptions et preuve de déploiement. Prévoir retour arrière et simulation des impacts avant toute extension en écriture.
- [ ] **AUD-02** Étendre la revue des objets et groupes inutilisés, corréler les compteurs d’utilisation et joindre des preuves horodatées aux contrôles. Ne jamais déduire une absence d’usage d’un compteur indisponible.

## P2 · Couverture multiconstructeur

L’[import Check Point](docs/checkpoint-dictionnaire.md) accepte maintenant les dictionnaires IPv4 et les groupes imbriqués. Le [client AWS](docs/api-aws.md) est testé sur SDK simulé. Ces essais ne qualifient aucun équipement.

- [ ] Étendre Check Point aux couches imbriquées, dictionnaires et routes Gaia. Qualifier les variantes CSV et les exports incomplets.
- [ ] Compléter routeurs, commutateurs L3 et répartiteurs, notamment les tables de transfert et la segmentation.
- [ ] Compléter Azure Firewall et les routes effectives, AWS VPC et transit, environnements hybrides et microsegmentation.
- [ ] Maintenir une fiche pour chaque [technologie recensée](static/targets.json). Publier séparément les transports, modèles, firmwares, données collectées et limites. Une entrée du catalogue ne constitue pas un connecteur.

## Règles de suivi

Pour clore un point, joindre un test reproductible, préciser les versions, documenter les écarts et mettre à jour le guide concerné. Pour un point matériel, indiquer le modèle, le contexte et la décision constatée sur l’équipement. Exclure les secrets et les données client. Reporter les livraisons dans [NOUVEAUTES.md](NOUVEAUTES.md).
