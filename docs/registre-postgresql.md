# Registre des équipements et contrôle d’accès

## Choisir le stockage

Sans variable CLAIRFLUX_EQUIPMENT_DSN, ClairFlux conserve le registre dans le fichier SQLite de l’instance. Les installations existantes conservent leurs données. Le mode serveur peut externaliser les fiches et leur historique sur PostgreSQL. Les comptes, sessions, versions de politique, observations TLS et HA, événements et identifiant de liaison restent dans SQLite. Le mode démonstration n’utilise aucun registre externe.

Pour une nouvelle instance, préparer une base dédiée avec un compte habilité à créer un schéma. Fournir une chaîne de connexion libpq à l’application et aux collecteurs par le gestionnaire de secrets de l’environnement. Exemple sans mot de passe, avec certificat racine et fichier de mots de passe lisibles uniquement par le compte de service.

~~~sh
export CLAIRFLUX_EQUIPMENT_DSN='host=pg.lab.test dbname=clairflux user=cf_registry sslrootcert=/run/secrets/ca.crt passfile=/run/secrets/pgpass'
python app.py --db instance.sqlite
~~~

En TCP, le client impose la vérification du certificat et du nom du serveur. Le socket Unix local peut utiliser l’authentification locale. Les chemins doivent être accessibles depuis le processus, y compris dans le conteneur. Le fichier Compose transmet la variable de l’hôte si elle existe. Le premier démarrage crée un schéma propre à l’instance. Son nom est le préfixe cf_registry_ suivi de l’identifiant conservé dans registry_binding. Un changement de base distante ne recrée pas ce schéma si une liaison existe.

## Migrer un parc existant

1. Arrêter serveur et collecteurs. Sauvegarder la base locale avec une procédure SQLite cohérente et vérifier la restauration sur une copie.
2. Configurer la destination sur la machine de migration. Exécuter depuis la racine du dépôt avec le compte système de l’instance.

~~~sh
python -m equipment_pg --migrate-from-sqlite instance.sqlite
~~~

3. Redémarrer avec le même fichier SQLite et la même destination. Comparer les fiches et historiques avant de reprendre les collectes. La copie historique locale reste en place après migration. Elle n’est plus mise à jour. Protéger cette copie comme les sauvegardes.
4. Si la liaison ou la connexion est indisponible, restaurer l’accès à la bonne base. Ne pas supprimer la liaison pour forcer un retour sur une copie ancienne. Un retour automatisé vers SQLite n’est pas fourni.

Sauvegarder et restaurer **ensemble** la base SQLite et le schéma PostgreSQL, écritures suspendues. Les deux moteurs n’ont pas de transaction distribuée. Une interruption entre leurs validations peut laisser une révision distante sans événement local ou un schéma de migration orphelin. Examiner les deux journaux avant reprise. La liaison ne permet pas de partager une même base de politiques entre plusieurs instances indépendantes. La sortie de veille, la réplication et le basculement du SGBD relèvent de l’exploitation du serveur PostgreSQL.

## Rôles applicatifs

| Rôle | Lecture et simulation | Gérer les fiches | Proposer | Décider pour autrui |
| --- | --- | --- | --- | --- |
| viewer | Oui | Non | Non | Non |
| inventory_manager | Oui | Oui | Non | Non |
| editor | Oui | Non | Oui | Non |
| reviewer | Oui | Non | Non | Oui |
| admin | Oui | Oui | Oui | Oui |
| disabled | Non | Non | Non | Non |

Les utilisateurs autorisés à lire le registre voient les adresses de gestion et l’historique de tous les sites. Les filtres du tableau de bord ne limitent pas les permissions. Les identifiants de connexion aux équipements restent hors registre. L’administration des comptes est réservée à la console de l’hôte. Provisionner un gestionnaire avec la commande suivante. Ajouter --ldap pour un utilisateur d’annuaire préautorisé.

~~~sh
python app.py --db instance.sqlite --account gestion-parc --role inventory_manager
~~~

La modification d’un compte révoque ses sessions. Les collecteurs locaux exigent une identité locale dédiée de rôle editor préfixée par svc- et un accès système au fichier SQLite. Les opérations sensibles restent contrôlées côté serveur. Voir le [guide d’exploitation](exploitation.md).

## Vérifier

Le [test d’intégration](../test_equipment_pg.py) utilise uniquement CLAIRFLUX_TEST_EQUIPMENT_DSN, sur base de recette dédiée. Lancer sans variable de production. Il crée puis supprime son propre schéma temporaire. Essai local du 31 décembre 2026 avec PostgreSQL 18 sur socket Unix et en TCP avec TLS sur boucle locale et certificat de test. [PostgreSQL 18, vérification du nom du serveur, consulté le 31 décembre 2026](https://www.postgresql.org/docs/18/libpq-ssl.html). La qualification TCP distante avec rotation des certificats reste prévue dans la [feuille de route](../ROADMAP.md).
