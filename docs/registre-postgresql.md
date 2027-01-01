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

## Contrôle après interruption ou restauration

Suspendre les écritures sur les deux bases. Avec la même configuration PostgreSQL que l’instance, lancer `python -m tools.check_registry --db instance.sqlite`. Le contrôle ouvre SQLite en lecture seule et utilise une transaction PostgreSQL en lecture seule. La sortie JSON contient les identifiants des fiches en écart, la première position divergente et les deux compteurs. La conserver dans le périmètre d’administration.

Le code de sortie vaut 0 si les séquences concordent, 1 si elles divergent et 2 si le contrôle ne peut pas aboutir. Pour chaque fiche, l’outil rapproche l’ordre des événements de création, modification, archivage et restauration, les auteurs et la numérotation des révisions. Le journal local ne contient pas la totalité des champs ni un identifiant unique de révision. Deux modifications du même type par le même auteur peuvent donc être indiscernables. Une concordance ne valide pas le contenu des sauvegardes. En cas d’écart, examiner les historiques et les sauvegardes avant reprise. Aucune réparation automatique.

Essai ClairFlux du 1er janvier 2027 sur PostgreSQL 18.7, socket Unix privé sous Ubuntu/WSL. Le [test d’intégration](../test_equipment_pg.py) contrôle la migration puis annule la transaction SQLite après validation distante. Le contrôle détecte la deuxième révision avec un seul événement local. La restauration coordonnée et la rotation distante restent à tester.

## Exercice reproductible de restauration

Sur Linux, utiliser un compte non privilégié avec les dépendances Python de ClairFlux, OpenSSL et les binaires serveur et client PostgreSQL de même version dans le PATH. Depuis la racine du dépôt, exécuter `python -m lab.restore`. Le [laboratoire](../lab/restore.py) crée son propre cluster temporaire dans un répertoire privé sous /tmp, avec un socket Unix pour son administration et une écoute TCP sur 127.0.0.1. Il ignore les variables de connexion PostgreSQL et ClairFlux héritées. Les identifiants, le certificat et les sauvegardes sont temporaires.

1. Vérifier la migration, puis inscrire deux révisions via TCP avec contrôle du certificat. Arrêter et redémarrer PostgreSQL et vérifier le refus de lecture pendant la panne.
2. Pendant un second arrêt, remplacer le certificat autosigné et sa clé. Vérifier le refus avec l’ancien certificat de confiance puis la reprise avec le nouveau. Présenter un nom de serveur incorrect, changer le mot de passe, vérifier le refus de l’ancien secret et la reprise avec le nouveau.
3. En l’absence d’écritures, sauvegarder SQLite par son API de sauvegarde et PostgreSQL par pg_dump. Ajouter une révision après la sauvegarde et vérifier que le journal sauvegardé ne concorde plus avec la base active.
4. Restaurer les deux copies dans de nouvelles bases, comparer fiche et historique, vérifier l’intégrité SQLite et la concordance du journal, puis enregistrer une nouvelle révision.

Exercice ClairFlux réussi le 1er janvier 2027 sous Ubuntu/WSL avec PostgreSQL 18.7. Le rejet de l’ancien mot de passe produit un échec d’authentification attendu dans le journal. Ce scénario local utilise un rôle de laboratoire et des données fictives. Il ne couvre ni une panne matérielle ni la restauration du coffre TLS ni le renouvellement des certificats d’une infrastructure distante.
