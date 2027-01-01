<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Collecte ponctuelle ou planifiée

Le script [collect.py](../collect.py) lit un fichier ou un dépôt HTTPS explicite fourni par l’exploitant. Le mode --api interroge directement une cible configurée. Consulter les [fiches de compatibilité](compatibilite.md). Le dépôt doit livrer le texte UTF-8 d’un des [quatre profils pris en charge](../VENDORS.md), dans la limite de 2 000 000 octets. Vérifier que le fichier représente la totalité des règles à remplacer pour cet équipement. Un extrait incomplet pourrait proposer la suppression des règles absentes.

[Enregistrer les équipements et les collecter par identifiant](equipements.md) · [Collecte SSH FortiGate](collecte-ssh.md)

## Préparation

Sur le serveur, avec l’environnement Python du projet, provisionner une fois un compte local dédié, préfixé par svc-, avec un mot de passe aléatoire conservé en lieu sûr. Utiliser le chemin de la base serveur, jamais celui de démonstration.

~~~console
python app.py --db policies.sqlite --account svc-collecte --role editor
~~~

La commande de collecte vérifie le nom, le fournisseur et le rôle directement en base. Elle ne demande pas le mot de passe du compte. La frontière de confiance est le compte système qui exécute la commande. Il doit pouvoir écrire dans le fichier SQLite et son répertoire. Cette permission permet de modifier la base indépendamment des rôles de l’application. Réserver ces droits, les scripts, les paramètres de la tâche et les sources à des opérateurs habilités. Ne jamais exposer cet outil comme service Web.

## Collecter par API

Injecter CLAIRFLUX_API_SECRET depuis le gestionnaire de secrets du processus, sans le passer sur la ligne de commande. Employer un compte de lecture dédié. Le secret est transmis à l’origine fournie. Vérifier celle-ci et protéger les fichiers de tâche. Le certificat est contrôlé avec les autorités système ou --ca-file. Les redirections sont refusées.

~~~sh
python collect.py --db policies.sqlite --account svc-collecte --kind fortigate --device agence-lan-wan --api https://fw.example.org --options options.json --ca-file autorite.pem
~~~

Les noms de connecteurs acceptés sont disponibles avec python collect.py --help. Consulter la [matrice](compatibilite.md). Ajouter --username lecteur pour stormshield, snsroutes et ios. Pour AWS, utiliser --aws à la place de --api avec les identifiants du SDK.

| Technologie | Politique ou services | Routes |
|---|---|---|
| F5 LTM | bigip | bigip avec gateways |
| Fortinet | fortigate ou fortimanager | fortiroutes sur le FortiGate |
| Palo Alto | panos | panroutes |
| Stormshield | stormshield | snsroutes |

Pour les commandes de routes séparées, déclarer l’équipement et les prochains sauts au préalable. Employer le même --device pour le même contexte. Approuver chaque demande avant la collecte suivante. FortiGate et PAN-OS remplacent toutes les routes des familles reçues sur ce contexte. SNS remplace uniquement les statiques des familles reçues. Une réponse vide est refusée. Une route inchangée conserve la date de sa dernière modification approuvée. Archiver les dates des collectes indépendamment.

 Les [fiches](compatibilite.md) précisent le contenu JSON des options. Employer un identifiant unique par périmètre, y compris pour deux collectes Check Point de familles différentes. La demande remplace la politique de cet identifiant, sauf BIG-IP qui propose une topologie. Vérifier les suppressions, tracer un flux sur les deux versions puis faire relire la demande. L’approbation met à jour l’inventaire local. Aucune commande de déploiement.

## Exécution sur export

~~~console
python collect.py --db policies.sqlite --account svc-collecte --kind fortigate --device lab --file fixtures/vendors/fortigate.conf
python collect.py --db policies.sqlite --account svc-collecte --kind panos --device agence --url https://exports.example.org/agence.xml --bearer
~~~

La deuxième URL est fictive. Remplacer par un dépôt de confiance. Utiliser un chemin explicite sans identifiants, paramètres ni fragment. Le GET direct vérifie le certificat et le nom du serveur, sans redirection, avec un délai de 15 secondes par opération réseau. Seule une réponse 200 sans compression est acceptée. Avec --bearer, fournir CLAIRFLUX_EXPORT_TOKEN dans l’environnement de la tâche via un gestionnaire de secrets. Sinon omettre cette option. Le jeton est transmis au serveur spécifié.

Pour automatiser, enregistrer la commande dans le planificateur du système avec des chemins absolus, une durée maximale et une alerte sur code de sortie non nul. Publier chaque fichier par remplacement atomique.

Un succès produit un objet JSON avec id et status. unchanged désigne la version active inchangée, pending une proposition identique sur la même base et created une nouvelle proposition. La transaction SQLite sérialise la vérification et l’écriture. Une proposition rejetée peut être soumise à nouveau au passage suivant. Des exports différents peuvent rester simultanément en attente. Contrôler leur actualité avant toute validation séparée. Le script ne décide jamais.

Vérification locale avec python -m unittest -v test_collect. Les [tests](../test_collect.py) utilisent une base éphémère et une connexion HTTPS simulée.

## Historique des collectes de configuration

Les collectes qui passent par `collect.submit_change` inscrivent dans le journal local un événement avec l’heure UTC, le compte et l’équipement. `collection-created` indique une proposition créée, `collection-pending` une proposition équivalente déjà en attente et `collection-unchanged` une projection inchangée. Ces événements sont enregistrés dans la transaction de comparaison. La [revue des accès](exploitation.md) les reconnaît comme preuves d’activité du compte de collecte. Ils ne prouvent ni un déploiement ni une collecte exhaustive. Un échec avant la comparaison n’alimente pas cet historique.

Dans **Équipements → Historique**, ouvrir **Collectes de configuration** pour afficher les vingt dernières comparaisons enregistrées avec cet identifiant et leur ancienneté à l’ouverture. Elles peuvent concerner une ancienne révision de fiche. Un résultat sans écart ne vaut que pour la projection comparée. Une demande temporaire en attente ne remplace pas une nouvelle proposition de collecte sans échéance.
