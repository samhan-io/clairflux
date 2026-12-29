<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Collecte ponctuelle ou planifiée

Le script [collect.py](../collect.py) lit un fichier ou un dépôt HTTPS explicite fourni par l’exploitant. Il ne découvre aucun équipement et ne contacte aucune API constructeur prédéfinie. Le dépôt doit livrer le texte UTF-8 d’un des [quatre profils pris en charge](../VENDORS.md), dans la limite de 2 000 000 octets. Vérifier que le fichier représente la totalité des règles à remplacer pour cet équipement. Un extrait incomplet pourrait proposer la suppression des règles absentes.

## Préparation

Sur le serveur, avec l’environnement Python du projet, provisionner une fois un compte local dédié, préfixé par svc-, avec un mot de passe aléatoire conservé en lieu sûr. Utiliser le chemin de la base serveur, jamais celui de démonstration.

~~~console
python app.py --db policies.sqlite --account svc-collecte --role editor
~~~

La commande de collecte vérifie le nom, le fournisseur et le rôle directement en base. Elle ne demande pas le mot de passe du compte. La frontière de confiance est le compte système qui exécute la commande. Il doit pouvoir écrire dans le fichier SQLite et son répertoire. Cette permission permet de modifier la base indépendamment des rôles de l’application. Réserver ces droits, les scripts, les paramètres de la tâche et les sources à des opérateurs habilités. Ne jamais exposer cet outil comme service Web.

## Exécution

~~~console
python collect.py --db policies.sqlite --account svc-collecte --kind fortigate --device lab --file fixtures/vendors/fortigate.conf
python collect.py --db policies.sqlite --account svc-collecte --kind panos --device agence --url https://exports.example.org/agence.xml --bearer
~~~

La deuxième URL est fictive. Remplacer par un dépôt de confiance. Utiliser un chemin explicite sans identifiants, paramètres ni fragment. Le GET direct vérifie le certificat et le nom du serveur, sans redirection, avec un délai de 15 secondes par opération réseau. Seule une réponse 200 sans compression est acceptée. Avec --bearer, fournir CLAIRFLUX_EXPORT_TOKEN dans l’environnement de la tâche via un gestionnaire de secrets. Sinon omettre cette option. Le jeton est transmis au serveur spécifié.

Pour automatiser, enregistrer la commande dans le planificateur du système avec des chemins absolus, une durée maximale et une alerte sur code de sortie non nul. Publier chaque fichier par remplacement atomique.

Un succès produit un objet JSON avec id et status. unchanged désigne la version active inchangée, pending une proposition identique sur la même base et created une nouvelle proposition. La transaction SQLite sérialise la vérification et l’écriture. Une proposition rejetée peut être soumise à nouveau au passage suivant. Des exports différents peuvent rester simultanément en attente. Contrôler leur actualité avant toute validation séparée. Le script ne décide jamais.

Vérification locale avec python -m unittest -v test_collect. Les [tests](../test_collect.py) utilisent une base éphémère et une connexion HTTPS simulée.
