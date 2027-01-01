# Check Point avec dictionnaire d’objets

Le format d’import local `checkpoint` accepte une page JSON complète dont les règles renvoient à des UID dans `objects-dictionary`. Le profil historique à objets intégrés reste disponible séparément. Le [lecteur local](../vendors.py) utilise la conversion du [pilote Check Point](../connectors/checkpoint.py) sans ouvrir de session ni résoudre les objets sur le réseau.

## Périmètre du fichier

- La page commence à 1 et se termine à `total`. Les numéros des règles sont continus. Une section de présentation `access-section` peut contenir des règles directement. Une couche de politique imbriquée reste hors périmètre.
- Le dictionnaire est une liste d’objets à UID unique. Les références et les membres des groupes sont des chaînes. La projection est IPv4. Les champs d’adresse IPv6 et les objets mixtes sont refusés.
- Les objets d’adresse pris en charge sont les hôtes, réseaux, plages et groupes. Les services TCP ou UDP peuvent appartenir à des groupes de services. Les groupes peuvent être imbriqués. Le moteur déduplique les valeurs identiques dans leur ordre d’apparition. Les variantes d’une même règle portent un suffixe `#1`, `#2` et ainsi de suite. Elles gardent dans `origin` le numéro et l’UID de départ.
- Les objets référencés absents, les cycles parcourus, les négations et les critères non représentables annulent l’import complet. Le pilote borne la profondeur à 16, les visites à 4 000 par liste développée et le résultat à 1 000 règles toutes variantes comprises. Les objets jamais parcourus ne sont pas audités pour détecter les cycles.

## Essai synthétique

Depuis la racine du dépôt, exécuter `python -m unittest -v test_checkpoint_dictionary test_vendors test_api_checkpoint`. Le [fichier de recette](../examples/checkpoint-dictionary.json) contient une page où deux groupes d’adresses imbriqués et deux services produisent quatre variantes à partir d’une seule règle. Le test vérifie l’ordre, la provenance et le refus des données ambiguës. Ces essais ne qualifient aucune version de Check Point Management ou de Gaia.
