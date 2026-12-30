# Revue des ressources publiées

Avant toute modification du [registre](provenance.json), examiner le diff, les sources et le rendu sur ordinateur et mobile. Partir d’un besoin fonctionnel décrit en mots. Dessiner la disposition, les pictogrammes et les interactions du projet indépendamment. Refuser les captures de produits tiers, les tracés dérivés de ces captures et la reprise de leurs textes, styles ou éléments graphiques. Conserver les références techniques dans la documentation.

Pour chaque fichier concerné, expliquer son origine, vérifier les droits de redistribution, renseigner la licence et dater la revue au format AAAA-MM-JJ. Pour une capture, reproduire l’écran avec la démonstration fictive et vérifier l’absence de données réelles. Comparer la composition, les contrôles, les silhouettes, la typographie et les couleurs avec les références connues. Consigner ce contrôle dans la demande de changement.

Après revue, reporter le SHA-256 du fichier dans le registre. Pour les sources HTML, CSS, JS, MJS, SVG, JSON et Python, convertir CRLF en LF avant calcul. Pour les autres fichiers, conserver les octets exacts. Ajouter les fichiers à Git puis exécuter `python tools/provenance.py` et `python -m unittest test_provenance`. La publication contrôle les sources suivies, dont les générateurs du site. Les pages générées sont à examiner dans le navigateur.

Ce contrôle signale les fichiers modifiés sans mise à jour du registre, une image de référence connue par son empreinte et certaines marques ou ressources intégrées. Il ne détecte pas les ressemblances visuelles, ne vérifie pas les droits déclarés et ne donne aucune garantie juridique.
