# Contribuer

ClairFlux privilégie les changements vérifiables, les exemples fictifs et une documentation qui décrit exactement le comportement livré.

## Signaler un problème

Avant d'ouvrir un ticket, vérifiez qu'il n'existe pas déjà. Décrivez le résultat attendu, le résultat observé, les étapes de reproduction et, si utile, le système et la version de Python. Pour une proposition importante, ouvrez d'abord un ticket afin de discuter du périmètre.

Les tickets sont publics. N'y joignez jamais de politique réelle ni de données sensibles. Utilisez les exemples fournis ou un jeu de données entièrement fictif. Supprimez les mots de passe, jetons, clés, certificats, empreintes, noms de personnes et d'organisations, adresses publiques, domaines, noms d'hôtes, identifiants et commentaires sensibles. Vérifiez aussi l'historique et les métadonnées des fichiers avant de les partager. Pour un incident de sécurité, suivez [SECURITY.md](SECURITY.md) au lieu d'ouvrir un ticket public.

## Préparer une modification

1. Créez une branche dédiée et limitez le changement à un objectif clair.
2. Ajoutez ou mettez à jour les tests et la documentation qui couvrent le comportement modifié.
3. Gardez les traitements locaux et déterministes. N'ajoutez ni transmission de données ni dépendance sans expliquer leur nécessité et leur impact.
4. Ne modifiez pas silencieusement le format des règles, leur ordre ou la portée d'un accès. Signalez explicitement tout changement de comportement.
5. Vérifiez que les exemples restent fictifs et qu'aucun secret ou fichier local n'est inclus.

## Origine des contributions

Décrire le besoin fonctionnel dans ses propres termes et conserver les preuves du travail réalisé. Ne pas reprendre de code, capture, icône, texte, logo, charte ou mise en page distinctive d’un autre logiciel sans droits vérifiés. Pour tout élément externe, indiquer l’auteur, le lien, la version, les conditions de réutilisation et les mentions requises. Une ressource sans origine démontrée doit rester hors du dépôt.

Suivre la [revue de provenance](docs/provenance.md) avant de modifier le registre. Toute modification du registre ou du contrôle lui-même demande une relecture spécifique.

## Vérifications

Depuis le dossier du projet, exécutez :

```text
ruff check .
python -m unittest discover
```

Corrigez les erreurs introduites par la modification. Dans la pull request, indiquez les commandes réellement exécutées et leur résultat. Si une vérification ne peut pas être exécutée, expliquez pourquoi.

## Pull request

Décrivez le problème, la solution et les effets visibles. Reliez le ticket associé, listez les tests et signalez les limites connues. Ajoutez des captures uniquement si elles aident à examiner une interface, en veillant à ce qu'elles ne révèlent aucune donnée sensible.

Les contributions intégrées à ClairFlux sont distribuées sous la licence du projet, **GPL-3.0-only**. En soumettant une contribution, vous confirmez avoir le droit de la proposer sous cette licence.
