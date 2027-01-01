<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Mesurer la charge HTTP locale

Depuis la racine de ClairFlux, avec les dépendances du projet installées, exécuter l’une des commandes suivantes. La première vérifie rapidement le fonctionnement. La seconde fournit davantage d’observations pour comparer deux versions.

```console
python -m lab.load --quick > rapide.json
python -m lab.load > charge.json
```

Le [script du banc de charge](../lab/load.py) crée son propre processus Waitress avec six fils de traitement sur un port libre de `127.0.0.1`. Il ne prend aucun paramètre de cible. Il utilise [l’application en mode serveur](../app.py), crée une base SQLite temporaire et ouvre douze sessions locales de lecteurs distincts avec des mots de passe aléatoires. La préparation et les connexions aux comptes sont exclues des mesures. Les journaux vont sur la sortie d’erreur. Le serveur s’arrête et le répertoire temporaire est supprimé à la fin.

## Scénarios

La politique synthétique contient 1 000 règles TCP actives sur un même équipement. Les adresses sources vont de 10.0.0.0 à 10.0.3.231 par pas de un, chacune en /32. Elles sont disjointes, donc aucune règle ne masque une autre. Le flux de 10.0.3.231 vers 192.0.2.1 sur le port 443 atteint la dernière règle.

À chaque palier de 1, 4 puis 12 utilisateurs, les opérations suivantes s’exécutent successivement. Un départ synchronisé lance un client par utilisateur.

| Opération | Vérification de la réponse HTTP 200 |
|---|---|
| `state` | Identité attendue et 1 000 règles |
| `trace` | Destination directement connectée, état `delivered` |
| `simulate` | Autorisation par `R999` |

En mode court, chacun envoie une requête par opération, soit 3 × (1 + 4 + 12) = 51 requêtes mesurées. En mode normal, chacun en envoie 20 à la suite, sans pause, soit 1 020 requêtes au total. Chaque requête ouvre une nouvelle connexion HTTP locale. Le client ne réessaie pas en cas d’erreur. Le délai d’attente des opérations réseau est de 30 secondes.

## Lire le JSON

- `requests` compte les tentatives. `errors` et `error_types` dénombrent les échecs HTTP, réseau, de décodage ou de validation. Toute erreur mesurée donne un code de sortie non nul.
- `seconds` couvre le premier départ jusqu’à la fin du dernier appel du scénario. `success_rps` divise les succès par cette durée avant arrondi.
- `p50_ms`, `p95_ms` et `max_ms` portent sur les succès et incluent la réception, le décodage et la vérification des réponses. Le rang dans les durées triées est le produit du quantile par le nombre de succès, arrondi à l’entier supérieur, avec un premier rang de 1. Sans succès, les latences valent `null`.

En mode court, chaque scénario fournit au plus douze valeurs. Le p95 coïncide donc avec le maximum. Pour une comparaison, répéter le mode normal sur la même machine, conserver les versions Python et Waitress indiquées dans le JSON, vérifier les journaux et comparer les mêmes scénarios. Le premier appel est inclus, sans préchauffage séparé. Client et serveur partagent les ressources de la machine. L’essai exclut le proxy, TLS, le navigateur, les équipements externes et les écritures concurrentes de politiques. Il ne permet pas de déduire une capacité de production.

## Exécution locale du 29 décembre 2026

[Mesures ClairFlux](charge-resultats.json), Python 3.14.11 et Waitress 3.0.2 avec six threads, 1 000 règles. Trois opérations × 20 répétitions × (1 + 4 + 12 utilisateurs) donnent 1 020 requêtes, aucune erreur mesurée. À 12 utilisateurs, p95 de 105,22 ms pour state, 34,21 ms pour trace et 35,73 ms pour simulate. Des avertissements de mise en file d’attente ont été observés. Cet essai ponctuel ne fixe aucun objectif de disponibilité.

## Lectures et écritures simultanées

Exécuter `python -m lab.load --mixed` pour ajouter aux séries précédentes douze lecteurs répartis à parts égales entre état avec historique, tracé et simulation, et un rédacteur. Chaque participant effectue vingt requêtes après une barrière commune. Le rédacteur propose une topologie sans routes dans la base temporaire. Aucune demande n’est approuvée. La version active reste la première. Le p95 agrège les quatre opérations réussies, au rang supérieur. Utiliser `--quick --mixed` pour un passage par utilisateur.

Mesure locale ClairFlux du 31 décembre 2026 avec [lab/load.py](../lab/load.py) sous Windows AMD64, 24 processeurs logiques, Python 3.14.11, Waitress 3.0.2, six threads et 1 000 règles. Sur les 260 appels mixtes, aucune erreur, 192,44 succès/s, p95 de 88,77 ms et maximum de 135,34 ms. Les journaux Waitress signalent des mises en file d’attente. Ce passage unique ne fixe aucun seuil de production. Il ne mesure ni la mémoire ni les collectes simultanées ni les chemins multiples.
