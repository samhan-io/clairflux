# Laboratoires reproductibles

Depuis la racine du dépôt, sur un poste de test, sans données client. Résultats ClairFlux du 29 décembre 2026.

## Annuaire

~~~sh
docker build -t clairflux-ad:lab -f lab/Dockerfile .
docker run --rm --network none --hostname dc.ad.test --add-host dc.ad.test:127.0.0.1 clairflux-ad:lab python lab/ad.py
~~~

Le build nécessite les dépôts de paquets. Le [scénario](../lab/ad.py) crée un domaine jetable et des secrets aléatoires dans le conteneur isolé. Samba AD DC 4.22.11 a accepté le bind UPN LDAPS. Le lecteur a pu consulter l’état et a reçu 403 sur une proposition, puis 401 après déconnexion. Nouvelle connexion refusée après désactivation. Contrôler les journaux du processus. Aucun test de domaine Windows Server, de rotation de certificat ou de révocation en cours de session. Voir [exploitation](exploitation.md) et Samba Team, [samba-tool](https://www.samba.org/samba/docs/man/manpages/samba-tool.8.html), consulté le 29 décembre 2026.

## Collecte et performances

Exécuter `python -m unittest -v test_https test_paths test_fib` avec OpenSSL disponible. Le [serveur de test](../test_https.py) utilise un certificat temporaire et des réponses synthétiques. Vérifier que les tests TLS ne sont pas ignorés. Puis exécuter `python -m lab.load` et conserver la sortie JSON. Voir [méthode et résultats](charge.md).
