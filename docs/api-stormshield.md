# Stormshield SNS • Lecture de la politique locale active

**Statut expérimental.** Les tests utilisent des réponses XML synthétiques. Aucun équipement contacté. Le guide indique un résultat de type `list` sans détailler la grammaire de chaque ligne. Je ne sais pas si votre version SNS émet les couples `clé=valeur` attendus. Avant usage opérationnel, comparer le nombre, l’ordre, les actions et les objets avec la console du pare-feu de recette.

## Accès et protocole

Configurer un compte dédié en lecture avec accès à la liste des politiques et au filtrage (`base`, `filter_read`, selon les habilitations du modèle). Aucun droit de modification requis par le connecteur. Le transport HTTPS commun doit vérifier le nom et la chaîne TLS et conserver les cookies pendant une seule collecte. Ne pas journaliser les URL de session, les corps ni les cookies.

Le connecteur emploie la séquence HTTPS du SDK officiel sans dépendance d’exécution au SDK. Deux POST authentifient le compte puis ouvrent la session SERVERD. Les seules commandes envoyées via GET sont `CONFIG SLOT LIST type=filter global=0` et `CONFIG FILTER EXPLICIT index=N type=filter output=plain global=0 useclone=0`. La liste des slots est relue après la collecte. Le numéro actif doit rester identique et `sync` valoir 1 aux deux lectures. Ce contrôle ne détecte pas toute modification intermédiaire dans le même slot. Un GET de déconnexion est tenté dès qu’une session identifiable a été ouverte. Authentification par mot de passe uniquement.

## Options facultatives

```json
{
  "family": "ipv4",
  "networks": {"LAN": "192.0.2.0/24", "Serveur6": "2001:db8::10/128"},
  "services": {"WebTLS": "443", "PortsApp": "8000-8005"}
}
```

Sans option, utiliser `{}`. Les correspondances sont fournies par l’opérateur et doivent refléter les objets SNS à la date de collecte. Les noms sont sensibles à la casse. Une adresse ou un préfixe IPv4 ou IPv6 explicite détermine la famille. Pour deux extrémités `Any`, `family` sélectionne `ipv4` par défaut ou `ipv6`. Une règle générique n’est pas dupliquée dans les deux familles.

## Lecture stricte

Le décodeur attend une seule section `Filter` non vide, sans pagination demandée, avec une ligne par règle. Une troncature silencieuse côté serveur ne peut pas être détectée sans total indépendant. Exemple synthétique accepté par les tests

```text
state=on action=pass srctarget=LAN dsttarget=Any ipproto=TCP dstport=WebTLS loglevel=log
```

Les actions pass et block deviennent allow et deny. Le niveau none désactive l’indicateur de journalisation, log, minor et major l’activent. Le protocole est TCP, UDP ou any. Le port destination absent vaut any. L’identifiant associe le numéro de slot et la position, donc il change en cas de réordonnancement. Le propriétaire reste vide. Commentaires et noms de règles ne sont pas importés.

Les contrôles locaux couvrent le maintien de l’ordre des lignes, les niveaux de journalisation acceptés, le port destination absent ou any, et la famille choisie pour deux cibles Any. Chaque règle doit être un élément `line` sans attribut ni enfant. Un nom d’élément inconnu ou un attribut ajouté fait échouer toute la collecte. Les tests utilisent uniquement des réponses XML synthétiques et ne qualifient aucune version SNS.

La collecte entière échoue sur critère inconnu, objet non résolu, négation, liste, horaire restrictif, interface spécifique, port source restrictif ou ligne de séparation non représentable. Les politiques globales, le NAT et les règles implicites sont hors périmètre.

## Références

- Stormshield, [SDK Python SNS 1.1.2](https://pypi.org/project/stormshield.sns.sslclient/1.1.2/), 6 juillet 2026. Méthodes `connect`, `send_command`, `disconnect` et fonction `format_output`.
- Stormshield, [CLI SERVERD v5, CONFIG FILTER EXPLICIT](https://documentation.stormshield.eu/SNS/v5/en/Content/CLI_Serverd_Commands_reference_Guide_v5/Commands/serverd/CONFIG.FILTER.EXPLICIT.htm) et [guide v5, champs de règles](https://documentation.stormshield.eu/SNS/v5/en/Content/PDF/SNS-UserGuides/sns-en-cli_serverd_commands_reference_guide-v5.pdf#page=144), consultés le 29 décembre 2026.
- Stormshield, [CLI SERVERD v4, CONFIG SLOT LIST](https://documentation.stormshield.eu/SNS/v4/en/Content/CLI_Serverd_Commands_reference_Guide_v4/Commands/serverd/CONFIG.SLOT.LIST.htm) et [exemple Ansible SNS](https://github.com/stormshield/ansible-SNS/blob/master/sns-ssh.yaml), consultés le 29 décembre 2026. Seules les commandes de lecture sont utilisées.
