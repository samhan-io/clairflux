# Registre permanent des équipements

Sur une [instance serveur](exploitation.md), ouvrir **Vue d’ensemble → Équipements inscrits** ou **Cartographie → Équipements**. Cette fonction est absente de la démonstration publique. Conserver le fichier SQLite et son volume de données lors des mises à jour, y compris si le [registre est externalisé sur PostgreSQL](registre-postgresql.md). Inclure les adresses de gestion et l’historique dans le périmètre de protection des sauvegardes.

## Enregistrer et retrouver un appareil

1. Un administrateur ou un gestionnaire d’inventaire choisit **Ajouter**. Donner un identifiant stable identique à celui de la topologie, une technologie, une adresse IPv4, IPv6 ou DNS sans port, puis sélectionner **API** ou **SSH**. Le port reste modifiable. Inscrire séparément les contextes logiques qui partagent une adresse de gestion.
2. Préciser le modèle, la version, le site et le contexte connus. Aucun secret ne doit figurer dans ces champs. Pour les actions ponctuelles, saisissez les identifiants dans le formulaire dédié. Le contexte sert de VDOM pour FortiGate, de VSYS pour la politique PAN-OS et d’identifiant numérique de Route Domain pour BIG-IP.
3. Enregistrer. Les utilisateurs authentifiés peuvent consulter les fiches et leur historique. Chaque révision conserve ses valeurs, la date UTC et le compte responsable. Une modification concurrente impose de recharger la fiche. **Archiver** retire l’appareil des collectes par registre. **Restaurer** le rend à nouveau disponible avec une nouvelle révision.
4. Dans **Proposer une topologie**, préremplir la fiche depuis le registre. Compléter le châssis, le contexte et les liens avant la revue. L’inventaire de gestion, les versions de politique et les observations de session sont distincts. Un import remplaçant la topologie laisse le registre intact. Archiver une fiche ne supprime aucune règle.

## Tester la connexion et collecter maintenant

Sur le serveur, un administrateur ouvre une fiche active en transport API et vérifie l’adresse HTTPS affichée. Sélectionner **Tester la connexion** pour vérifier une lecture authentifiée ou **Collecter maintenant** pour relever la configuration. Utiliser les identifiants enregistrés ou décocher cette option pour saisir un secret ponctuel. Un secret ponctuel ne remplace jamais celui du coffre. La validation HTTPS utilise les autorités de confiance du serveur.

| Fiche | Test de lecture | Collecte de configuration |
| --- | --- | --- |
| F5 BIG-IP LTM | Liste limitée de VIP ou domaine déclaré | VIP nommées, pools et options LTM. Saisir un chemin par ligne, par exemple `/Common/web`. |
| Fortinet FortiGate | CMDB des politiques du VDOM | Règles du VDOM déclaré, par défaut `root`. |
| Palo Alto PAN-OS | Configuration du VSYS actif | Règles du VSYS, par défaut `vsys1`. Les zones se renseignent ensemble dans les options avancées. |
| Stormshield SNS | Session SERVERD et lecture du slot actif | Règles du slot actif. Fournir l’utilisateur et le mot de passe de lecture. |

Les options avancées reprennent les paramètres des [pilotes API](collecte.md). Vérifier que le contexte correspond à la fiche. Une restriction par interfaces ou zones limite la projection relevée. Contrôler les retraits proposés avant toute décision. Le résultat indique le nombre de règles ou de VIP et distingue une version inchangée, une proposition existante ou une nouvelle proposition. Ouvrir **Changements** pour examiner la comparaison. L’auteur ne peut pas approuver sa propre demande. Ces actions ne déploient aucune modification sur l’équipement.

En cas d’échec, consulter l’étape, la durée et les conseils affichés. Une erreur DNS concerne le nom de gestion, une erreur TLS concerne le canal de gestion. Un refus HTTP 401 ou 403 invite à vérifier l’identité ou les droits de lecture. Une lecture réussie ne valide pas toutes les options de collecte. Les réponses et exceptions inconnues sont masquées pour éviter de divulguer des secrets. Les fiches archivées, SSH et les autres technologies restent hors de ce parcours.

Pour les [alertes TLS BIG-IP](f5-tls-events.md), ouvrir **Collecte TLS** dans la fiche. Les deux actions de ce panneau utilisent la source déjà activée et enregistrée. En mode syslog, le test vérifie la lecture du fichier local. La collecte immédiate enregistre les nouveaux événements sans créer de proposition. Les autres constructeurs disposent des actions de configuration du tableau, sans ce diagnostic LTM.

## Identifiants et planification

Sur le serveur intégré ou dans son conteneur, ouvrez **Équipements → Identifiants et planification** avec un compte administrateur. Les deux collectes sont désactivées par défaut. Aucun processus supplémentaire n’est nécessaire.

1. Vérifiez l’origine HTTPS, la révision et le contexte. Saisissez un jeton de lecture pour BIG-IP, FortiGate ou PAN-OS. Pour Stormshield SNS, fournissez le nom d’utilisateur et le mot de passe ensemble. Vous pouvez enregistrer uniquement les identifiants puis utiliser **Tester la connexion**.
2. Cochez **Configuration**, **Routage** ou les deux. Les intervalles sont indépendants, de 5 à 10 080 minutes. Les valeurs proposées sont 60 minutes pour la configuration et 15 pour les routes. Les paramètres complémentaires sont dans **Options avancées**. N’y inscrivez jamais de secret.
3. Déclarez les passerelles avec une ligne par adresse, par exemple `192.0.2.1 = R1` ou `2001:db8::1 = R2`. La cible doit exister dans la topologie. Vérifiez le périmètre et les familles avant toute décision.
4. Cliquez sur **Enregistrer**. Une nouvelle collecte est immédiatement éligible. **Actualiser** recharge les réglages, l’état et les horaires locaux du navigateur. Les lectures sont séquentielles, une source lente peut donc décaler la suivante. L’intervalle court à partir de la fin de chaque tentative, y compris en cas d’erreur. Une réservation interrompue peut durer cinq minutes.
5. Ouvrez **Changements** pour examiner les écarts. Une demande identique déjà en attente est réutilisée. Les deux lectures peuvent produire deux propositions distinctes. Si la première est acceptée, les autres propositions fondées sur l’ancienne version deviennent obsolètes. Les lectures suivantes repartent de la politique acceptée. Aucune modification n’est appliquée sur les équipements.

| Fiche API | Configuration | Routage |
| --- | --- | --- |
| BIG-IP LTM | VIP nommées, pools et membres. Un chemin de VIP par ligne, par exemple `/Common/web`. | Routes statiques. En présence de Route Domains, vérifier le châssis et les correspondances dans les deux sections. |
| FortiGate | Politiques du VDOM de la fiche ou `root`. | Routes relevées par FortiOS Monitor en IPv4, IPv6 ou les deux. |
| PAN-OS | Règles du VSYS de la fiche ou `vsys1`. | Routes du routeur virtuel indiqué. Vérifier le nom proposé `default`. |
| Stormshield SNS | Règles du slot actif et correspondances d’objets éventuelles. | Routes statiques pour la famille choisie. |

Ces collectes produisent les projections couvertes par les [pilotes API](compatibilite.md). Elles ne constituent pas une sauvegarde intégrale du système. La [collecte des alertes TLS BIG-IP](f5-tls-events.md) conserve ses propres réglages et son propre jeton.

### Rotation, suspension et restauration

Laissez les champs d’accès vides pour conserver le secret. Pour le remplacer, saisissez les nouveaux identifiants puis enregistrez. Décochez une collecte pour la suspendre en conservant ses dernières options validées. **Effacer les identifiants enregistrés** supprime le secret actif et les deux planifications. Toute modification ou tout archivage de la fiche via l’interface les invalide aussi. Révoquez les anciens accès sur l’équipement séparément. Les sauvegardes antérieures peuvent encore contenir d’anciens identifiants chiffrés.

Les demandes sont attribuées à l’administrateur qui a enregistré la planification. Après un changement de ses droits ou un renouvellement de son compte dans ClairFlux, un administrateur doit valider à nouveau les réglages. Une révision, une réservation ou une version de politique devenue obsolète en cours de lecture empêche l’enregistrement du résultat.

Même avec un registre PostgreSQL, le serveur conserve ses planifications et ses identifiants chiffrés dans SQLite. Le [coffre](../device_vault.py) utilise AES-256-GCM et lie le secret à l’identifiant, l’origine HTTPS, la révision et le pilote. La clé locale partagée avec le coffre TLS se trouve dans `<base SQLite>.tls-vault/master.key`. Protégez le répertoire de données et sauvegardez la clé séparément. Une copie complète du volume peut contenir à la fois la clé et la base. Sans la clé, les identifiants devront être saisis à nouveau. Avant de redémarrer une instance restaurée, vérifiez ses accès réseau, car les lectures échues reprennent au démarrage.

Vérifications sur données synthétiques · [coffre](../test_device_vault.py) · [pilotes](../test_device_reads.py) · [planification](../test_device_schedule.py) · [concurrence et reprise](../test_device_runner.py).

## Collecte contrôlée

Enregistrer une adresse ne déclenche aucun accès réseau. Une tâche exécutée par l’opérateur utilise un compte local éditeur dédié selon le [guide de collecte](collecte.md). La disponibilité affichée indique qu’un pilote existe dans le code. Les versions et modèles doivent encore être qualifiés sur le matériel concerné.

| Technologie du registre | API HTTPS | SSH |
| --- | --- | --- |
| FortiGate | Politiques et routes | [Version et sous-ensemble expérimental des politiques](collecte-ssh.md) |
| FortiManager | Politiques | — |
| PAN-OS et Panorama | Politiques et routes selon les options du pilote | — |
| BIG-IP LTM | VIP, pools et routes statiques selon les options | — |
| SNS | Politique et routes selon les options | — |
| Cisco IOS XE | ACL IPv4 étendue nommée via RESTCONF | — |

Les autres fiches du catalogue peuvent être enregistrées sans pilote associé au registre. Consulter les [limites par technologie](compatibilite.md). Le collecteur SSH nécessite OpenSSH sur la machine de collecte. Les connecteurs ne stockent ni clé privée ni jeton dans le registre.

Exemple API avec adresse IPv6 et révision approuvée. Le jeton est fourni par l’environnement de la tâche. Remplacer les paramètres par les valeurs vérifiées de la fiche.

~~~sh
python -m collect --db instance.sqlite --account svc-collect --equipment FW-LAB \
  --revision 1 --expected-origin 'https://[2001:db8::11]:8443' \
  --kind fortiroutes --options routes.json
~~~

L’origine attendue doit inclure le port, même 443. Elle peut aussi être fixée par CLAIRFLUX_EXPECTED_ORIGIN dans l’environnement de la tâche. Une modification d’adresse ne redirige donc pas le secret vers le nouvel hôte sans vérification locale. Renouveler la révision autorisée après examen des changements. Un contexte renseigné doit correspondre aux options du pilote pour les collectes VDOM FortiGate, VSYS PAN-OS et Route Domain BIG-IP. Les routes PAN-OS nécessitent leur propre sélection de routeur virtuel. Une collecte de configuration aboutit à une demande de revue. Les configurations des équipements restent inchangées.

L’historique de fiche décrit les modifications de gestion. Les versions de politique sont consultables dans le journal des changements. La détection continue des écarts sur équipement et la synchronisation automatique des fiches ne sont pas incluses.
