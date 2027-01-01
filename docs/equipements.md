# Registre permanent des équipements

Sur une [instance serveur](exploitation.md), ouvrir **Vue d’ensemble → Équipements inscrits** ou **Cartographie → Équipements**. Cette fonction est absente de la démonstration publique. Conserver le fichier SQLite et son volume de données lors des mises à jour, y compris si le [registre est externalisé sur PostgreSQL](registre-postgresql.md). Inclure les adresses de gestion et l’historique dans le périmètre de protection des sauvegardes.

## Enregistrer et retrouver un appareil

1. Un administrateur ou un gestionnaire d’inventaire choisit **Ajouter**. Donner un identifiant stable identique à celui de la topologie, une technologie, une adresse IPv4, IPv6 ou DNS sans port, puis sélectionner **API** ou **SSH**. Le port reste modifiable. Inscrire séparément les contextes logiques qui partagent une adresse de gestion.
2. Préciser le modèle, la version, le site et le contexte connus. Aucun secret ne doit figurer dans ces champs. Pour les actions ponctuelles, saisissez les identifiants dans le formulaire dédié. Le contexte sert de VDOM pour FortiGate, de VSYS pour la politique PAN-OS et d’identifiant numérique de Route Domain pour BIG-IP.
3. Enregistrer. Les utilisateurs authentifiés peuvent consulter les fiches et leur historique. Chaque révision conserve ses valeurs, la date UTC et le compte responsable. Une modification concurrente impose de recharger la fiche. **Archiver** retire l’appareil des collectes par registre. **Restaurer** le rend à nouveau disponible avec une nouvelle révision.
4. Dans **Proposer une topologie**, préremplir la fiche depuis le registre. Compléter le châssis, le contexte et les liens avant la revue. L’inventaire de gestion, les versions de politique et les observations de session sont distincts. Un import remplaçant la topologie laisse le registre intact. Archiver une fiche ne supprime aucune règle.

## Tester la connexion et collecter maintenant

Sur le serveur, un administrateur ouvre une fiche active en transport API et vérifie l’adresse HTTPS affichée. Sélectionner **Tester la connexion** pour vérifier une lecture authentifiée ou **Collecter maintenant** pour relever la configuration. Saisir le secret de lecture dans le formulaire de l’action, puis confirmer. Les identifiants de cette opération ne sont pas enregistrés. La validation HTTPS utilise les autorités de confiance du serveur.

| Fiche | Test de lecture | Collecte de configuration |
| --- | --- | --- |
| F5 BIG-IP LTM | Liste limitée de VIP ou domaine déclaré | VIP nommées, pools et options LTM. Saisir un chemin par ligne, par exemple `/Common/web`. |
| Fortinet FortiGate | CMDB des politiques du VDOM | Règles du VDOM déclaré, par défaut `root`. |
| Palo Alto PAN-OS | Configuration du VSYS actif | Règles du VSYS, par défaut `vsys1`. Les zones se renseignent ensemble dans les options avancées. |
| Stormshield SNS | Session SERVERD et lecture du slot actif | Règles du slot actif. Fournir l’utilisateur et le mot de passe de lecture. |

Les options avancées reprennent les paramètres des [pilotes API](collecte.md). Vérifier que le contexte correspond à la fiche. Une restriction par interfaces ou zones limite la projection relevée. Contrôler les retraits proposés avant toute décision. Le résultat indique le nombre de règles ou de VIP et distingue une version inchangée, une proposition existante ou une nouvelle proposition. Ouvrir **Changements** pour examiner la comparaison. L’auteur ne peut pas approuver sa propre demande. Ces actions ne déploient aucune modification sur l’équipement.

En cas d’échec, consulter l’étape, la durée et les conseils affichés. Une erreur DNS concerne le nom de gestion, une erreur TLS concerne le canal de gestion. Un refus HTTP 401 ou 403 invite à vérifier l’identité ou les droits de lecture. Une lecture réussie ne valide pas toutes les options de collecte. Les réponses et exceptions inconnues sont masquées pour éviter de divulguer des secrets. Les fiches archivées, SSH et les autres technologies restent hors de ce parcours.

Pour les [alertes TLS BIG-IP](f5-tls-events.md), ouvrir **Collecte TLS** dans la fiche. Les deux actions de ce panneau utilisent la source déjà activée et enregistrée. En mode syslog, le test vérifie la lecture du fichier local. La collecte immédiate enregistre les nouveaux événements sans créer de proposition. Les autres constructeurs disposent des actions de configuration du tableau, sans ce diagnostic LTM.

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
