# Collecte automatique des échecs TLS BIG-IP

Dans **Cartographie → Alertes TLS**, ouvrir **Tracer ce flux**. La carte démarre au BIG-IP avec les adresses et ports vus après les traductions amont. Elle sélectionne une branche compatible avec le membre observé. La suite du parcours après l’échec est théorique. Le panneau affiche la dernière lecture réussie par fiche et les 100 derniers échecs sur cinq minutes. Le rouvrir pour actualiser. Une liste vide ne prouve pas que TLS fonctionne.

## Configurer depuis la fiche équipement

Avec le serveur intégré de ClairFlux ou son conteneur, la collecte démarre automatiquement. Aucun compte de service ni processus supplémentaire n’est nécessaire pour cette méthode. La démonstration publique reste en lecture seule.

1. Connectez-vous comme **administrateur**, puis ouvrez **Équipements**. Enregistrez une fiche **F5 BIG-IP LTM** en transport **API**. La politique acceptée doit contenir le profil BIG-IP du même identifiant et du même Route Domain. Pour tracer le flux, déclarez aussi la VIP et les membres.
2. Sur la fiche active, ouvrez **Collecte TLS**. Vérifiez l’origine HTTPS, renseignez le nom exact figurant dans le journal, son fuseau et l’intervalle entre deux tentatives (5 à 3 600 secondes).
3. Choisissez **API iControl REST** et saisissez le jeton de lecture. Le certificat de gestion doit être reconnu par le serveur. Renouvelez le jeton dans la fiche avant expiration. Pour **Journal syslog dédié**, faites écrire le relais dans le fichier indiqué sur le serveur, en conservant le format LTM. En conteneur, ce chemin est interne au volume de données. Le relais doit pouvoir écrire uniquement son fichier, sans accès au reste du volume. ClairFlux ne configure pas le relais ou le BIG-IP.
4. Cochez **Activer la collecte automatique** puis **Enregistrer la collecte**. Cliquez sur **Actualiser** pour consulter le résultat. Cette action recharge les paramètres enregistrés. Consultez ensuite **Cartographie → Alertes TLS**.
5. Pour arrêter, décochez la case et enregistrez. La désactivation, le choix de syslog ou une modification de la fiche dans ClairFlux suppriment le jeton de la configuration active. Une requête déjà envoyée peut finir mais ses résultats sont écartés. Révoquez le jeton sur BIG-IP s’il ne doit plus servir.

Les tentatives sont séquentielles. Une source lente peut retarder la suivante. Le serveur réessaie après erreur. Après un arrêt brutal, une réservation en cours peut durer cinq minutes. Un changement de version de politique, de révision ou la perte du rôle administrateur du responsable suspend les lectures. Un administrateur doit alors vérifier et enregistrer les réglages. Ne lancez pas la collecte autonome en parallèle pour la même fiche.

Les réglages restent dans SQLite même avec un registre PostgreSQL. Le jeton est chiffré et lié à l’équipement et à son origine HTTPS. La clé locale se trouve dans `<base SQLite>.tls-vault/master.key`. Protégez le répertoire de données et conservez une sauvegarde séparée et protégée de la clé. Sans celle-ci, il faudra saisir les jetons à nouveau. Une sauvegarde de tout le volume peut contenir à la fois la clé et les données. Ne partagez pas ce volume.

## Vérifier la source ou lire immédiatement

Dans **Collecte TLS**, enregistrez les réglages et sélectionnez **Tester la connexion**. Le résultat indique la source accessible et le nombre de lignes retenues par le filtre du nom d’hôte. Le test ne crée aucun événement. Avec **Collecter maintenant**, le serveur indique combien de nouveaux événements ont été ajoutés et reprogramme la prochaine lecture après l’intervalle choisi. Une lecture automatique déjà en cours bloque la lecture manuelle concurrente. Le bouton **Actualiser** recharge les résultats enregistrés. Sur la fiche principale, les [actions de configuration](equipements.md) ont un périmètre distinct.

## Variante autonome en ligne de commande

En mode serveur, préparer une [fiche API](equipements.md) BIG-IP LTM et un [compte local éditeur](collecte.md) dédié dont le nom commence par `svc-`. La topologie acceptée doit contenir le profil BIG-IP et la VIP TCP. Remplacer les valeurs d’exemple, notamment les deux numéros de version, le nom exact du système dans le journal et l’origine HTTPS approuvée avec son port. Synchroniser les horloges. Utiliser le fuseau des dates locales du journal, par exemple Europe/Paris si la base de fuseaux est installée, ou UTC si le journal est en UTC.

**Lecture directe expérimentale.** Fournir le jeton de lecture par `CLAIRFLUX_API_SECRET` dans l’environnement protégé du processus. Le programme interroge uniquement `GET /mgmt/tm/sys/log/ltm/stats?options=lines,200` pour ce relevé. L’enveloppe attendue contient `kind=tm:sys:log:logstats` et le texte dans `apiRawValues.apiAnonymous`. Vérifier cet accès et ce format sur la version déployée. Une enveloppe incompatible provoque un arrêt.

~~~sh
python -m tls_watch --db instance.sqlite --account svc-tls --base 17 \
  --equipment ADC-01 --revision 3 --expected-origin https://adc.lab.test:443 \
  --hostname lb01 --timezone UTC --ca-file /etc/clairflux/ca.pem
~~~

**Journal transmis automatiquement.** Si un relais syslog est disponible, lui faire alimenter un fichier dédié à un seul BIG-IP, en conservant le format LTM. Authentifier la source au relais et protéger le fichier en écriture. Le nom annoncé dans une ligne ne prouve pas l’identité de l’émetteur. Ce mode vérifie aussi la fiche et l’origine approuvées, sans connexion au BIG-IP ni jeton.

~~~sh
python -m tls_watch --db instance.sqlite --account svc-tls --base 17 \
  --equipment ADC-01 --revision 3 --expected-origin https://adc.lab.test:443 \
  --hostname lb01 --timezone UTC --syslog /var/log/clairflux/lb01.log
~~~

Lancer une instance par équipement sous supervision. Ajouter `--once` pour un contrôle ponctuel. Par défaut, la boucle attend cinq secondes entre lectures (`--interval`, minimum une seconde). La sortie `inserted` compte les nouveaux enregistrements, associations comprises. Le service sort avec le code 1 en cas d’erreur de lecture ou de révision obsolète. Prévoir un redémarrage temporisé après erreur et une alerte si la dernière lecture ne progresse plus. Après changement de politique, de fiche ou de jeton, vérifier les paramètres et relancer. La carte reste accessible si le collecteur s’arrête.

Le suivi relit les deux derniers millions d’octets du fichier courant et ignore les lignes incomplètes, trop longues ou non reconnues. Le format attendu commence par une date RFC 3339 ou BSD en anglais, suivie du nom, de la sévérité et du processus. Exemple fictif de structure, horodatage à adapter lors des tests.

~~~text
Dec 31 12:00:00 lb01 warning tmm[13]: 01260013:4: SSL Handshake failed for TCP 10.90.0.5:51234 -> 192.0.2.200:443
~~~

Des événements peuvent être perdus en cas de rotation ou de fort débit entre deux lectures. Les répétitions identiques sont dédupliquées, y compris deux messages indiscernables à la même seconde. Les adresses, ports, dates, codes et références sont sensibles. Seuls les comptes autorisés à lire le registre ont accès à la liste. Les observations normalisées restent dans la base SQLite de l’instance même avec un registre PostgreSQL. La table est limitée à 20 000 observations. Les données de plus de cinq minutes sont masquées et purgées au prochain relevé réussi. Les lignes brutes ne sont pas enregistrées par ClairFlux.

## Interpréter le diagnostic

- **Client → VIP**. Le message TCP `01260013` signale une négociation interrompue. La VIP doit correspondre sur l’appareil, la version, le domaine de routage, l’adresse et le port. Sans suffixe %RD le domaine retenu est 0. Le message seul ne révèle ni SNI, ni cause précise, ni identité du certificat.
- **BIG-IP → serveur**. Pour retrouver le client malgré le SNAT, il faut une association des deux connexions. Les événements ci-dessous doivent correspondre sur les deux extrémités TCP du segment concerné à dix secondes près, avec un membre connu. Une association ambiguë reste sans attribution. Si le même flux présente plusieurs échecs, choisir la référence dans la liste. Un tracé manuel avec SNI ne peut pas attribuer à ce nom un événement sans SNI.
- **Indice X.509**. Vérifier la chaîne, l’horloge et la politique du profil concerné. Le code 10 peut concerner un intermédiaire. En mTLS côté client il concerne la chaîne présentée par le client. L’expiration du certificat de la VIP se contrôle séparément dans le [diagnostic des profils](bigip-tls.md). Un code de vérification isolé ne déclenche aucun verdict de blocage.

Sources consultées le 31 décembre 2026 · F5 [K17045](https://my.f5.com/manage/s/article/K17045), [Route Domains et 01260013](https://my.f5.com/manage/s/article/K000092819), [syslog distant](https://my.f5.com/manage/s/article/K13333), [API sys/log](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_log.html), [exemple communautaire d’enveloppe sur un autre journal](https://community.f5.com/t/f5-big-ip-icontrol-api-authentication/71110/12). [Tests du décodeur](../test_ltm_events.py) · [Tests de corrélation](../test_tls_watch.py). Les réponses LTM sont simulées, la compatibilité avec une version précise de TMOS reste à vérifier.

## Télémétrie complémentaire facultative

Les lecteurs de VIP et de profils acceptent uniquement l’iRule isolée nommée `/Common/clairflux-tls` dont le corps lu via l’API correspond à l’exemple embarqué, commentaires compris. Une iRule différente ou supplémentaire suspend cette collecte de configuration.

L’exemple [clairflux-tls.tcl](../examples/clairflux-tls.tcl) écrit dans le journal local BIG-IP. Il associe les adresses et ports côté client à ceux côté serveur, puis signale les codes de vérification X.509 non nuls. Il lit les codes sans les modifier. Il ne pose aucun changement de profil, certificat, règle de déploiement ou décision sur le trafic.

## Installer sur un VIP de recette

L’administrateur BIG-IP peut créer une iRule à partir du fichier et l’attacher manuellement à un serveur virtuel **Standard TCP** dédié. Utiliser des profils Client SSL et Server SSL pour les segments concernés. Le signal client concerne le certificat présenté par le client en mTLS. Le signal serveur concerne le certificat présenté par le membre du pool à BIG-IP. Activer la vérification selon le scénario approuvé par l’administrateur. Examiner l’ordre et la compatibilité des autres iRules et profils avant d’appliquer la configuration sur le VIP de recette. [F5, administration SSL de BIG-IP 17.5.1](https://techdocs.f5.com/en-us/bigip-17-5-1/big-ip-system-ssl-administration/ssl-traffic-management.html)

Limiter le volume du test. `bind` peut produire une ligne par connexion côté serveur. Les messages `local0.` contiennent les adresses et ports de clients et de membres. Protéger les exports et restreindre l’accès aux journaux. Cet exemple ne transfère aucun journal à une destination externe. Une collecte distante doit préserver l’identité de l’équipement, le contenu de la ligne et l’horodatage. [F5, commande iRules log et limites syslog](https://clouddocs.f5.com/api/irules/log.html)

## Lire le format

Le suffixe du message syslog suit ce format, avec un espace entre les champs. Les adresses incluent le suffixe `%RD` lorsque les commandes BIG-IP le fournissent. Les ports restent dans des champs distincts des adresses, y compris en IPv6.

```text
CF_TLS1 <unix_seconds> <kind> <client_ip> <client_port> <vip_ip> <vip_port> <snat_ip|-> <snat_port|0> <member_ip|-> <member_port|0> <verify_code|0>
```

| Événement | Ce qu’il établit |
| --- | --- |
| `bind` | `SERVER_CONNECTED` a associé le tuple client et celui de la connexion TCP côté serveur, avec la source effective après traduction éventuelle. Le code est `0` comme valeur réservée de ce message. |
| `verify_client` | `CLIENTSSL_CLIENTCERT` a vu un certificat client et a retourné un code X.509 non nul. Les champs côté serveur restent `- 0 - 0`. |
| `verify_server` | `SERVERSSL_SERVERCERT` a retourné un code X.509 non nul sur le tuple serveur déjà capturé. |

`SERVER_CONNECTED` indique l’établissement de la connexion TCP côté membre sur un serveur virtuel Standard. Un code de `SSL::verify_result` décrit la vérification du certificat. Il n’établit pas à lui seul l’échec d’une négociation. Selon la politique du profil, BIG-IP peut poursuivre malgré une erreur de vérification. Pour imputer un blocage, corréler une preuve indépendante de l’échec ou de l’alerte fatale au même flux et au même segment. L’absence de message n’établit ni succès ni échec. [F5, SERVER_CONNECTED](https://clouddocs.f5.com/api/irules/SERVER_CONNECTED.html) · [CLIENTSSL_CLIENTCERT](https://clouddocs.f5.com/api/irules/CLIENTSSL_CLIENTCERT.html) · [SERVERSSL_SERVERCERT](https://clouddocs.f5.com/api/irules/SERVERSSL_SERVERCERT.html) · [SSL::verify_result](https://clouddocs.f5.com/api/irules/SSL__verify_result.html) · [Identifiants de Route Domain dans IP::client_addr](https://clouddocs.f5.com/api/irules/IP__client_addr.html)

## Qualifier avant usage

1. Confirmer sur le firmware de recette que les événements sont disponibles et que l’iRule se compile. F5 documente `SERVERSSL_SERVERCERT` à partir de la version 13.0.0.
2. Synchroniser les horloges. Utiliser des connexions TCP neuves. Vérifier les tuples avec une capture sur les deux segments du VIP et confronter les résultats aux journaux natifs BIG-IP. Vérifier le format avec IPv4, IPv6 et Route Domains selon l’inventaire.
3. Contrôler un relevé de référence avec des certificats valides, puis provoquer séparément une erreur de certificat client en mTLS et une erreur de certificat du membre sur un service de recette. Comparer les profils stricts et ceux qui poursuivent malgré l’erreur. L’absence de certificat peut déclencher une erreur sans lignes `verify_client`.
4. Consigner la version TMOS, les options des profils et les limites observées. Vérifier la concurrence de plusieurs connexions et le volume du journal. Retirer l’iRule si la collecte ne convient pas.

L’exemple suppose une association simple entre les connexions client et serveur. OneConnect, le multiplexage et la reprise de session TLS peuvent changer le moment ou la disponibilité des événements. Le script ne couvre pas QUIC, le TLS en transit sans terminaison, ni tous les échecs de négociation. Les commandes ont été vérifiées dans la documentation F5. La validation sur appliance reste à effectuer.

## Suivi de la dernière lecture automatique réussie

Depuis la fiche BIG-IP, actualiser la collecte pour lire son dernier succès en UTC, son ancienneté en secondes au moment de la consultation et le nombre de lignes retenues pour cet hôte. Zéro ligne reste une lecture réussie. Ce nombre ne représente ni des alertes uniques ni des négociations réussies. Un échec ultérieur conserve le dernier succès. Un nouvel enregistrement du réglage réinitialise cet indicateur. Les lectures manuelles ne le renseignent pas.

## Exercice de restauration du coffre

Le [test de restauration](../test_tls_settings.py) sauvegarde SQLite puis tente une collecte sur la copie sans le coffre. Il vérifie qu’aucun client API n’est créé. Il rétablit ensuite la clé de test dans le répertoire privé associé au nom de la copie et contrôle la reprise avec un transport simulé. Le jeton fictif reste absent du contenu SQLite en clair. Exécuter `python -m unittest test_tls_settings.SettingsTests.test_restore_separate_vault`. Cet exercice ne valide pas les droits de votre système de sauvegarde.
