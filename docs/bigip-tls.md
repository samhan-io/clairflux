# Diagnostic TLS sur F5 BIG-IP LTM

La bêta 0.3.10 associe les profils TLS de la VIP et les preuves horodatées du membre aux chemins TCP. [Échec côté serveur](https://samhan-io.github.io/clairflux/demo/#carte/tls) · [Échec côté client](https://samhan-io.github.io/clairflux/demo/#carte/tls-client). Ces deux démonstrations sont fictives. Les essais automatisés utilisent des réponses iControl synthétiques et un serveur TLS local.

## Identifier le côté de la négociation

Avec un profil **Client SSL**, le BIG-IP peut terminer la négociation TLS avec le client. Avec un profil **Server SSL** associé au même serveur virtuel, il peut établir une seconde session TLS avec le membre du pool. En l’absence de Server SSL, une terminaison Client SSL peut envoyer le trafic déchiffré vers le membre. Pour un service en transit sans terminaison TLS, le certificat vu par le client relève du service distant. La carte doit distinguer les profils effectivement associés à la VIP, le mode de traitement et le membre sélectionné. Les numéros de port ne suffisent pas à établir ces informations. [F5, guide SSL BIG-IP 17.5.1](https://techdocs.f5.com/en-us/bigip-17-5-1/big-ip-system-ssl-administration/ssl-traffic-management.html)

| Étape sur la carte | Éléments à vérifier | Conclusion possible |
| --- | --- | --- |
| Client → VIP, sélection du profil | Nom SNI du ClientHello, `serverName`, `sniDefault`, `sniRequire` et certificats associés. | Identifier le profil sélectionné. Sans SNI ou sans correspondance, vérifier le profil par défaut et les exigences SNI avant de conclure. [F5, options SSL et SNI, 17.5.1](https://techdocs.f5.com/en-us/bigip-17-5-1/big-ip-system-ssl-administration/additional-ssl-profile-configuration-options.html) |
| Client → VIP, certificat présenté | Certificat réellement sélectionné, chaîne servie, horloge du client, nom attendu et autorité approuvée par le client. | L’expiration d’un certificat configuré est démontrable lorsque son identité et sa date sont connues. Un refus client exige de connaître le certificat servi et la validation appliquée, ou de disposer d’une alerte observée. [F5, profils Client SSL, TMOS 17.0](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_profile_client-ssl/) · [F5, métadonnées des certificats iControl REST](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_file_ssl-cert.html) |
| Client → VIP, authentification client | Mode `ignore`, `request` ou `require`, certificat présenté, autorités de confiance et contrôle de révocation. | En mode `require`, l’absence d’un certificat client valide et approuvé empêche la négociation. Le mode `request` rend l’authentification facultative dans le profil. [F5, authentification Client SSL, 17.5.1](https://techdocs.f5.com/en-us/bigip-17-5-1/big-ip-system-ssl-administration/ssl-traffic-management.html) |
| BIG-IP → membre, profil Server SSL | Profil effectif et nom envoyé dans le ClientHello. Vérifier `serverName` côté serveur séparément du SNI entrant. | Déterminer le nom demandé au membre. L’identité validée par `authenticateName` et le nom envoyé par SNI ont des rôles distincts. [F5, Server SSL, TMOS 17.0](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_profile_server-ssl/) |
| BIG-IP → membre, certificat du serveur | Certificat et chaîne renvoyés par le membre pour le SNI demandé. Examiner `peerCertMode`, le magasin d’autorités, `authenticateName` et les actions en cas de certificat expiré ou non approuvé. | En mode `require` avec `expireCertResponseControl=drop`, un certificat serveur expiré peut bloquer cette étape. Le mode `ignore` désactive l’authentification du serveur. Un indice d’expiration seul ne suffit pas à conclure au blocage. [F5, authentification Server SSL, 17.5.1](https://techdocs.f5.com/en-us/bigip-17-5-1/big-ip-system-ssl-administration/ssl-traffic-management.html) · [F5, API du profil Server SSL](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_profile_server-ssl.html) |

Le guide F5 17.5.1 décrit `Authenticate Name` comme une vérification du **Common Name** configuré, sans valeur par défaut. Pour vérifier le nom côté serveur, relever le comportement exact sur la version déployée. Une vérification effectuée par une bibliothèque TLS externe selon des règles de SAN ne constitue pas à elle seule une preuve de la décision TMOS. [F5, authentification Server SSL, 17.5.1](https://techdocs.f5.com/en-us/bigip-17-5-1/big-ip-system-ssl-administration/ssl-traffic-management.html)

## Données requises pour le diagnostic

1. Relever les profils associés au serveur virtuel via `GET /mgmt/tm/ltm/virtual/<virtual>/profiles` et leur contexte client ou serveur. Lire les ressources `/mgmt/tm/ltm/profile/client-ssl` et `/mgmt/tm/ltm/profile/server-ssl` associées. Résoudre l’héritage des profils avant d’appliquer des valeurs par défaut. [F5, profils d’un serveur virtuel](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_virtual_profiles.html) · [Exemple GET F5 DevCentral, Satoshi Toyosa, 9 juillet 2018](https://community.f5.com/t/icontrol-rest-cookbook-virtual-server-profile-ltm-virtual-profiles/68232)
2. Identifier tous les certificats et chaînes référencés par les profils. Consulter les métadonnées publiques, notamment la date d’expiration et l’empreinte, via `/mgmt/tm/sys/file/ssl-cert`. Un certificat d’identité configuré sur le BIG-IP et un certificat présenté par le membre constituent deux objets distincts. La collecte des clés privées, passphrases et autres secrets est inutile pour ce diagnostic. [F5, API du profil Client SSL](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_profile_client-ssl.html) · [F5, API des certificats](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_file_ssl-cert.html)
3. Corréler une observation horodatée de la négociation et le membre réellement sélectionné. Une observation doit préciser le côté TLS, le SNI utilisé, le certificat présenté si disponible et l’alerte constatée. Une sonde de laboratoire doit emprunter le bon domaine de routage et reproduire le nom demandé. Les résultats d’un moniteur HTTPS dépendent également de sa configuration et de la version de TMOS. [F5, correctifs des moniteurs HTTPS, BIG-IP 17.5.1.10](https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/releasenotes/related/relnote-supplement-bigip-17-5-1-10.html)

Le diagnostic sur la carte distingue trois niveaux. **Configuration** signale un fait relevé, comme un certificat associé expiré. **Observation** situe une alerte ou une négociation réussie sur l’un des deux côtés. **Indéterminé** s’applique si le profil sélectionné, le membre, le certificat réellement présenté, le SNI ou le mode de validation nécessaire à la conclusion manque. Une décision complète doit aussi tenir compte des versions et suites TLS, de la chaîne de confiance, des horloges, de la reprise de session et des politiques dynamiques qui peuvent changer le profil. Les décisions dynamiques et les négociations réelles restent à qualifier sur BIG-IP. [F5, options SSL, BIG-IP 17.5.1](https://techdocs.f5.com/en-us/bigip-17-5-1/big-ip-system-ssl-administration/additional-ssl-profile-configuration-options.html)

Documentation constructeur consultée le 30 décembre 2026.

## Collecte et corrélation dans ClairFlux

Utiliser une fiche API BIG-IP active et le compte de service décrit dans le [guide de collecte](collecte.md). La topologie acceptée doit contenir la VIP nommée par son chemin complet et le membre voulu. Fournir le jeton iControl par CLAIRFLUX_API_SECRET. Les versions de politique et de fiche sont distinctes.

~~~sh
python -m tls_collect --db instance.sqlite --account svc-tls --base 17 \
  --equipment ADC-01 --revision 3 --expected-origin https://adc.lab.test:443 \
  --virtual /Common/web --member 10.91.0.8 --member-port 8443 --sni vip.test
~~~

Le pilote lit la VIP, les affectations de profils et les collections Client SSL et Server SSL. Il recherche le profil client unique sans joker ou une correspondance non ambiguë du SNI. En présence de plusieurs certificats possibles il ne choisit pas une identité arbitrairement. La date de fin du certificat de la VIP provient de sys/file/ssl-cert. Une échéance non dépassée ne garantit ni la confiance ni la validité du nom. Les réponses paginées et les politiques dynamiques détectées sont refusées. L’héritage incomplet, les profils conditionnels et l’identité sélectionnée pendant une négociation réelle demandent une vérification complémentaire.

Le certificat présenté par le membre ne se déduit pas de l’identité locale du profil Server SSL. Deux options exclusives permettent de relever son échéance.

- --member-pem membre.crt lit un seul certificat public PEM fourni par l’opérateur. Vérifier sa provenance et son association au SNI.
- --probe-sha256 suivi de 64 caractères hexadécimaux interroge uniquement l’adresse et le port du membre explicitement désigné dans la topologie. Obtenir l’empreinte de confiance par un canal indépendant. La connexion de métadonnées utilise le SNI du profil serveur si disponible. Elle compare l’empreinte du certificat reçu, sans authentification applicative ni envoi de secrets. Ce contrôle par empreinte permet de lire un certificat expiré. Il ne valide pas la chaîne ni le nom. Le relevé provient du collecteur et ne démontre pas la décision du BIG-IP. Sans ces options, l’échéance du membre reste inconnue.

Pour associer une négociation observée au flux exact, utiliser un relevé JSON normalisé avec l’heure de l’événement. Exemple fictif dans [examples/tls-observation.json](../examples/tls-observation.json).

~~~sh
python -m tls_collect --db instance.sqlite --account svc-tls --base 17 --file releve.json
~~~

Dans **Cartographie**, saisir le SNI, les adresses, le port source et le port de service. L’association utilise le tuple entrant au saut BIG-IP après les traductions amont, la VIP, le membre et la version de politique. Le rapport donne la priorité aux observations spécifiques sur les profils généraux. Une alerte associée à un échec récent est requise pour afficher un blocage. Une expiration seule reste un risque. Les observations futures ou vieilles de plus de cinq minutes ne prouvent aucun refus. Le tracé après l’échec est théorique. Le routage retour ne démontre pas qu’un paquet applicatif a effectivement circulé.

Le service [tls_watch](f5-tls-events.md) relève automatiquement les échecs de négociation TCP et les présente dans **Cartographie → Alertes TLS**. La liaison au flux dépend de la qualité des observations fournies, notamment en cas de réutilisation rapide des ports. L’iRule facultative fournit un indice de vérification du certificat client mTLS, sans inventaire complet de la chaîne. [Tests du pilote et de la corrélation](../test_bigip_tls.py) · [Test TLS local](../test_https.py).

## Préavis de renouvellement

Sur la carte, chaque segment TLS dont le certificat expire dans les 30 prochains jours inclus porte une alerte. Le calcul se fait en UTC à partir d’un relevé de cinq minutes au plus. Une échéance atteinte est classée comme expiration. Un blocage observé reste prioritaire. Sans échéance, avec un relevé futur ou périmé ou sur un segment désactivé, `expires_soon` vaut `null`. Il s’agit d’un indicateur lors du tracé, sans envoi de notification.

La corrélation LTM examine les signaux du même équipement et du même tuple de dix secondes avant à dix secondes après chaque échec. Deux associations distinctes suffisent à rendre le résultat ambigu. Le [test de rotation](../test_tls_watch.py) simule 3 000 ports clients pour un même tuple traduit puis remplace le journal entre deux lectures. Il ne mesure pas les pertes pendant une rotation sur appliance.

## Rapprochement local du SNI

Le connecteur compare les noms sans tenir compte de la casse. Le seul motif générique pris en charge est une étoile remplaçant exactement la première étiquette DNS ASCII. Ainsi, `*.vip.test` correspond à `app.vip.test` et exclut `vip.test` et `a.b.vip.test`. Si un nom exact et un motif correspondent, si plusieurs motifs correspondent ou si un joker est incompréhensible, le profil et l’échéance restent inconnus. En présence d’un joker, aucune sélection par défaut n’est tentée. Un profil déterminé avec plusieurs certificats possibles conserve son nom sans indiquer de certificat ni d’échéance.

Cette convention d’analyse locale ne prédit pas la priorité appliquée par une version de TMOS. Vérifier le profil et le certificat négociés sur équipement. Rejouer les [réponses simulées](../test_bigip_sni.py) avec `python -m unittest test_bigip_sni`.

Le marqueur iControl `inheritCertkeychain` empêche aussi de publier le certificat ou son échéance. Le collecteur n’établit pas ici la chaîne effective du profil parent. F5 décrit ce marqueur comme une valeur interne en lecture seule dans la [référence iControl REST Client SSL](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_profile_client-ssl.html), consultée le 1er janvier 2027. Le test [d’héritage simulé](../test_bigip_sni.py) vérifie que le certificat parent n’est pas interrogé.
