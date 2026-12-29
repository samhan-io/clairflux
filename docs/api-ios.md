# ACL IPv4 étendue nommée sur IOS XE

Configurer un compte RESTCONF en lecture avec --username et son mot de passe dans CLAIRFLUX_API_SECRET. Le client transmet une authentification Basic sur HTTPS. Exemple de fichier d’options pour une seule ACL

    {"acl":"EDGE_IN"}

Le GET cible /restconf/data/Cisco-IOS-XE-native:native/ip/access-list/Cisco-IOS-XE-acl:extended=EDGE_IN. Le nom commence par une lettre ASCII et accepte lettres ASCII, chiffres, tirets et traits de soulignement sur 128 caractères au plus.

Les séquences uint64 sont des chaînes décimales triées numériquement. Les remarques seules sont ignorées. Les actions permit et deny s’appliquent aux flux TCP et UDP simulés. Le protocole ip couvre ces deux protocoles. Sont acceptés any, hôtes littéraux, réseaux alignés à masque générique contigu, port de destination numérique unique ou plage de 1 à 65535, log et log-input. Un critère inconnu, un port source, un groupe d’objets, un port symbolique ou une ACL vide invalident la lecture entière. Limite de 1 000 entrées, remarques comprises.

Vérifier séparément l’interface et le sens d’application de l’ACL. Le connecteur lit une liste et ne déduit pas son affectation. Tests sur réponses synthétiques uniquement.

## Références

- Cisco Systems, révision du 1er juillet 2023, [modèle natif ACL IOS XE 17.12.1](https://raw.githubusercontent.com/YangModels/yang/main/vendor/cisco/xe/17121/Cisco-IOS-XE-acl.yang).
- L. Lhotka, août 2016, [RFC 7951, encodage JSON des valeurs YANG](https://www.rfc-editor.org/rfc/rfc7951.html#section-6).
- A. Bierman, M. Björklund et K. Watsen, janvier 2017, [RFC 8040, ressources RESTCONF](https://www.rfc-editor.org/rfc/rfc8040.html#section-3.5.3).
