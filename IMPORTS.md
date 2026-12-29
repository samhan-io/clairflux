# Importer une politique IPv4 ou IPv6

La fonction `parse(kind, text, device)` lit du texte en mémoire et conserve l’ordre des règles. Utilisez un nom d’équipement distinct pour chaque contexte de filtrage. Une erreur rejette le lot entier. Les exemples fictifs sont dans `examples/`. L’importeur ne peut pas vérifier si une règle manque dans un extrait fourni.

## CSV · csv · rules.csv

Utiliser UTF-8, la virgule et cet en-tête exact.

```
device,id,src,dst,proto,port,action,enabled,log,owner
```

- Le fichier fournit le nom de l’équipement. Chaque couple équipement et identifiant doit être unique. Seul le responsable peut être vide.
- JSON et CSV acceptent IPv4 et IPv6, adresses ou CIDR. Préférer any6 en IPv6. Deux any désignent IPv4. Avec une adresse IPv6, any est interprété en IPv6. Les deux extrémités doivent être de même famille.
- Protocoles admis : `tcp`, `udp`, `any`. Port de destination `any`, entier de 1 à 65535 ou intervalle inclusif comme `8000-8010`. Le protocole `any` impose le port `any`.
- Actions `allow` et `deny`. Booléens `true` et `false`. Aucune politique finale ajoutée automatiquement en CSV.

## Extrait iptables-save · iptables · forward.txt

Fournir uniquement la section `*filter` réduite à la déclaration FORWARD avec compteurs et politique ACCEPT ou DROP, toutes ses règles dans l’ordre et `COMMIT`. Les autres chaînes, même vides, sont refusées. Ne pas retirer de conditions pour rendre un extrait compatible.

Chaque ligne commence par `-A FORWARD` et finit par `-j ACCEPT` ou `-j DROP`. Options facultatives uniques : `-s`, `-d`, `-p tcp|udp`, `-m` du même protocole et `--dport` numérique simple ou intervalle avec deux-points. Les commentaires de ligne commencent par #. La dernière règle représente la politique de chaîne. Les cibles LOG, les interfaces et le suivi de connexion sont refusés.

## ACL étendue Cisco ASA · asa · asa.txt

Fournir une seule ACL complète de filtrage de trafic, dans son ordre d’évaluation. L’analyse se limite à sa composante IPv4. Les ACL servant à classifier du trafic pour une autre fonction sont hors périmètre.

```
access-list NOM extended permit|deny ip|tcp|udp SOURCE DESTINATION [eq N|range N M] [log] [inactive]
```

Adresses admises : `any`, `any4`, `host IPv4` ou réseau suivi du masque décimal contigu. Les lignes commençant par ! sont ignorées. Les objets, groupes, noms de services et ports source sont refusés. Un refus implicite termine cette ACL isolée. L’application aux interfaces, les ACL globales, le NAT et les journaux effectifs ne sont pas déduits.

Pour ces deux extraits, les identifiants sont locaux et dépendent de la position. Le responsable reste vide. Le champ log indique uniquement la présence explicite de l’option log sur la règle.

## Références de syntaxe

Consultées le 29 décembre 2026. Les restrictions ci-dessus sont celles de cet importeur.

- Cisco, [Guide CLI ASA 9.20, Access Control Lists](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-acls.html).
- Projet Netfilter, [iptables(8)](https://man7.org/linux/man-pages/man8/iptables.8.html) et [iptables-extensions(8)](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html).
