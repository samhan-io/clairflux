# AWS EC2 • Lecture d’un groupe de sécurité

Le connecteur lit le groupe de sécurité identifié par `group_id` dans la région indiquée. Il appelle une fois `DescribeSecurityGroups` avec cet identifiant et exige que la réponse contienne exactement ce groupe sans marqueur de pagination. Il utilise `IpPermissions` pour `ingress` et `IpPermissionsEgress` pour `egress`. [Amazon Web Services, référence Boto3, DescribeSecurityGroups](https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/client/describe_security_groups.html).

## Accès et collecte

Installer Boto3 dans l’environnement Python de ClairFlux avec `python -m pip install boto3`. Le SDK charge les identifiants par sa chaîne standard. Le rôle ou le profil utilisé doit autoriser `ec2:DescribeSecurityGroups`. La région et le groupe sont transmis comme paramètres de lecture. Le fichier d’options ne contient aucun identifiant d’authentification. [Amazon Web Services, guide Boto3, Credentials](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html) et [référence d’autorisation EC2](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html).

```json
{
  "region": "eu-west-3",
  "group_id": "sg-0123456789abcdef0",
  "direction": "ingress",
  "local_cidrs": ["10.0.0.4/32", "2001:db8:20::4/128"]
}
```

```powershell
python collect.py --kind aws --aws --options options.json --db clairflux.sqlite --account svc-collect --device ec2-web-ingress
```

Le compte ClairFlux doit avoir le rôle éditeur utilisé par les collectes. La commande crée une proposition de politique à examiner dans ClairFlux. Choisir un identifiant d’équipement dédié à cette projection. Pour collecter les deux sens, relancer la commande avec `direction` réglée sur `egress` et un second identifiant d’équipement.

## Périmètre de la projection

Renseigner les préfixes locaux couverts par la projection. Une règle entrante associe un CIDR distant source aux CIDR locaux de destination de même famille. Une règle sortante associe les CIDR locaux source au CIDR distant de destination. Les CIDR distants sans famille locale correspondante ne produisent aucune règle.

Les autorisations TCP et UDP utilisent les ports de destination de 1 à 65 535. La valeur AWS `-1` devient une autorisation de tous les ports pour les protocoles représentés par ClairFlux. Les autres protocoles, les plages de ports impliquant le port 0, les listes de préfixes et les références à d’autres groupes sont refusés dans le sens choisi. Le connecteur refuse toute projection vide, incohérente ou dépassant la limite de règles de ClairFlux. [Amazon Web Services, référence Boto3, DescribeSecurityGroups](https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/client/describe_security_groups.html).

La projection représente les autorisations du groupe choisi pour un sens. L’attachement effectif des interfaces, la combinaison avec d’autres groupes, les réponses d’une connexion existante et le routage VPC sont hors périmètre. Les tests emploient des réponses synthétiques. [Amazon Web Services, guide VPC, Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html).

Références AWS consultées le 29 décembre 2026.

## Adresse de service et tentatives

Le client EC2 utilise la région validée par ClairFlux et ne reprend pas de point de terminaison HTTP configuré dans l’environnement ou les fichiers du SDK. Il n’effectue qu’une seule tentative de lecture, avec expiration de connexion de cinq secondes et de réponse de quinze secondes. Les erreurs du SDK sont remplacées par un message sans détail d’authentification.

Le [test synthétique du SDK](../test_aws.py) contrôle ces paramètres ainsi que la fermeture du client. Ce test n’établit aucune connexion à AWS et ne valide pas les permissions du compte ou le contenu réel du groupe.
