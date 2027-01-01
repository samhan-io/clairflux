# Relevés de sessions et de haute disponibilité

Le relevé est attaché à la version active de la topologie. Il regroupe des membres HA et des observations horodatées sur des équipements connus. Le collecteur remplace le relevé entier de cette version. Il ne soumet ni changement de politique ni configuration au constructeur.

## Droits et instance

Exécuter la commande sur l’instance serveur avec le compte système autorisé à écrire dans sa base SQLite. Au préalable, provisionner un compte de service local de rôle `editor` dont le nom commence par `svc-`. La commande contrôle le rôle et la version active. Elle s’appuie sur les permissions du système de fichiers pour l’exécution locale. Elle ne demande pas le mot de passe de l’éditeur. Les comptes LDAP, lecteurs, administrateurs et comptes désactivés ne sont pas acceptés pour cette commande. La base de démonstration est exclue.

## Importer un relevé

Préparer un fichier JSON à partir d’observations autorisées. Les identifiants des membres doivent correspondre à ceux de la topologie. Employer l’heure réelle de chaque relevé avec son fuseau. L’exemple ci-dessous est fictif.

```json
{
  "clusters": [{
    "id": "pare-feu-ha",
    "vendor": "FortiGate",
    "mode": "actif-passif",
    "members": ["FW-A", "FW-B"]
  }],
  "observations": [{
    "device": "FW-A",
    "kind": "sync_up",
    "peer": "FW-B",
    "observed_at": "2026-12-30T12:00:00Z"
  }, {
    "device": "FW-A",
    "kind": "session",
    "observed_at": "2026-12-30T12:00:01Z",
    "flow": {
      "src": "192.0.2.10",
      "dst": "198.51.100.20",
      "proto": "tcp",
      "src_port": 51000,
      "port": 443
    },
    "ref": "session-10"
  }]
}
```

Remplacer la valeur de `--base` par l’identifiant de la version active.

    python -m session_collect --db instance.sqlite --account svc-observe --base 17 --file ha.json

Les observations `sync_up`, `sync_down` et `sync_disabled` exigent un membre pair du même groupe. Les observations `session`, `session_missing` et `deny` exigent le flux TCP ou UDP complet. `replicated` exige le pair et le flux. N’utiliser `deny` et `session_missing` qu’avec une observation explicite et horodatée. Une synchronisation active ne prouve pas qu’une session donnée est répliquée.

## Ajouter une observation API

Utiliser un identifiant API de lecture et fournir son secret dans `CLAIRFLUX_API_SECRET` par le mécanisme de secrets de l’environnement d’exécution. Le fichier d’options JSON indique le flux et le contexte, sans secret. Utiliser `--ca-file` avec une autorité de confiance privée si nécessaire.

    python -m session_collect --db instance.sqlite --account svc-observe --base 17 --file ha.json --api https://fw-a.lab.test --kind fortigate --device FW-A --options session-options.json

Omettre `--file` pour enregistrer seulement les observations de cet appel. La commande vérifie l’instance, la version, le compte et le contexte avant l’appel HTTPS. Elle revalide le compte, la version et le relevé assemblé lors de l’écriture. Une lecture API vide ne produit aucune preuve d’absence. [Pilotes et options de collecte de sessions](api-sessions.md).

## Contrôle et conservation

La commande retourne la version, le nombre de groupes et le nombre d’observations. Elle consigne `ha-snapshot-replace` dans le journal applicatif avec le compte et la version. Le contenu du relevé et le secret API n’y figurent pas. Une erreur de validation ou d’audit laisse le relevé existant en place. Lorsque la topologie active change, l’ancien relevé reste associé à son ancienne version. Pour vider le relevé de la version courante, remplacer son contenu par un objet JSON vide.

Les relevés contiennent des adresses et des références de session. Protéger la base et ses sauvegardes. Remplacer le relevé avant une nouvelle validation et vérifier sa fraîcheur. [Laboratoire HA](lab-ha.md) · [Analyse du retour](retour.md).

## Vérifications synthétiques de l'asymétrie

La [matrice de tests](../test_ha_matrix.py) exerce le diagnostic de retour asymétrique avec les libellés FortiGate, PAN-OS, BIG-IP et SNS et les modes actif-passif et actif-actif. Les libellés sont descriptifs. Une synchronisation active seule laisse la session inconnue, une absence explicite indique un risque et un refus retour observé indique un blocage. Ces essais ne qualifient aucun équipement ni mécanisme HA constructeur.

Pour un groupe de trois membres, une observation de synchronisation ou de réplication associée à un pair autre que celui de l'aller ne démontre pas la présence de la session sur le membre du retour. Les événements futurs ou âgés de plus de cinq minutes ne contredisent pas une observation récente. Deux observations récentes contradictoires laissent le résultat inconnu.

## Distinguer santé du groupe, configuration et session

Le fichier de relevé accepte aussi des constats indépendants. Exemple synthétique à insérer dans la liste `observations` du groupe précédent.

```json
[
  {"device":"FW-A","kind":"cluster_healthy","observed_at":"2027-01-01T10:00:00Z","ref":"etat-1"},
  {"device":"FW-A","kind":"config_diverged","peer":"FW-B","observed_at":"2027-01-01T10:00:01Z","ref":"config-1"}
]
```

- `cluster_healthy`, `cluster_degraded` et `cluster_down` décrivent le groupe tel que le membre le rapporte. Ce membre doit appartenir à un groupe déclaré. Ni pair ni flux ne sont admis.
- `config_synced`, `config_diverged` et `config_sync_disabled` décrivent la synchronisation de configuration avec un pair du même groupe. Un pair est obligatoire et aucun flux n’est admis. Le diagnostic ne retient que le pair associé à l’aller par le tuple réseau.
- Les signaux `sync_up`, `sync_down` et `sync_disabled` restent distincts de la configuration. Les constats de santé et de configuration ne changent ni le verdict de session ni le risque associé à une synchronisation de sessions indisponible.

Dans chaque contrôle du retour, `cluster_health` et `config_sync` portent chacun leur type, leur horodatage et leur référence éventuelle. Un champ absent indique qu’aucun constat récent applicable n’est disponible. Les observations futures et celles de plus de cinq minutes sont exclues. Des constats divergents donnent `kind: conflict` pour la seule dimension concernée. Une session locale ou un refus explicite conserve son propre verdict.

Ces champs sont alimentés par import de relevés. Les [tests synthétiques](../test_ha_context.py) ne valident pas la collecte automatique sur BIG-IP ou SNS.
