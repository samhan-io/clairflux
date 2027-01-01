# Revue des compteurs de règles

L’outil `tools.review_counters` joint des compteurs fournis par l’opérateur à un export JSON de règles ClairFlux. Prélever les relevés pour la politique représentée par cet export. Identifier le contexte et la source du compteur sur l’équipement, surtout si les identifiants constructeur se répètent. Le rapprochement utilise le couple exact `device` et `id` de l’export. La référence d’origine est reprise dans le rapport lorsqu’elle figure dans la règle.

Calculer l’empreinte SHA-256 du fichier de règles, par exemple avec `(Get-FileHash regles.json -Algorithm SHA256).Hash.ToLowerInvariant()` sous PowerShell. Reporter la valeur dans `export_sha256` et conserver les octets du fichier, y compris les fins de ligne et l’encodage. Cette empreinte associe volontairement le relevé à un seul fichier. Elle fournit un contrôle de cohérence. L’opérateur reste responsable du lien avec la politique effectivement en place.

Préparer `releves.json` en UTF-8. Chaque observation porte l’heure du relevé avec un fuseau connu, une courte référence de provenance sans secret et un compteur entier non signé sur 64 bits. Utiliser `null` lorsqu’un relevé documente un compteur indisponible. Le contenu suivant est fictif. Remplacer l’empreinte et les valeurs par celles de l’export et du relevé.

```json
{
  "export_sha256": "EMPREINTE_DU_FICHIER",
  "observations": [
    {
      "device": "FW-LAB",
      "id": "R001",
      "observed_at": "2026-12-31T14:00:00+01:00",
      "source": "export des compteurs du pare-feu de recette",
      "hits": 42
    }
  ]
}
```

```sh
python -m tools.review_counters --rules regles.json --counters releves.json > revue.json
```

Le rapport conserve l’ordre de l’export et indique le statut de chaque règle.

| Statut | Interprétation |
|---|---|
| `positive` | Le relevé contient une valeur supérieure à zéro. |
| `zero` | Le compteur valait zéro à l’heure du relevé. |
| `unavailable` | Le relevé indique que le compteur était indisponible. |
| `missing` | Aucun relevé ne correspond à la règle. |

Les compteurs renseignés sont restitués sous forme de chaînes décimales pour conserver tous les chiffres. Les dates observées sont converties en UTC. Une valeur zéro peut suivre une remise à zéro, un redémarrage ou une collecte partielle. Pour décider d’une action sur une règle, confirmer la période couverte, la provenance, la définition du compteur et la politique effective. L’outil attribue uniquement des statuts de constat. La collecte constructeur et la revue des objets et groupes restent des travaux distincts.

Chaque fichier est limité à 5 Mio et une seule observation par règle est acceptée. Une empreinte différente, des clés JSON dupliquées, une règle inconnue ou un relevé futur font échouer la commande avec le code 2, sans rapport. Conserver les fichiers dans le périmètre des administrateurs chargés de la revue.

Vérifier ces cas avec `python -m unittest -v test_review_counters`.
