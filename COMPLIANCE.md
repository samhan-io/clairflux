# Rapport de revue des règles

`compliance.report(rules)` reçoit une liste de règles ClairFlux normalisées et renvoie un dictionnaire Python sérialisable en JSON. Le module revalide les règles par `engine.normalize` avant d'appeler les constats du moteur; les entrées invalides lèvent `ValueError`.

## Contrat JSON `clairflux.audit.v1`

- `schema`: identifiant de version du contrat.
- `status`: toujours `review_required`; le rapport n'émet aucune décision de conformité.
- `summary`: nombre total, nombre actif, nombre de constats et décompte par gravité (`high`, `medium`, `low`).
- `findings`: constats du moteur, chacun complété d'une liste `nist_refs`. Chaque référence expose `control`, `title` et `url`.
- `disclaimer`: rappel de portée.

Les correspondances NIST sont des associations de lecture indicatives entre les heuristiques locales et quelques contrôles de SP 800-53 Rev. 5. Elles ne constituent pas une analyse de couverture, une équivalence, une évaluation des contrôles ou une certification. NIST précise que les crosswalks peuvent ne pas être univoques et que l'équivalence ne doit pas être supposée sur la seule base des relations. La page des contrôles dérivés indique que les publications normatives restent la référence.

Références vérifiées le 29 décembre 2026:

- Joint Task Force, *NIST SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations*, publié le 10 décembre 2020, avec mises à jour consultables depuis [NIST CSRC](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). Contrôles suggérés: AC-4, AC-6, AU-2, AU-12, CM-6 et CM-8.
- NIST Risk Management Framework, [SP 800-53 Controls downloads](https://csrc.nist.gov/projects/risk-management/sp800-53-controls/downloads), source de consultation des formats dérivés, page consultée le 29 décembre 2026.

Lancer les tests: `python -m unittest test_compliance.py` depuis ce dossier.
