# Scénarios synthétiques FortiGate Central NAT

Exécuter `python -B -m unittest -v test_fgt_pipeline test_vdom test_api_fortigate` depuis la racine. Les données utilisées sont fictives. Ces vérifications portent sur le modèle de ClairFlux, sans qualifier une version FortiOS.

Pour IPv4 et IPv6, le jeu comprend une publication de destination avec changement de port, une route vers la destination traduite, une règle de filtrage et une traduction source. Le test vérifie l’ordre DNAT, route, filtrage, SNAT lorsque le flux est autorisé. En cas de refus explicite ou implicite, le moteur s’arrête au filtrage et n’applique pas le SNAT. Le relevé conserve la destination traduite pour expliquer la décision. Le statut `denied` indique que le paquet n’est pas livré.

Une route manquante arrête l’analyse avant la règle. Des traductions de destination concurrentes renvoient `ambiguous_nat`, sans sélectionner arbitrairement une traduction. Le collecteur API est également testé avec une politique valide suivie d’une politique non représentable. Il rejette la collecte entière plutôt que de retourner une liste partielle.

La comparaison des décisions et des numéros de règles avec un FortiGate réel, la vérification des valeurs par défaut omises dans les sorties SSH, les règles centrales de l’appareil et les liaisons inter-VDOM restent à qualifier selon la [feuille de route](../ROADMAP.md).
