# Changelog

## 0.5.0 - 2026-12-31

### Ajouts
- Commandes directes : `scan`, `nmap`, `capture`, `info`, `geo` et `diff`,
  avec sortie `--json`, `--csv` ou rapport `-o`.
- Comparaison de deux scans ARP ou nmap. Seuls les ports couverts par les
  deux scans sont comparés.
- Recherche des CVE connues pour les versions détectées (NVD).
- Rapport HTML autonome.
- Scan nmap d'une machine choisie dans le résultat d'un scan ARP.
- Barre de progression pendant les scans nmap.
- Choix de l'interface et durée maximale pour la capture.
- Tests automatiques sous Linux et Windows.

### Corrections
- Le délai dépend du profil : le scan des 65535 ports n'est plus coupé
  au bout de 5 minutes.
- Les cibles IPv6 sont scannées avec l'option `-6`.
- Une cible qui ne répond pas au ping peut être rescannée sans cette étape.
- Le csv contient les scripts liés à la machine et les machines sans port.
- Un nom introuvable donne une erreur au lieu d'un résultat vide.

### Changements
- Les textes de l'interface ont leurs accents.
- L'option « Adresse IP locale » du menu est retirée : l'information est
  dans « Informations réseau de la machine ».
- Les messages passent sur la sortie d'erreur.

## 0.4.0 - 2026-12-31

### Corrections
- Le premier paquet d'une capture (index 0) est de nouveau consultable.
- Une bannière ou un nom contenant des crochets ne fait plus échouer
  l'affichage, et les séquences de contrôle du terminal sont retirées.
- Les résultats des scripts NSE rattachés à un port sont affichés et
  exportés (nouvelle colonne `scripts` en csv).
- La passerelle par défaut est détectée.
- Le scan ARP n'affiche plus la MAC à la place d'un fabricant inconnu.
- Les opérateurs `&` et `|` sont acceptés dans les filtres BPF, et un
  filtre refusé par libpcap donne un message clair.
- Un nom d'hôte très long ne fait plus perdre le résultat d'un scan nmap.

### Interne
- Code dédupliqué, README raccourci, `ruff` ajouté aux outils de dev.

## 0.3.0 - 2026-09-24

### Ajouts
- Nouvelle option de menu "Scan avancé (nmap)" avec 5 profils
  prédéfinis (Quick, Full TCP, Service+Version, OS Detection,
  Aggressive) + mode Custom (checkbox de flags + ports validés).
- Wrapper `NmapTool` (sous-classe d'`ExternalTool`) : construction
  100% liste de la ligne de commande, whitelist de flags,
  assertion défensive sur la cible.
- Parser XML nmap (`syffer.core.nmap_parser.parse_xml`) via
  `xml.etree.ElementTree` (stdlib, aucune nouvelle dépendance).
- Banner grabbing TCP passif (`syffer.core.banner_grab.grab_banner`)
  en complément de nmap, activable par confirm.
- Orchestrateur `syffer.core.port_scan.port_scan` : validation
  target/ports, sauvegarde du XML brut sous `extract/nmap-*.xml`,
  enrichissement banner sur les ports "open" uniquement.
- Extensions `validate_hostname`, `validate_target`, `validate_ports`.
- Export `NmapScan` en txt / json / csv (csv aplati, une ligne par
  port).
- Fixture XML nmap embarquée dans `tests/fixtures/` (aucun nmap réel
  invoqué en CI).

### Prérequis ajoutés
- nmap ≥ 7.90 sur le PATH pour l'option "Scan avancé (nmap)".
  L'outil refuse proprement (message + retour menu) si absent, sans
  jamais crasher.

### Sécurité
- Aucun flag nmap n'est saisissable en champ libre : le mode Custom
  passe par des checkbox pour `-sV -sC -O -Pn` uniquement, et par
  `validate_ports` pour la spec de ports.
- La cible est validée en amont (`validate_target`), et une
  assertion défensive dans `NmapTool.run_scan` refuse toute cible
  contenant un caractère hors `[A-Za-z0-9.:/-]`.

## 0.2.0 - 2026-09-24

### Breaking changes
- Le script `Syffer.py` racine est supprimé, remplacé par le package
  `syffer/` et l'entry point console `syffer`.
- L'installation se fait désormais via `pip install -e .` (ou `pipx
  install .`). L'ancien `pip install -r requirements.txt` reste
  compatible pour les dépendances runtime.
- La dépendance `netifaces` est retirée (cassée sur Python 3.12), remplacée
  par `psutil`.
- La dépendance `colorama` est retirée, remplacée par `rich`.

### Ajouts
- Menu interactif propre avec navigation fléchée (`questionary` +
  `rich`) qui boucle jusqu'à "Quitter".
- Filtres BPF pour la capture de paquets.
- Export unifié en txt / json / csv pour tous les types de résultats.
- Logging structuré avec mode verbeux activable via l'option
  "Paramètres" du menu.
- Wrapper `ExternalTool` pour les outils externes.
- Suite de tests `pytest` couvrant validation, exporter, formatters,
  handlers du menu (mocks scapy/psutil/requests, aucun droit admin
  requis).

### Corrections
- L'option "Scan du réseau" ne plante plus (ancien
  `TypeError` sur `generate_report`).
- L'option "Détails d'un paquet" est enfin fonctionnelle : les
  paquets capturés persistent tant que le menu tourne.
- Les noms de rapport sont sanitisés (`safe_filename`) et le chemin
  d'écriture est vérifié pour rester sous `extract/` (contre path
  traversal).
- Les CIDR et les IP sont validés avant les appels réseau.
- Les filtres BPF sont validés (rejette les caractères shell
  dangereux) avant d'être passés à scapy.

### Retrait
- Fichier racine `Syffer.py`.
- Dépendances `netifaces`, `colorama`.
