# Syffer

[![Tests](https://github.com/Rooot3301/syffer/actions/workflows/tests.yml/badge.svg)](https://github.com/Rooot3301/syffer/actions/workflows/tests.yml)

Syffer est un outil de reconnaissance réseau en ligne de commande. Il trouve les machines d'un réseau, identifie leurs services avec nmap, et montre ce qui a changé depuis le scan précédent.

Il s'utilise avec un menu interactif ou avec des commandes directes, faciles à intégrer dans un script.

![Scan d'une machine de démonstration, puis comparaison de deux scans](docs/images/terminal.png)

*Machine de démonstration locale, avec des services volontairement anciens.*

## Fonctionnalités

- **Découverte du réseau** : adresse IP, adresse MAC et fabricant de chaque machine (ARP).
- **Scan de ports** : services, versions, système d'exploitation et scripts NSE, avec nmap.
- **Comparaison de scans** : machines apparues ou disparues, ports ouverts ou fermés, versions modifiées.
- **Recherche de CVE** : failles connues des versions détectées, d'après la base du NVD.
- **Capture de paquets** : choix de l'interface, filtres BPF, fichier `.pcap` lisible par Wireshark.
- **Géolocalisation** d'une adresse IP publique.
- **Rapports** en `html`, `json`, `csv` ou `txt`.

## Installation

Syffer demande Python 3.10 ou plus récent.

```bash
pipx install git+https://github.com/Rooot3301/syffer.git
```

Certaines fonctions ont besoin d'un outil en plus :

| Fonction | Windows | Linux et macOS |
|---|---|---|
| Scan ARP, capture | [Npcap](https://npcap.com/) | droits root |
| Scan de ports | [nmap](https://nmap.org/download.html) | [nmap](https://nmap.org/download.html) |
| Détection du système | nmap et droits administrateur | nmap et droits root |

## Utilisation

Sans argument, Syffer ouvre le menu :

```bash
syffer
```

Les mêmes actions existent en commandes directes :

```bash
# Lister les machines du réseau
syffer scan 192.168.1.0/24

# Identifier les services d'une machine et chercher les CVE connues
syffer nmap 192.168.1.10 --profile service --cve

# Scanner des ports précis et écrire un rapport HTML
syffer nmap 192.168.1.10 -p 22,80,443 -o rapport.html

# Comparer deux scans
syffer diff avant.json apres.json

# Capturer 50 paquets HTTPS
syffer capture -n 50 -i eth0 -f "tcp port 443"
```

`syffer info` affiche la configuration réseau de la machine et `syffer geo` localise une IP. L'aide de chaque commande est disponible avec `syffer <commande> --help`.

### Profils de scan

| Profil | Contenu | Durée maximale |
|---|---|---|
| `quick` | 100 ports les plus courants | 5 min |
| `service` | services et versions | 15 min |
| `os` | système d'exploitation | 15 min |
| `aggressive` | versions, système, scripts et traceroute | 30 min |
| `full` | les 65535 ports TCP | 1 h |

Si la cible bloque le ping, ajoutez `--no-ping`.

### Rapports et scripts

`-o` écrit un rapport au format de l'extension choisie. `--json` et `--csv` envoient le résultat sur la sortie standard, sans autre message :

```bash
syffer scan 192.168.1.0/24 --json | jq -r '.hosts[].ip'
```

Le rapport HTML tient dans un seul fichier, sans script ni ressource externe.

![Rapport HTML](docs/images/rapport.png)

Chaque scan est aussi gardé dans un dossier `extract/`, créé à l'endroit où Syffer est lancé. C'est là que le menu trouve les scans à comparer.

## À savoir

- **Les CVE sont des pistes, pas des preuves.** Elles sont déduites du numéro de version. Les distributions corrigent souvent une faille sans changer ce numéro, et une recherche vide ne garantit pas l'absence de faille.
- **Données envoyées à l'extérieur.** `--cve` transmet au NVD le nom et la version des logiciels détectés, jamais l'adresse de la cible. `geo` transmet l'IP demandée à ip-api.com, sans chiffrement. Les autres fonctions ne contactent aucun service en ligne.
- **Limite du NVD.** Sans clé, Syffer attend 6 secondes entre deux recherches. Une [clé gratuite](https://nvd.nist.gov/developers/request-an-api-key) dans la variable `NVD_API_KEY` réduit cette attente.

## Développement

```bash
git clone https://github.com/Rooot3301/syffer.git
cd syffer
python -m venv .venv
source .venv/bin/activate    # Windows : .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
ruff check .
```

Les tests n'ont besoin ni du réseau, ni de nmap, ni de droits particuliers. L'historique des versions est dans le [changelog](CHANGELOG.md).

## Cadre légal

N'utilisez Syffer que sur vos propres réseaux, ou avec une autorisation écrite. Scanner un système sans autorisation est illégal dans la plupart des pays.

## Licence

[MIT](LICENSE), par [Rooot3301](https://github.com/Rooot3301).
