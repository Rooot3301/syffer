# Syffer

Outil de reconnaissance réseau en ligne de commande : capture de paquets, scan ARP, scan de ports avec nmap et géolocalisation IP, le tout depuis un menu interactif.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## Fonctionnalités

| Option | Description | Requiert |
|---|---|---|
| Capture de paquets | Filtre BPF optionnel, sauvegarde en `.pcap` | Npcap / root |
| Scan du réseau (ARP) | IP, MAC et fabricant des machines d'un CIDR | Npcap / root |
| Scan avancé (nmap) | Ports, services, versions, OS, scripts NSE | nmap |
| Informations réseau | Hostname, IP locale, passerelle, interfaces | — |
| Adresse IP locale | IP utilisée pour sortir sur le réseau | — |
| Géolocaliser une IP | Pays, ville, coordonnées, FAI via ip-api.com | Internet |
| Détails d'un paquet | Décodage complet d'un paquet capturé dans la session | Une capture |
| Paramètres | Active les logs verbeux | — |

Les résultats s'exportent en `txt`, `json` ou `csv` dans le dossier `extract/`, créé là où la commande est lancée.

## Installation

Il faut Python 3.10 ou plus récent. Selon les options utilisées :

- **Windows** : [Npcap](https://npcap.com/) pour la capture et le scan ARP.
- **Linux / macOS** : les droits root pour la capture, le scan ARP et la détection d'OS.
- [nmap](https://nmap.org/download.html) pour le scan avancé.

Avec [pipx](https://pipx.pypa.io/) :

```bash
pipx install git+https://github.com/Rooot3301/syffer.git
```

Ou depuis les sources :

```bash
git clone https://github.com/Rooot3301/syffer.git
cd syffer
python -m venv .venv
source .venv/bin/activate    # Windows : .venv\Scripts\Activate.ps1
pip install -e .
```

## Utilisation

```bash
syffer
```

Flèches pour naviguer, `Entrée` pour valider, `Ctrl+C` pour interrompre.

Pour essayer le scan nmap sur une cible autorisée, utilisez `scanme.nmap.org` avec le profil Quick.

### Profils nmap

| Profil | Options | Usage |
|---|---|---|
| Quick | `-T4 -F` | 100 ports les plus courants |
| Full TCP | `-T4 -p-` | Les 65535 ports TCP |
| Service + version | `-T4 -sV` | Services et versions |
| OS detection | `-T4 -O -Pn` | Système distant (admin requis) |
| Aggressive | `-T4 -A` | Versions, OS, scripts et traceroute |
| Custom | `-T4` + choix | Ports et options à cocher |

Un scan est interrompu au bout de 5 minutes. Le XML brut de nmap est conservé dans `extract/`.

## Développement

```bash
pip install -e ".[dev]"
pytest
ruff check .
```

Les tests n'ont besoin ni du réseau, ni de nmap, ni de droits admin.

```
syffer/
├── cli/       Menu, saisies et affichage
├── core/      Capture, scans, géolocalisation (aucune interaction utilisateur)
├── reports/   Export txt / json / csv
└── utils/     Validation, chemins, logs
```

## Usage éthique

N'utilisez Syffer que sur vos propres réseaux ou sur des cibles pour lesquelles vous avez une autorisation écrite. Scanner un système sans autorisation est illégal dans la plupart des pays.

## Licence

[MIT](LICENSE) — [ROOT3301](https://github.com/Rooot3301)
