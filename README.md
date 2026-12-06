# MongoPi — vérificateur d'exposition MongoDB sans authentification

Vérifie, sur une liste de cibles que vous fournissez explicitement, si une instance MongoDB répond sans authentification et, si oui, remonte les bases/collections exposées et une estimation du nombre de documents — comme preuve à joindre à un rapport de pentest. Peut aussi, sur demande explicite (`--dump`), écrire un échantillon borné des documents d'une cible déjà confirmée exposée, après sélection des collections via un petit sélecteur interactif.
*Checks a list of explicitly provided targets for MongoDB instances answering without authentication, and reports exposed databases/collections with an approximate document count. Can also, on explicit request (`--dump`), write a bounded sample of documents from an already-confirmed exposed target, after picking the collections through a small interactive selector.*

> **Usage autorisé uniquement, labs de pentest.** Pas de scan internet ni de découverte automatique : seules les cibles listées via `--targets`/`--targets-file` sont jamais contactées, et `--authorized` doit être passé explicitement pour confirmer l'autorisation avant toute connexion.

## Portée, par construction
- Aucun mode de scan automatique/internet : uniquement les hôtes que vous listez.
- `--authorized` est **obligatoire** pour se connecter — un garde-fou volontaire, pas un simple avertissement.
- Rapporte l'exposition (authentification requise ou non, noms de bases/collections, nombre approximatif de documents).
- Le téléchargement n'est jamais automatique : il faut passer `--dump` explicitement, et même alors uniquement sur des cibles déjà confirmées **sans** authentification (jamais via une cible qui en exige une). Sur un terminal, `--dump` ouvre un sélecteur numéroté (liste des `base.collection`, bascule par numéro, `a`=tout, `n`=aucun, `s`=valider, `x`=ignorer cette cible) pour choisir précisément quoi récupérer ; `--dump-all` passe ce sélecteur et récupère tout, utile en mode scripté/batch. L'échantillon est borné par `--dump-limit` (documents/collection) et `--dump-max-bytes` (total toutes cibles), et n'écrit jamais ailleurs que sous `--dump-dir`.
- `--proxy` route tout le trafic vers **un seul** proxy configuré (SOCKS5/SOCKS4/HTTP — ex. un jump host ou une passerelle VPN de la mission), sans liste ni rotation : ce n'est pas un outil de dissimulation d'origine.

## Usage
```bash
pip install -r requirements.txt
python3 mongopi.py --targets 10.0.0.5,10.0.0.6:27018 --authorized
python3 mongopi.py --targets-file cibles.txt --authorized --json-report rapport.json
python3 mongopi.py --targets mongo.lab.local --authorized --proxy socks5://127.0.0.1:1080
python3 mongopi.py --targets 10.0.0.5 --authorized --dump
python3 mongopi.py --targets-file cibles.txt --authorized --dump --dump-all --dump-dir ./loot
```

## Options
| Option | Rôle |
|---|---|
| `--targets` | Liste `host[:port]` séparée par des virgules |
| `--targets-file` | Fichier avec un `host[:port]` par ligne (`#` pour les commentaires) |
| `--port` | Port par défaut si non précisé (défaut `27017`) |
| `--timeout-ms` | Timeout de connexion en ms (défaut `6000`) |
| `--retries` | Tentatives supplémentaires avant de marquer une cible inaccessible |
| `--workers` | Connexions concurrentes (défaut `5`) |
| `--include-system-dbs` | Inclut aussi `admin`/`local`/`config` dans l'énumération |
| `--tls` | Se connecte en TLS |
| `--tls-insecure` | Avec `--tls` : ignore la validation du certificat (certificats auto-signés de lab) |
| `--proxy` | Route via un unique proxy `socks5://`, `socks4://` ou `http://` |
| `--json-report` | Écrit le rapport complet en JSON à ce chemin |
| `--authorized` | **Obligatoire** : confirme l'autorisation explicite sur chaque cible listée |
| `--dump` | Écrit un échantillon borné des documents des cibles exposées (sans auth) sous `--dump-dir` ; ouvre un sélecteur interactif de collections sur un terminal |
| `--dump-all` | Avec `--dump` : passe le sélecteur, récupère toutes les collections de toutes les cibles exposées |
| `--dump-dir` | Dossier de sortie du dump (défaut : `mongopi-dump-<horodatage UTC>`) |
| `--dump-limit` | Documents max par collection à dumper (défaut `20`) |
| `--dump-max-bytes` | Plafond total d'octets écrits, partagé entre toutes les cibles (défaut `10 000 000`) |

## Dépendances
```
pymongo>=4.6
pyfiglet>=1.0
PySocks>=1.7
```
`pyfiglet` et `PySocks` sont optionnels à l'exécution (bannière et `--proxy` de secours sans eux) mais listés pour une installation sans surprise.
