# MongoPi

MongoDB no-auth exposure checker for authorized pentest labs. Needs
`pymongo`; `pyfiglet` and `PySocks` are optional (banner and `--proxy`
fallback without them).

> **Authorized use only, pentest labs.** No internet-wide scan or
> auto-discovery mode: only the hosts you list via `--targets`/
> `--targets-file` are ever contacted, and `--authorized` must be passed
> explicitly to confirm authorization before any connection.

![Demo: scan of two closed local ports, then --dump with nothing exposed](docs/demo.gif)

## What it does

Checks a list of explicitly provided targets for a MongoDB instance
answering without authentication, and reports exposed databases/
collections with an approximate document count — evidence to attach to a
pentest report.

- No automatic/internet scan mode: only the hosts you list.
- `--authorized` is **required** to connect — a deliberate speed bump, not
  just a warning.
- Downloading is never automatic: it needs `--dump` explicitly, and even
  then only against targets already confirmed **without** authentication
  (never through one that requires it). On a terminal, `--dump` opens a
  numbered picker (`db.collection` list, toggle by number, `a`=all,
  `n`=none, `s`=confirm, `x`=skip this target) to choose exactly what to
  pull; `--dump-all` skips the picker and dumps everything, useful for
  scripted/batch runs. The sample is bounded by `--dump-limit`
  (docs/collection) and `--dump-max-bytes` (total across all targets), and
  never writes outside `--dump-dir`.
- `--proxy` routes all traffic through **one** configured proxy (SOCKS5/
  SOCKS4/HTTP — e.g. an engagement jump host or VPN gateway), no list, no
  rotation: not an origin-hiding tool.
- Everything printed that comes from the remote server (version string,
  database/collection names, error text) is stripped of control
  characters, so a hostile/compromised target cannot inject terminal
  escape sequences.

## Requirements

```
pymongo>=4.6
pyfiglet>=1.0
PySocks>=1.7
```

## Usage

```sh
pip install -r requirements.txt

# Scan a comma-separated list of targets
python3 mongopi.py --targets 10.0.0.5,10.0.0.6:27018 --authorized

# Scan from a file, write the full report as JSON
python3 mongopi.py --targets-file targets.txt --authorized --json-report report.json

# Through a single proxy (jump host/VPN gateway)
python3 mongopi.py --targets mongo.lab.local --authorized --proxy socks5://127.0.0.1:1080

# Scan then dump a bounded sample from exposed (no-auth) targets, with the interactive picker
python3 mongopi.py --targets 10.0.0.5 --authorized --dump

# Same, but non-interactive: dump everything into a given folder
python3 mongopi.py --targets-file targets.txt --authorized --dump --dump-all --dump-dir ./loot
```

## Options

```
options:
  -h, --help            show this help message and exit
  --targets TARGETS     Comma-separated host[:port] list
  --targets-file TARGETS_FILE
                        File with one host[:port] per line
  --port PORT           Default port (default 27017)
  --timeout-ms TIMEOUT_MS
                        Connection timeout in ms
  --retries RETRIES     Extra connection attempts before marking unreachable
  --workers WORKERS     Concurrent connections
  --include-system-dbs  Also enumerate admin/local/config
  --json-report JSON_REPORT
                        Write full JSON results to this path
  --tls                 Connect using TLS (try this if you get 'No servers
                        found yet')
  --tls-insecure        With --tls: skip certificate validation (lab self-
                        signed certs)
  --proxy PROXY         Route through ONE proxy (jump host/VPN gateway):
                        socks5://[user:pass@]host:port, socks4://host:port, or
                        http://host:port. Not a list - single proxy only.
  --authorized          Required: confirms you have explicit authorization to
                        test every listed target
  --dump                Write a bounded sample of documents from exposed (no-
                        auth) targets to --dump-dir (opens an interactive
                        collection picker on a terminal; see --dump-all)
  --dump-all            With --dump: skip the interactive collection picker
                        and dump every collection of every exposed target
  --dump-dir DUMP_DIR   Directory to write dumps into (default: mongopi-
                        dump-<UTC timestamp>)
  --dump-limit DUMP_LIMIT
                        Max documents per collection to dump (default 20)
  --dump-max-bytes DUMP_MAX_BYTES
                        Total byte cap across all dumped files, shared across
                        targets (default 10,000,000)
```

## Notes

- `--tls-insecure` (with `--tls`) skips certificate validation. Only use it
  against your own lab hosts with a self-signed certificate.
- `buildInfo` (used to read the version string) does not require auth on
  most MongoDB builds, so a version can show up even behind authentication.

## License

All rights reserved. © 2026 London088. Source is published for review and
transparency; no license to use, copy, modify or redistribute is granted.
