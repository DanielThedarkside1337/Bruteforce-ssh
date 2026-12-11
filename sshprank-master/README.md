<div align="center">

# sshprank

**Fast SSH mass-scanner, banner grabber, password-auth checker & honeypot classifier — Python original + C recode, wired straight into masscan output.**

Batch-scan SSH servers, grab their banners, tell whether they'll accept
password auth, and flag which IPs look like honeypots — in one pipeline:
`masscan → sshprank`.

[![Build](https://img.shields.io/github/actions/workflow/status/rehan/sshprank/build.yml?branch=main&label=build)](.github/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.x-blue.svg)](sshprank.py)
[![C](https://img.shields.io/badge/C-C11%20%7C%20libssh2-lightgrey.svg)](sshprank.c)

```text
              __                           __
   __________/ /_  ____  _________ _____  / /__
  / ___/ ___/ __ \/ __ \/ ___/ __ `/ __ \/ //_/
 (__  |__  ) / / / /_/ / /  / /_/ / / / / ,<
/____/____/_/ /_/ .___/_/   \__,_/_/ /_/_/|_|
               /_/
      --== [ by nullsecurity.net ] ==--
```

</div>

> **Scope note.** This repo contains two programs that share one pipeline:
> the original Python `sshprank.py` (all modes, by noptrix) and a **C recode**
> (`sshprank.c`, by Daniel) covering the banner (`-b`), password-auth (`-p`)
> and honeypot-classify (`--classify`) modes, plus a `-m` wrapper that runs
> masscan for you. The C version never tests real credentials — its auth
> probe uses a throwaway username and a random password just to learn
> whether a server *offers* password auth. Credential testing lives only
> in the Python original; use it only on systems you own or are authorized
> to test.

---

## Table of contents

- [Features](#features)
- [Pipeline](#pipeline)
- [Quick start (Codespaces / Linux)](#quick-start-codespaces-linux)
- [Install](#install)
- [Usage — C version](#usage-c-version-sshprankc)
- [Usage — Python original](#usage-python-original-sshprankpy)
- [Honeypot classifier](#honeypot-classifier---classify)
- [Input formats](#input-formats)
- [Examples](#examples)
- [Project layout](#project-layout)
- [Wordlists](#wordlists)
- [Known limits](#known-limits)
- [License & credits](#license-credits)
- [Disclaimer](#disclaimer)

## Features

| | `sshprank.py` (Python, original) | `sshprank.c` (C recode) |
|---|---|---|
| Mass-scan with masscan, then crack | ✅ `-m` | — (see `-m` wrapper below) |
| Scan + check in **one command** | ✅ `-m` | ✅ `-m '<masscan args>' -b/-p/--classify` |
| Shodan search → crack | ✅ `-s` | — |
| Banner grab | ✅ `-b` | ✅ `-b` (raw TCP, multi-threaded) |
| Password-auth check | ✅ `-p` | ✅ `-p` (libssh2 handshake + dummy probe) |
| **Honeypot / clean-VPS classifier** | — | ✅ `--classify` per-IP verdict |
| Credential brute-force (user/pass/combo lists) | ✅ `-h -U -P -c` | — *(by design)* |
| Random-IP scan / random brute | ✅ `-r`, `-Z` | — |
| Remote command exec on login | ✅ `-C` | — |
| CIDR / IP-range targets | ✅ | via masscan output / plain list |
| Session save & resume | ✅ `-w` | — |
| Spoof SSH client version | ✅ `-i` | ✅ `--version-string` |
| Parse masscan `-oL/-oG/-oX/-oJ` directly | via `sshds.txt` | ✅ auto-detect, deduped |

## Pipeline

```text
  masscan ──► results.txt/.xml/.json/.gnmap ──► sshprank (C) ──► sshds.txt
     │               │                              │
     │               │                              ├─ -b          banner grab
     │               │                              ├─ -p          password-auth?
     │               │                              └─ --classify  CLEAN / HONEYPOT_SUSPECT / UNKNOWN per IP
     │               │
     │               └─ (-m wrapper runs masscan for you, forces -oL)
     │
     └──► sshprank.py -h sshds.txt -U ... -P ...   (credential check, Python only)
```

## Quick start (Codespaces / Linux)

```sh
sudo apt-get update && sudo apt-get install -y gcc libssh2-1-dev libssl-dev masscan
sh build.sh            # or: make
./sshprank -V

# one command: scan + banners
sudo ./sshprank -m '10.0.0.0/24 -p22 --rate 1000' -b > sshds.txt

# scan + honeypot classification
sudo ./sshprank -m '10.0.0.0/24 -p22' --classify
```

> The file you run on Linux is `./sshprank` (no extension). `sshprank.exe`
> is the Windows build — Linux cannot execute it.

## Install

### C version — Linux / Codespaces

```sh
sudo apt-get update && sudo apt-get install -y gcc libssh2-1-dev libssl-dev masscan
sh build.sh        # delegates to: make  →  ./sshprank
make check         # smoke test (-V + -H)
```

Manual:

```sh
gcc -O2 -Wall -Wextra -o sshprank sshprank.c -lssh2 -lssl -lcrypto -lpthread
```

### C version — Windows (MSYS2 mingw64 + WinLibs gcc)

```bat
make win           :: -> sshprank.exe  (libwinpthread statis, libssh2 tetap DLL)
make win-check
```

### Python original

```sh
python3 -m pip install paramiko python-masscan shodan
# or, on this host's venv (which has no pip):
uv run --with paramiko --with shodan --with python-masscan python sshprank.py -H
```

`masscan` binary is only needed for `-m` mode (both versions).

## Usage — C version (`sshprank.c`)

```text
sshprank (-b | -p) -i <masscan-output> [opts]
sshprank -i <masscan-output>            (banner + pwauth)
sshprank -m '<masscan args>' [-b|-p] [opts]   (scan, then check)
sshprank --classify -i <file> [opts]          (CLEAN/HONEYPOT per IP)

mode options
  -m <args>             run masscan with <args>, then banner/pwauth-check
                        its -oL results (Linux/Codespaces; see below)
  -b                    grab SSH banner
  -p                    check sshd(s) for password auth support
  --classify            probe + print CLEAN/HONEYPOT_SUSPECT/UNKNOWN per IP
                        (do not combine with -b/-p)
  --classify-out <file> write classifications to file (implies --classify)
  -i <file>             input: masscan output (-oL/-oG/-oX/-oJ) or
                        sshprank host:port list (auto-detected)
  --masscan-bin <path>  masscan binary for -m (default: masscan in PATH)
  --list-only           parse + print deduped targets, make no connections

filter options
  --port <n>[,<n>...]   only keep these ports (default: all from file)

thread/timeout options
  -T <num>              threads (default: 70)
  -t <sec>              connect + auth timeout (default: 5)
  -r <sec>              banner read timeout (default: 3)
  --version-string <str> spoof SSH client version, e.g. SSH-2.0-OpenSSH_8.9p1

misc options
  -H, --help            print help
  -V, --version         print version
```

### C examples

```sh
# scan everything in one command (Linux/Codespaces; needs raw socket → sudo)
sudo ./sshprank -m '10.0.0.0/24 -p22 --rate 1000' -b > sshds.txt
./sshprank -m '10.0.0.0/24 -p22'            # banner + pwauth
./sshprank -m '10.0.0.0/24 -p22' --masscan-bin ./bin/masscan

# manual two-step (any platform)
masscan 10.0.0.0/24 -p22 -oL results.txt
./sshprank -b -i results.txt > sshds.txt
./sshprank -p -i results.txt -T 100

# classify: which IPs look like clean VPS vs honeypot?
./sshprank --classify -i results.txt
./sshprank --classify-out bersih.txt -i results.txt

# parse only, no connections
./sshprank --list-only -i results.json
./sshprank --list-only -i results.txt --port 22,2222
```

Output formats (C): banner `<host>:<port>:<banner>`, pwauth
`<host>:<port>:pwauth=yes|no (<methods>)`, classify one line per IP (see
below). Results go to stdout; status messages to stderr, so `> sshds.txt`
stays clean.

## Usage — Python original (`sshprank.py`)

```text
sshprank <mode> [opts] | <misc>

mode options
  -h <hosts[:ports]>    single host, CIDR, IP range or host list file to crack
                        (default port: 22)
  -m <opts> [-r <num>]  pass masscan opts, portscan, then crack found sshd(s);
                        saved to 'sshds.txt'. Always-on: '-sS -oX - --open'
  -s <str;page;lim>     search SSH servers via Shodan, then crack
  -b <hosts[:ports]>    grab sshd banner
  -p <hosts[:ports]>    check sshd(s) for password auth support

credential options   -U <user|file> (default: root) · -P <pass|file> (default: root)
                     -c <file> (user:pass combos)
brute options        -e exclude host after first login · -E exit after first login
                     -z shuffle targets · -Z <num> random brute (0 = infinite)
exec options         -C <cmd|file> run on login · -N silence command output
thread options       -x 50 hosts · -S 20 services · -X 5 logins · -B 70 banners
timeout options      -T <sec> auth/connect (5) · -R <sec> banner read (3)
output options       -o <file> found logins (default: owned.txt) · -v verbose
misc options         -i spoof client version · -w session file ·
                     -H help · -V version
```

### Python examples

```sh
# crack a list with admin + password list, 20 host threads
python3 sshprank.py -h sshds.txt -U admin -P /tmp/passlist.txt -x 20

# scan then crack with root:admin
sudo python3 sshprank.py -m '-p22,2022 --rate 5000 --source-ip 192.168.13.37 \
  --range 192.168.13.1/24' -P admin

# 1k random IPv4 → scan tcp/22 → crack root:root
sudo python3 sshprank.py -m '-p22 --rate=1000' -r 1000 -v

# 50 SSH servers via Shodan → crack root:root
python3 sshprank.py -s 'SSH;1;50'

# banners / pwauth (same as C version, host-list input)
python3 sshprank.py -b hosts.txt > sshds2.txt
python3 sshprank.py -p sshds.txt -v

# shuffle, random brute, version spoof, resumable session
python3 sshprank.py -h sshds.txt -z -U root -P /tmp/passes.txt
python3 sshprank.py -h sshds.txt -U /tmp/users.txt -P /tmp/passes.txt -Z 500
python3 sshprank.py -h sshds.txt -i 'SSH-2.0-OpenSSH_8.9p1'
python3 sshprank.py -h sshds.txt -U /tmp/users.txt -P /tmp/passes.txt -w sess.json
```

## Honeypot classifier (`--classify`)

One probe per target collects: sanitized banner, handshake result, hostkey
SHA256 fingerprint, whether the server answered an auth attempt, auth
methods, and connect→banner / connect→handshake latency. Verdicts are
per **IP** (all its ports scored together):

| Verdict | Meaning |
|---|---|
| `CLEAN` | Consistent banner + handshake + auth + hostkey, no honeypot points |
| `HONEYPOT_SUSPECT` | ≥4 honeypot points and honeypot score beats clean score |
| `UNKNOWN` | Nothing answered, or scores tie |

Honeypot signals → points: banner speaks SSH but handshake fails (+3) ·
same hostkey on ≥2 other IPs (+3) · odd/non-OpenSSH banner (+2) · ≥4 SSH
ports on one IP (+2) · same banner on ≥3 other IPs (+2) · mixed handshake
results / identical banner on all ports / instant banner or handshake to a
non-loopback host (+1 each). Clean signals: plausible banner, handshake ok,
auth answered, hostkey present (+1 each).

```text
CLEAN 127.0.0.1 ports=22221 [22221:b=SSH-2.0-paramiko_5.1.0 hs=ok pw=yes hk=SHA256 0/78ms],22222 [22222:b=... hs=ok pw=no hk=SHA256 0/78ms] reasons=...
HONEYPOT_SUSPECT 203.0.113.7 ports=22,2222,2022,2200 [22:b=SSH-2.0-OpenSSH_7.4 hs=- pw=? hk=- 16/407ms],... reasons=port 22: banner SSH but handshake failed; ...
```

> Heuristic, not proof: a honeypot running real OpenSSH in a container will
> pass as `CLEAN`, and a real sshd with an odd banner can trip `SUSPECT`.
> Always read the `reasons=` field, not just the label. Latency signals are
> ignored for loopback. Same-IP ports are judged as one entity — a clean
> port next to a honeypot port inherits the IP's verdict (per-port detail
> is printed in the same line).

## Input formats

Auto-detected per line by the C version (Python `-m`/`-s` produce `sshds.txt`):

| Source | Example |
|---|---|
| masscan `-oL` | `open tcp 22 1.2.3.4 1390380064` |
| masscan `-oL` banner | `banner tcp 22 1.2.3.4 1390380064 ssh SSH-2.0-...` |
| masscan `-oG` status | `Timestamp: ... Host: 1.2.3.4 () Ports: 22/open/tcp///ssh//` |
| masscan `-oG` banner | `Host: 1.2.3.4 () Port: 22 Service: ssh Banner: SSH-2.0-...` |
| masscan `-oX` | `<host ...><address addr="1.2.3.4"/><ports><port protocol="tcp" portid="22"><state state="open"/>` |
| masscan `-oJ` | `{ "ip": "1.2.3.4", "ports": [ {"port": 22, "proto": "tcp", "status": "open"} ] }` |
| plain (`sshds.txt`) | `1.2.3.4:22[:banner]` · `1.2.3.4:22,2222` · `1.2.3.4` (port 22) |

Only TCP + `open` records are kept; duplicates are removed.

## Examples

```sh
# Full pipeline in Codespaces (C): scan → classify → keep the clean ones
sudo ./sshprank -m '10.0.0.0/24 -p22 --rate 1000' --classify-out hasil.txt
grep '^CLEAN' hasil.txt

# From an existing scan on any OS
masscan 10.0.0.0/24 -p22 -oX results.xml
./sshprank -p -i results.xml -T 100
./sshprank --classify -i results.xml

# Feed C banners into the Python cracker (your own lab only)
./sshprank -b -i results.txt > sshds.txt
python3 sshprank.py -h sshds.txt -U admin -P lists/pws.list -x 20
```

## Project layout

```text
.
├── sshprank.py            # Python original (all modes incl. crack) — noptrix
├── sshprank.c             # C recode: -b / -p / --classify / -m wrapper — Daniel
├── build.sh               # one-command Linux/Codespaces build (make)
├── Makefile               # all/check/clean (Linux) · win/win-check/win-clean
├── README.md              # this file
├── README-C.md            # C-version deep dive (build notes, behavior, quirks)
├── LICENSE                # MIT (noptrix + Daniel) — copy in docs/ too
├── lists/                 # wordlists for the Python version
│   ├── user.list          #   72 usernames
│   ├── pws.list           #   1,320 passwords (first line empty — unused, see README-C)
│   └── combo.list         #   88 user:password pairs
├── docs/
│   ├── TODO               # changelog 0.0.1 → 1.7.0
│   └── requirements.txt   # paramiko · python-masscan · shodan
└── .github/workflows/
    └── build.yml          # CI smoke-check on push
```

## Wordlists

Default creds when no list is given: `root:root`. Point `-U`/`-P`/`-c` at
files to use the bundled lists under `lists/` (Python version only).

## Known limits

- **C `-p`/`--classify` vs sshd OpenSSH asli belum teruji end-to-end** di
  host pengembang (MSYS2 `sshd` tidak bisa accept koneksi lokal); yang
  terverifikasi adalah paramiko sungguhan + listener banner palsu. KEX
  klasik dipaksa agar libssh2 1.11.1 tidak mati lawan server modern.
- Mode `-m` (C) is Linux-only and untested on a Linux box in the dev
  session — first-run check: `sudo ./sshprank -m '127.0.0.1 -p22' --list-only`.
  Needs raw-socket permission (`sudo`/capabilities); Codespaces may throttle
  internet scans.
- masscan `ndjson`/`redis`/`binary` outputs are not parsed.
- Windows `sshprank.exe` needs `libssh2-1.dll` (MSYS2) on PATH; winpthread
  is linked statically.
- Python mode `-m`/`-s` writes `sshds.txt` as `host:port:banner`, which
  `crack_multi()` misparses (banner becomes part of the port string) —
  banner-grab the results with `-b` first if you hit that. Hardcoded Shodan
  API key in `sshprank.py` — treat as compromised, supply your own.

Details, build quirks, and the full verification history: [README-C.md](README-C.md).

## License & credits

MIT — see [LICENSE](LICENSE).

- © 2012–2025 **noptrix** ([nullsecurity.net](https://www.nullsecurity.net)) — original `sshprank.py`, `docs/TODO`, wordlists. Packaged for BlackArch Linux.
- © 2026 **Daniel** — C recode (`sshprank.c`), Makefile/build packaging, `--classify`, and this README.

## Disclaimer

For authorized security research and lab use only. The hacking-related
material in this project is provided for education and for testing systems
you own or are explicitly permitted to test. The authors are not responsible
for any damages caused by misuse; you are responsible for your own actions.
Masscan-style scanning and credential testing against third-party systems
without permission may be illegal and may violate provider terms of service
(including GitHub Codespaces acceptable-use limits).
