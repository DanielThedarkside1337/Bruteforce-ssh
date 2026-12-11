# sshprank.c — masscan → SSH banner / password-auth checker (C)

Recode C dari subset mode `sshprank.py` v1.7.0 (`-b` banner grab, `-p`
password-auth check), di-wire langsung ke **output masscan**, plus mode
`-m` yang menjalankan masscan sebagai subprocess lalu otomatis lanjut
ke banner/pwauth — satu perintah untuk seluruh pipeline. Tidak ada
fitur crack/brute-force di versi C ini: tidak ada wordlist, tidak ada
percobaan login dengan kredensial asli.

## Build

### Codespaces / Linux (pakai ini)

```sh
sudo apt-get update && sudo apt-get install -y gcc libssh2-1-dev libssl-dev masscan
sh build.sh        # menghasilkan ./sshprank
```

`build.sh` menjalankan:
`gcc -O2 -Wall -Wextra -o sshprank sshprank.c -lssh2 -lssl -lcrypto -lpthread`

Dependensi paket: `libssh2-1-dev`, `libssl-dev`, `masscan` (hanya untuk
mode `-m`; tanpa `-m` masscan tidak perlu terpasang). Di host Windows
ini semua sudah terpasang via MSYS2 (`C:\msys64\mingw64`).

Windows (MinGW-w64 WinLibs + MSYS2 `mingw-w64-x86_64-libssh2`):

```bat
gcc -O2 -Wall -o sshprank.exe sshprank.c -IC:/msys64/mingw64/include -LC:/msys64/mingw64/lib -lssh2 -lssl -lcrypto -lws2_32 -ladvapi32 "C:/.../libwinpthread.a"
```

Linux:

```sh
gcc -O2 -Wall -o sshprank sshprank.c -lssh2 -lssl -lcrypto -lpthread
```

Dependensi: `libssh2`, `OpenSSL` (libssl/libcrypto), `pthread`, Winsock
+ `advapi32` (Windows, untuk `CryptGenRandom` probe password). Di host
ini libssh2 1.11.1 + OpenSSL 3 headers dari MSYS2 `C:\msys64\mingw64`.

> Path `-I`/`-L` untuk GCC native Windows harus bentuk `C:/...` atau
> `C:\...` — path MSYS `/c/...` tidak dikenali compiler native.

## Pakai

```sh
# 0. satu perintah: scan masscan + banner/cek pwauth (Linux/Codespaces)
sudo ./sshprank -m '10.0.0.0/24 -p22 --rate 1000' -b > sshds.txt
./sshprank -m '10.0.0.0/24 -p22'            # banner + pwauth
./sshprank -m '10.0.0.0/24 -p22' --masscan-bin ./bin/masscan

# 1. manual dua langkah (semua platform)
masscan 10.0.0.0/24 -p22 --banners -oL results.txt
masscan 10.0.0.0/24 -p22 -oX results.xml
masscan 10.0.0.0/24 -p22 -oJ results.json
masscan 10.0.0.0/24 -p22 -oG results.gnmap

# 2. banner grab dari output masscan mana pun (format auto-detect)
./sshprank -b -i results.txt   > sshds.txt
./sshprank -b -i results.xml   > sshds.txt
./sshprank -b -i results.json  > sshds.txt
./sshprank -b -i results.gnmap > sshds.txt

# 3. cek dukungan password-auth
./sshprank -p -i results.xml -T 100

# 4. keduanya sekaligus (default bila -b/-p tidak diberikan)
./sshprank -i results.txt

# 5. parse saja, tanpa koneksi (cek hasil dedup/filter)
./sshprank --list-only -i results.json
./sshprank --list-only -i results.txt --port 22,2222

# 6. klasifikasi per IP: VPS bersih vs honeypot suspect
./sshprank --classify -i results.txt
./sshprank --classify-out bersih.txt -i results.txt
sudo ./sshprank -m '10.0.0.0/24 -p22' --classify
```

Output banner (`-b`) formatnya sama persis dengan sshprank.py:
`<host>:<port>:<banner>` — bisa langsung dipakai sebagai input
`-h` sshprank.py. Output pwauth: `<host>:<port>:pwauth=yes|no (<methods>)`.
Output classify: satu baris per IP —
`CLEAN|HONEYPOT_SUSPECT|UNKNOWN <IP> ports=... [port:b=... hs=ok pw=yes hk=SHA256 62/78ms] reasons=...`

## Format input yang dikenali (auto-detect per baris)

| Format masscan | Contoh baris |
|---|---|
| `-oL` list | `open tcp 22 1.2.3.4 1390380064` |
| `-oL` banner | `banner tcp 22 1.2.3.4 1390380064 ssh SSH-2.0-...` |
| `-oG` grepable status | `Timestamp: ... Host: 1.2.3.4 () Ports: 22/open/tcp///ssh//` |
| `-oG` grepable banner | `Host: 1.2.3.4 () Port: 22 Service: ssh Banner: SSH-2.0-...` |
| `-oX` XML | `<host ...><address addr="1.2.3.4"/><ports><port protocol="tcp" portid="22"><state state="open"/>` |
| `-oJ` JSON status | `{ "ip": "1.2.3.4", "ports": [ {"port": 22, "proto": "tcp", "status": "open"} ] }` |
| `-oJ` JSON banner | `{ "ip": "...", "ports": [ {"port": 22, "proto": "tcp", "service": {"name": "ssh", "banner": "..."} } ] }` |
| plain (sshds.txt) | `1.2.3.4:22[:banner]` / `1.2.3.4:22,2222` / `1.2.3.4` (port 22) |

Hanya record TCP + `state=open` yang diambil; duplikat (host,port)
dibuang; `--port` menyaring port tertentu.

## Opsi

```
-m <args>              jalankan masscan dengan <args>, lalu
                       banner/pwauth-check hasil -oL-nya
                       (Linux/Codespaces saja; di Windows mode ini
                       menolak jalan dan menyarankan alur -i)
-b / -p                  check (saling eksklusif; tanpa keduanya = dua-duanya)
--classify               probe banner+handshake+hostkey+auth, lalu cetak
                         CLEAN/HONEYPOT_SUSPECT/UNKNOWN per IP
                         (tidak bisa digabung dengan -b/-p)
--classify-out <file>    tulis hasil classify ke file (implies --classify)
-i <file>                input masscan output / host:port list
--masscan-bin <path>     binary masscan untuk -m (default: masscan di PATH)
--list-only              parse + print target, tanpa koneksi
--port <n>[,<n>...]      filter port
-T <num>                 threads (default 70, sama dengan -B di sshprank.py)
-t <sec>                 connect+auth timeout (default 5)
-r <sec>                 banner read timeout (default 3)
--version-string <str>   spoof client version, mis. SSH-2.0-OpenSSH_8.9p1
-H / --help, -V / --version
```

## Catatan perilaku (sama seperti sshprank.py)

- Banner mode membaca satu baris pertama dari server; byte non-printable
  di-escape `\xNN`, `\r\n` dipotong. Server tanpa banner → `<NO BANNER>`.
- Pwauth mode melakukan handshake SSH penuh via libssh2 lalu **satu**
  percobaan password dengan user `__sshprank_probe__` dan password
  random-hex (di Windows dari `CryptGenRandom`) — bukan kredensial
  siapa pun, dan hasilnya hanya dipakai untuk menyimpulkan apakah
  server menawarkan password auth. Daftar auth-methods dari query
  'none' yang menang atas kode error, karena libssh2 mengembalikan
  `AUTHENTICATION_FAILED` (-18) untuk "password ditawarkan, password
  salah" **dan** untuk "method tidak ditawarkan sama sekali".
- KEX dipaksa ke klasik (`curve25519-sha256@libssh.org`,
  `ecdh-sha2-nistp256`, `group14-sha256/sha1`) di kedua jalur probe.
  Tanpa itu libssh2 1.11.1 memilih `mlkem768x25519-sha256` dari
  paramiko/OpenSSH modern dan handshake langsung mati (`-8`).
- Buffer hasil `libssh2_userauth_list()` **tidak** di-free manual:
  di build MSYS2 mingw64 1.11.1 buffer itu sudah dilepas sendiri oleh
  session pada userauth berikutnya — free manual = double-free =
  heap corruption (`c0000374`). Buffer disalin lalu dibiarkan
  dibersihkan `libssh2_session_free()`.
- Host yang handshake-nya gagal (bukan sshd / tidak terjangkau) diam
  saja — tidak ada baris output — sama seperti versi Python.
- Semua output hasil ke stdout; semua pesan status ke stderr, jadi
  `> sshds.txt` tetap bersih.
- Ctrl+C menghentikan worker secara terhormat (SIGINT → flag stop).
- Mode `-m`: masscan dijalankan via `fork`/`execvp` **tanpa shell**
  (argumen dipecah per whitespace, tidak ada quoting/injeksi shell),
  output dipaksa `-oL` ke file temp di `/tmp` yang dihapus setelah
  selesai. Argumen `-oL/-oG/-oX/-oJ/--output-*` dari inputmu dibuang
  supaya formatnya selalu `-oL`. Kalau masscan keluar non-nol (mis.
  Ctrl+C di tengah scan), hasil parsial yang sudah tertulis tetap
  diproses. Masscan butuh raw socket — di Codespaces biasanya perlu
  `sudo` dan rate dibatasi; scan internet dari Codespace juga bisa
  kena throttle oleh GitHub.
- Auto-classify (`--classify`): satu baris per IP, verdict dari skor
  heuristik terhadap bukti yang benar-benar terkumpul (banner SSH,
  handshake sukses, hostkey SHA256, auth dijawab server) plus sinyal
  silang (banner/hostkey identik di banyak IP, ≥4 port SSH di satu IP,
  banner SSH tapi handshake gagal, handshake/banner <20/<5 ms ke
  non-loopback). Verdict: `CLEAN` (handshake+auth+hostkey konsisten,
  tanpa poin honeypot), `HONEYPOT_SUSPECT` (≥4 poin honeypot dan
  menang atas clean), `UNKNOWN` (tidak ada yang menjawab / skor seri).
  Ini heuristik fingerprinting, bukan bukti: honeypot SSH yang
  meniru OpenSSH asli (mis. OpenSSH sesungguhnya di container) akan
  lolos sebagai CLEAN, dan sshd asli yang banner-nya aneh bisa ketarik
  SUSPECT. Latency diabaikan untuk loopback. IP yang sama di banyak
  port dinilai sebagai satu entitas — port bersih di IP yang sama
  dengan port honeypot ikut ketarik verdict IP-nya (detail per-port
  tetap tercetak di baris yang sama supaya bisa dibaca sendiri).

## File terkait

- `sshprank.py` — versi Python asli (semua mode, termasuk `-h/-m/-s`).
- Format output masscan diverifikasi dari source masscan di folder
  induk (`src/out-text.c`, `src/out-grepable.c`, `src/out-xml.c`,
  `src/out-json.c`).
- `build.sh` — build satu perintah untuk Linux/Codespaces.
- `.github/workflows/build.yml` — smoke-check build di CI.
- Mode `-m` memanggil binary masscan (PATH atau `--masscan-bin`),
  **bukan** meng-compile source massscan — source masscan di folder
  induk tetap proyek terpisah.

## Status verifikasi

- `-b` terverifikasi terhadap sshd sungguhan lokal (paramiko test
  server): banner `SSH-2.0-paramiko_5.1.0` terbaca benar di kedua port,
  dan sebelumnya juga terhadap listener banner palsu (OpenSSH banting).
- `-p` terverifikasi end-to-end di host ini setelah kex pref klasik
  dipaksa: lawan server paramiko lokal, `22221 → pwauth=yes
  (publickey,password)`, `22222 → pwauth=no (publickey)`. Dua bug yang
  ketemu di jalan: (1) tanpa kex pref, libssh2 memilih
  `mlkem768x25519-sha256` dari paramiko modern dan handshake mati
  (`-8`); (2) verdict lama salah karena `-18` menutupi kedua hasil —
  sekarang daftar auth-methods yang menentukan. Belum diuji lawan
  sshd OpenSSH sungguhan (MSYS2 sshd-nya tidak bisa accept koneksi
  di host ini).
- `--classify` terverifikasi: lawan paramiko sungguhan →
  `CLEAN 127.0.0.1 ... hs=ok pw=yes/no hk=SHA256`; lawan listener
  banner-palsu (banner SSH, handshake gagal) di 5 port →
  `HONEYPOT_SUSPECT` dengan reasons per-port. Crash `c0000374` di
  jalur classify (double-free `libssh2_userauth_list`) sudah
  diperbaiki — buffer sekarang disalin lalu dibiarkan session yang
  membersihkan. Verdict tetap heuristik (lihat Catatan perilaku).
- Parser kelima format (`-oL/-oG/-oX/-oJ`/plain) terverifikasi via
  `--list-only` terhadap file contoh sebelum/sesudah setiap patch.
- Mode `-m`: di Windows binary menolak dengan pesan jelas (rc 1).
  Jalur Linux (`fork`/`execvp`, temp `/tmp`, parse -oL, cleanup)
  **belum** dieksekusi di host ini — kode-nya mengikuti pola yang sama
  dengan jalur `-i` yang sudah terbukti, tapi klaim "jalan" untuk `-m`
  menunggu uji pertama di Codespaces:
  `sudo ./sshprank -m '127.0.0.1 -p22' --list-only`.
