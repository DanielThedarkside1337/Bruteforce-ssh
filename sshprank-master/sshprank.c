/*
 * sshprank.c -- banner grabber + password-auth checker for SSH servers,
 *               consuming masscan output directly.
 *
 * Recode (subset) of sshprank.py 1.7.0 modes -b and -p in C, wired to
 * masscan. Mode -m wraps a masscan run: it spawns the masscan binary,
 * then feeds its -oL output straight into the banner/pwauth checkers,
 * so the whole pipeline is one command. No credential testing: it never
 * tries to log in with a real password. The -p probe uses a random
 * throwaway username/password only to learn whether the server offers
 * password auth at all.
 *
 * Build (Windows/MinGW-w64, MSYS2):
 *   gcc -O2 -Wall -o sshprank.exe sshprank.c -I/c/msys64/mingw64/include \
 *       -L/c/msys64/mingw64/lib -lssh2 -lssl -lcrypto -lws2_32 -lpthread
 * Build (Linux):
 *   gcc -O2 -Wall -o sshprank sshprank.c -lssh2 -lssl -lcrypto -lpthread
 *
 * Input formats (auto-detected per line):
 *   -oL  open tcp 22 1.2.3.4 1390380064
 *        banner tcp 22 1.2.3.4 1390380064 ssh <banner...>
 *   -oG  Timestamp: 1390380064<TAB>Host: 1.2.3.4 ()<TAB>Ports: 22/open/tcp///ssh//
 *        Host: 1.2.3.4 ()<TAB>Port: 22<TAB>Service: ssh<TAB>Banner: SSH-2.0-...
 *   -oX  <host endtime="..."><address addr="1.2.3.4" addrtype="ipv4"/><ports>
 *        <port protocol="tcp" portid="22"><state state="open" .../>...
 *   -oJ  { "ip": "1.2.3.4", "timestamp": "...", "ports": [ {"port": 22,
 *          "proto": "tcp", "status": "open", ...} ] }
 *   -oJ (banner) ... "ports": [ {"port": 22, "proto": "tcp",
 *          "service": {"name": "ssh", "banner": "SSH-2.0-..."} } ]
 *   plain host:port lines (sshprank.py sshds.txt style, banner suffix cut):
 *        1.2.3.4:22[:banner]  /  1.2.3.4:22,2222  /  1.2.3.4  (port 22)
 *
 * Dedupes (host,port) pairs, keeps only TCP + state=open records, and
 * when a --port filter is given, only those ports.
 *
 * Modes are mutually exclusive:
 *   -m <masscan-args>   run masscan, then banner/pwauth-check its results
 *                       (see README-C.md; -b/-p select one check, default both)
 *   -b  grab SSH banner, print "<host>:<port>:<banner>" to stdout
 *       (same format sshprank.py's -b prints, usable as -h input there)
 *   -p  probe password-auth support, print "<host>:<port>:pwauth=yes|no
 *       (<methods>)" to stdout
 *   both (default when neither given): banner + pwauth line
 *   --list-only: parse and print targets only, no connections are made
 *
 * Examples:
 *   masscan 10.0.0.0/24 -p22 --banners -oL results.txt
 *   sshprank -m '10.0.0.0/24 -p22' -b     (one command: scan + banners)
 *   sshprank -b -i results.txt           > sshds.txt
 *   sshprank -p -i results.xml -T 100
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  define close_socket(s) closesocket(s)
#  define sock_err() WSAGetLastError()
typedef SOCKET sock_t;
#else
#  include <sys/socket.h>
#  include <netdb.h>
#  include <unistd.h>
#  include <arpa/inet.h>
#  define close_socket(s) close(s)
#  define sock_err() errno
typedef int sock_t;
#endif

#ifdef _WIN32
#  include <wincrypt.h>
#endif

#include <pthread.h>
#include <libssh2.h>

#define SSHPRANK_VERSION "1.7.0-c"
#define DEFAULT_PORT 22
#define MAX_PORTS 32
#define LINE_CAP 65536

typedef struct {
    char host[256];   /* literal IP (v4/v6) or hostname */
    int  port;
} target_t;

/* per-target evidence collected by probe_target() for --classify */
typedef struct {
    char     banner[256];      /* sanitized first line, "" if none */
    int      banner_ok;        /* got a plausible SSH- banner */
    int      handshake_ok;     /* libssh2 session_handshake() == 0 */
    int      auth_answered;    /* server answered an auth attempt (not timeout/eof) */
    int      pwauth;           /* 1=yes(auth failed), 0=no(method unsupported), -1=unknown */
    char     methods[128];     /* auth methods string, if any */
    unsigned char hostkey[64]; /* SHA256 fingerprint bytes (32) if handshake ok */
    int      hostkey_len;
    long     banner_ms;        /* connect->banner latency */
    long     handshake_ms;     /* connect->handshake latency */
    int      probed;           /* probe_target() ran to completion */
} evidence_t;

typedef struct {
    target_t *v;
    size_t len, cap;
} target_list_t;

static target_list_t g_targets;
static pthread_mutex_t g_list_mu = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_stop = 0;          /* set on SIGINT */
static volatile long g_done = 0;

static int opt_mode_banner = 0;
static int opt_mode_pwauth = 0;
static int opt_mode_classify = 0;      /* --classify: CLEAN/HONEYPOT_SUSPECT */
static const char *opt_classify_out = NULL; /* --classify-out <file> */
static int opt_list_only   = 0;
static const char *opt_masscan_opts = NULL;  /* -m "..." masscan args */
static const char *opt_masscan_bin  = "masscan"; /* --masscan-bin PATH */
static int opt_threads     = 70;         /* -T, like sshprank.py -B */
static int opt_ctimeout    = 5;          /* -t seconds */
static int opt_rtimeout    = 3;          /* (banner read, kept for parity) */
static int opt_port_filter[MAX_PORTS];
static int opt_port_filter_n = 0;
static const char *opt_version = NULL;   /* -i spoofed client version */

#ifdef _WIN32
static void sigint_handler(int sig) { (void)sig; g_stop = 1; }
#else
#  include <signal.h>
static void sigint_handler(int sig) { (void)sig; g_stop = 1; }
#endif

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static char *xstrndup(const char *s, size_t n)
{
    char *p = (char *)malloc(n + 1);
    if (!p) { fprintf(stderr, "[-] out of memory\n"); exit(1); }
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static int port_allowed(int port)
{
    if (opt_port_filter_n == 0) return 1;
    for (int i = 0; i < opt_port_filter_n; i++)
        if (opt_port_filter[i] == port) return 1;
    return 0;
}

static int targets_push(const char *host, int port)
{
    if (!host || !*host || port < 1 || port > 65535) return 0;
    if (!port_allowed(port)) return 0;
    /* hostname sanity: reject XML/JSON punctuation leaking in from a
       malformed or misdetected line (e.g. "<?xml", "<nmaprun", ","). */
    {
        int ok = 1;
        for (const char *p = host; *p; p++) {
            unsigned char c = (unsigned char)*p;
            if (!(isalnum(c) || c == '.' || c == '-' || c == '_' ||
                  c == ':' || c == '[' || c == ']')) { ok = 0; break; }
        }
        if (!ok) return 0;
    }
    pthread_mutex_lock(&g_list_mu);
    for (size_t i = 0; i < g_targets.len; i++) {
        if (g_targets.v[i].port == port &&
            strcmp(g_targets.v[i].host, host) == 0) {
            pthread_mutex_unlock(&g_list_mu);
            return 0;
        }
    }
    if (g_targets.len == g_targets.cap) {
        size_t nc = g_targets.cap ? g_targets.cap * 2 : 1024;
        target_t *nv = (target_t *)realloc(g_targets.v, nc * sizeof(*nv));
        if (!nv) { fprintf(stderr, "[-] out of memory\n"); exit(1); }
        g_targets.v = nv;
        g_targets.cap = nc;
    }
    snprintf(g_targets.v[g_targets.len].host,
             sizeof(g_targets.v[g_targets.len].host), "%s", host);
    g_targets.v[g_targets.len].port = port;
    g_targets.len++;
    pthread_mutex_unlock(&g_list_mu);
    return 0;
}

/* filled by probe_target(); indexed parallel to g_targets by target idx */
static evidence_t *g_evidence = NULL;
static pthread_mutex_t g_ev_mu = PTHREAD_MUTEX_INITIALIZER;

static long now_ms(void)
{
#ifdef _WIN32
    return (long)GetTickCount();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
#endif
}

/* find "key"="<value>" or key="<value>" starting at p; returns malloc'ed */
static char *xml_attr(const char *p, const char *key)
{
    size_t klen = strlen(key);
    const char *q;
    while ((q = strstr(p, key)) != NULL) {
        const char *r = q + klen;
        while (*r == ' ' || *r == '\t') r++;
        if (*r == '=') {
            r++;
            while (*r == ' ' || *r == '\t') r++;
            if (*r == '"' || *r == '\'') {
                char quote = *r++;
                const char *e = strchr(r, quote);
                if (e) return xstrndup(r, (size_t)(e - r));
            }
        }
        p = q + klen;
    }
    return NULL;
}

/* find "key" : value in a JSON-ish fragment; value may be "str" or number */
static char *json_str(const char *p, const char *key)
{
    size_t klen = strlen(key);
    const char *q;
    while ((q = strstr(p, key)) != NULL) {
        const char *r = q + klen;
        while (*r == ' ' || *r == '\t' || *r == ':') r++;
        if (*r == '"') {
            r++;
            const char *e = r;
            while (*e && *e != '"') {
                if (*e == '\\' && e[1]) e++;
                e++;
            }
            if (*e == '"') return xstrndup(r, (size_t)(e - r));
        } else if (isdigit((unsigned char)*r)) {
            const char *e = r;
            while (isdigit((unsigned char)*e)) e++;
            return xstrndup(r, (size_t)(e - r));
        }
        p = q + klen;
    }
    return NULL;
}

static int parse_port_token(const char *tok)
{
    char *end = NULL;
    long v = strtol(tok, &end, 10);
    if (end == tok || v < 1 || v > 65535) return -1;
    return (int)v;
}

/* ------------------------------------------------------------------ */
/* line parsers: one per masscan output format + plain sshds.txt      */
/* ------------------------------------------------------------------ */

/* -oL: "open tcp 22 1.2.3.4 1390380064" / "banner tcp 22 ... ssh <...>" */
static int parse_list_line(char *line)
{
    char state[16], proto[16], ip[256];
    unsigned port, ts;
    int n = 0;
    if (sscanf(line, "%15s %15s %u %255s %u%n",
               state, proto, &port, ip, &ts, &n) != 5)
        return 0;
    if (strcmp(proto, "tcp") != 0) return 1;          /* consumed, skip */
    if (strcmp(state, "open") != 0 && strcmp(state, "banner") != 0)
        return 1;
    targets_push(ip, (int)port);
    return 1;
}

/* -oG status: "Timestamp: N\tHost: IP ()\tPorts: P/open/tcp///svc//" */
static int parse_grepable_status(char *line)
{
    char *host = strstr(line, "Host:");
    char *ports = strstr(line, "Ports:");
    if (!host || !ports) return 0;
    host += 5;
    while (*host == ' ' || *host == '\t') host++;
    char *hend = host;
    while (*hend && *hend != ' ' && *hend != '\t' && *hend != '(') hend++;
    char ip[256];
    size_t ilen = (size_t)(hend - host);
    if (ilen == 0 || ilen >= sizeof(ip)) return 1;
    memcpy(ip, host, ilen); ip[ilen] = '\0';

    ports += 6;
    while (*ports == ' ' || *ports == '\t') ports++;
    int port = parse_port_token(ports);
    if (port < 0) return 1;
    const char *slash = strchr(ports, '/');
    if (!slash) return 1;
    if (strncmp(slash + 1, "open/", 5) != 0) return 1;   /* not open */
    if (strstr(slash + 1, "/tcp/") == NULL) return 1;    /* not tcp   */
    targets_push(ip, port);
    return 1;
}

/* -oG banner: "Host: IP ()\tPort: P\tService: ssh\tBanner: ..." */
static int parse_grepable_banner(char *line)
{
    char *host = strstr(line, "Host:");
    char *port = strstr(line, "Port:");
    if (!host || !port) return 0;
    host += 5;
    while (*host == ' ' || *host == '\t') host++;
    char *hend = host;
    while (*hend && *hend != ' ' && *hend != '\t' && *hend != '(') hend++;
    char ip[256];
    size_t ilen = (size_t)(hend - host);
    if (ilen == 0 || ilen >= sizeof(ip)) return 1;
    memcpy(ip, host, ilen); ip[ilen] = '\0';

    port += 5;
    while (*port == ' ' || *port == '\t') port++;
    int p = parse_port_token(port);
    if (p < 0) return 1;
    targets_push(ip, p);
    return 1;
}

/* -oX: <host ...><address addr="IP"/><ports><port protocol="tcp" portid="P">
 *        <state state="open" .../>   (banner records: state="open" too) */
static int parse_xml_line(char *line)
{
    if (!strstr(line, "<port")) return 0;
    char *ip = xml_attr(line, "addr");
    char *portid = xml_attr(line, "portid");
    char *proto = xml_attr(line, "protocol");
    char *state = xml_attr(line, "state");
    if (!ip || !portid) { free(ip); free(portid); free(proto); free(state); return 1; }
    int port = parse_port_token(portid);
    int is_tcp = (!proto || strcmp(proto, "tcp") == 0);
    int is_open = (!state || strcmp(state, "open") == 0);
    if (port > 0 && is_tcp && is_open) targets_push(ip, port);
    free(ip); free(portid); free(proto); free(state);
    return 1;
}

/* -oJ status: {"ip": "IP", ..., "ports": [ {"port": P, "proto": "tcp",
 *              "status": "open", ...} ] }
 * -oJ banner: ... "service": {"name": "ssh", "banner": "..."} (no status) */
static int parse_json_line(char *line)
{
    if (!strstr(line, "\"ip\"")) return 0;
    char *ip = json_str(line, "\"ip\"");
    char *port_s = json_str(line, "\"port\"");
    if (!ip || !port_s) { free(ip); free(port_s); return 1; }
    char *proto = json_str(line, "\"proto\"");
    char *status = json_str(line, "\"status\"");
    int port = parse_port_token(port_s);
    int is_tcp = (!proto || strcmp(proto, "tcp") == 0);
    int is_open = (!status || strcmp(status, "open") == 0); /* banner recs */
    if (port > 0 && is_tcp && is_open) targets_push(ip, port);
    free(ip); free(port_s); free(proto); free(status);
    return 1;
}

/* plain sshds.txt style: host[:port[,port...]] with optional :banner
 * suffix which is cut (banner strings may contain ':' themselves). */
static int parse_plain_line(char *line)
{
    /* trim trailing whitespace/newline */
    size_t len = strlen(line);
    while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r' ||
                       line[len-1] == ' '  || line[len-1] == '\t'))
        line[--len] = '\0';
    /* skip leading whitespace */
    char *s = line;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0' || *s == '#') return 1;   /* consumed (comment/empty) */
    /* punctuation-only fragments from JSON/XML ("[", "]", ",", "<...") are
       not plain targets -- reject anything that is not a plausible host. */
    if (!(isalnum((unsigned char)*s) || *s == '[')) return 1;

    /* IPv6 literals [::1]:22 or ::1 -- keep it simple: bracketed form
     * or a bare token without any ':' handling beyond the last field. */
    char host[256];
    const char *port_part = NULL;
    if (*s == '[') {
        char *rb = strchr(s, ']');
        if (!rb) return 0;
        size_t hlen = (size_t)(rb - (s + 1));
        if (hlen == 0 || hlen >= sizeof(host)) return 1;
        memcpy(host, s + 1, hlen); host[hlen] = '\0';
        if (rb[1] == ':') port_part = rb + 2;
    } else {
        /* host is up to first ':' or end; ports segment up to next ':' */
        char *colon = strchr(s, ':');
        if (!colon) {
            snprintf(host, sizeof(host), "%s", s);
        } else {
            size_t hlen = (size_t)(colon - s);
            if (hlen == 0 || hlen >= sizeof(host)) return 1;
            memcpy(host, s, hlen); host[hlen] = '\0';
            port_part = colon + 1;
        }
    }
    if (port_part && *port_part) {
        /* ports segment ends at ':' (banner suffix) or whitespace */
        char buf[1024];
        size_t i = 0;
        while (port_part[i] && port_part[i] != ':' && port_part[i] != ' ' &&
               port_part[i] != '\t' && i + 1 < sizeof(buf)) {
            buf[i] = port_part[i];
            i++;
        }
        buf[i] = '\0';
        if (i == 0) {
            targets_push(host, DEFAULT_PORT);
            return 1;
        }
        char *save = NULL;
        char *tok = strtok_r(buf, ",", &save);
        int any = 0;
        while (tok) {
            int p = parse_port_token(tok);
            if (p > 0) { targets_push(host, p); any = 1; }
            tok = strtok_r(NULL, ",", &save);
        }
        if (!any) targets_push(host, DEFAULT_PORT);
    } else {
        targets_push(host, DEFAULT_PORT);
    }
    return 1;
}

static int parse_line(char *line)
{
    if (parse_list_line(line)) return 1;
    if (strstr(line, "Ports:")) return parse_grepable_status(line);
    if (strstr(line, "Banner:") || strstr(line, "\tPort:")) return parse_grepable_banner(line);
    if (strstr(line, "<port")) return parse_xml_line(line);
    if (strstr(line, "\"ip\"")) return parse_json_line(line);
    return parse_plain_line(line);
}

static int load_targets(const char *path)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "[-] could not read from %s: %s\n", path, strerror(errno));
        return -1;
    }
    char *line = (char *)malloc(LINE_CAP);
    if (!line) { fclose(fp); return -1; }
    while (fgets(line, LINE_CAP, fp) != NULL) {
        parse_line(line);
    }
    free(line);
    fclose(fp);
    return 0;
}

/* ------------------------------------------------------------------ */
/* mode -m: wrap a masscan run, feed its -oL output into the parsers  */
/* ------------------------------------------------------------------ */

#ifndef _WIN32
#  include <sys/wait.h>
#endif

/* Run "<bin> <opts> -oL <tmpfile>" and wait for it. Returns 0 on success
 * and stores the tmpfile path in *out_path (caller unlinks). The masscan
 * args come as one string ("10.0.0.0/24 -p22 --rate 1000"); they are
 * tokenised on whitespace (no quoting) -- ranges/ports never contain
 * spaces, and this keeps the wrapper free of a shell (no injection). */
static int run_masscan(const char *bin, const char *opts_str, char **out_path)
{
    char tmpl[] = "/tmp/sshprank_masscan_XXXXXX";
    int fd;
#ifdef _WIN32
    (void)bin; (void)opts_str; (void)out_path; (void)tmpl; (void)fd;
    fprintf(stderr, "[-] -m (masscan wrapper) is Linux/Codespaces only; "
                    "on Windows run masscan first, then -i <output>\n");
    return -1;
#else
    fd = mkstemp(tmpl);
    if (fd < 0) {
        fprintf(stderr, "[-] could not create temp file: %s\n", strerror(errno));
        return -1;
    }
    close(fd);
    unlink(tmpl);            /* masscan creates it via -oL */
    *out_path = xstrndup(tmpl, strlen(tmpl));

    /* tokenise a copy of opts */
    char *copy = xstrndup(opts_str, strlen(opts_str));
    char *argv[256];
    int argc = 0;
    argv[argc++] = (char *)bin;
    char *save = NULL;
    for (char *tok = strtok_r(copy, " \t\n", &save);
         tok && argc < 250;
         tok = strtok_r(NULL, " \t\n", &save))
        argv[argc++] = tok;
    char out_arg[512];
    snprintf(out_arg, sizeof(out_arg), "-oL");
    argv[argc++] = out_arg;
    argv[argc++] = *out_path;
    /* strip any user-supplied -oL/-oG/-oX/-oJ/--output-* (we own the
       output format so the parser stays unambiguous) */
    {
        int w = 1;
        for (int r = 1; r < argc - 2; r++) {
            const char *t = argv[r];
            if (strcmp(t, "-oL") == 0 || strcmp(t, "-oG") == 0 ||
                strcmp(t, "-oX") == 0 || strcmp(t, "-oJ") == 0 ||
                strncmp(t, "--output-", 9) == 0)
                continue;
            argv[w++] = argv[r];
        }
        argv[w++] = argv[argc - 2];
        argv[w++] = argv[argc - 1];
        argv[w] = NULL;
        argc = w;
    }

    fprintf(stderr, "[+] running: %s", bin);
    for (int i = 1; i < argc; i++) fprintf(stderr, " %s", argv[i]);
    fprintf(stderr, "\n");

    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "[-] fork failed: %s\n", strerror(errno));
        free(copy);
        return -1;
    }
    if (pid == 0) {
        execvp(bin, argv);
        fprintf(stderr, "[-] execvp(%s) failed: %s\n", bin, strerror(errno));
        _exit(127);
    }
    free(copy);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
        if (g_stop) { kill(pid, SIGTERM); }
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
        fprintf(stderr, "[-] masscan exited with status %d\n", WEXITSTATUS(status));
        /* still try to parse whatever -oL produced; masscan writes
           incrementally, so a killed scan can leave usable results. */
    }
    return 0;
#endif
}

/* ------------------------------------------------------------------ */
/* networking                                                          */
/* ------------------------------------------------------------------ */

static sock_t connect_host(const char *host, int port, int timeout_sec)
{
    char portbuf[16];
    snprintf(portbuf, sizeof(portbuf), "%d", port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, portbuf, &hints, &res) != 0) return (sock_t)-1;

    sock_t s = (sock_t)-1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == (sock_t)-1) continue;
#ifdef _WIN32
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, ai->ai_addr, (int)ai->ai_addrlen);
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wf;
            FD_ZERO(&wf);
            FD_SET(s, &wf);
            struct timeval tv;
            tv.tv_sec = timeout_sec;
            tv.tv_usec = 0;
            rc = select(0, NULL, &wf, NULL, &tv);
            if (rc > 0) {
                int err = 0; int elen = (int)sizeof(err);
                getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &elen);
                if (err != 0) rc = SOCKET_ERROR;
            }
        }
        if (rc == SOCKET_ERROR) { close_socket(s); s = (sock_t)-1; continue; }
        if (rc == 0) { close_socket(s); s = (sock_t)-1; continue; } /* timeout */
        u_long zero = 0;
        ioctlsocket(s, FIONBIO, &zero);
#else
        struct timeval tv;
        tv.tv_sec = timeout_sec;
        tv.tv_usec = 0;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(s, ai->ai_addr, ai->ai_addrlen) != 0) {
            close_socket(s); s = (sock_t)-1; continue;
        }
#endif
        break;
    }
    freeaddrinfo(res);
    return s;
}

static void sanitize_banner(char *out, size_t outsz, const char *in, size_t n)
{
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '\r' || c == '\n') break;          /* first line only */
        if (c < 0x20 || c == 0x7f) {
            if (o + 4 >= outsz) break;              /* "\xNN" + NUL */
            out[o++] = '\\';
            out[o++] = 'x';
            out[o++] = "0123456789abcdef"[(c >> 4) & 0xf];
            out[o++] = "0123456789abcdef"[c & 0xf];
        } else {
            if (o + 2 >= outsz) break;              /* char + NUL */
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

/* Banner read helper shared by do_banner() and probe_target().
 * Waits up to opt_rtimeout per attempt, 4 attempts max. Returns bytes
 * read (>0), 0 on clean EOF, -1 on timeout/error. buf must hold at
 * least buflen bytes; out_n gets the byte count. Caller sanitizes. */
static ssize_t banner_recv(sock_t s, char *buf, size_t buflen)
{
    ssize_t n = -1;
    for (int attempt = 0; attempt < 4 && n <= 0; attempt++) {
#ifdef _WIN32
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s, &rf);
        struct timeval tv;
        tv.tv_sec = opt_rtimeout;
        tv.tv_usec = 0;
        int rc = select(0, &rf, NULL, NULL, &tv);
        u_long zero = 0;
        ioctlsocket(s, FIONBIO, &zero);
        if (rc <= 0) break;
#else
        struct timeval tv;
        tv.tv_sec = opt_rtimeout;
        tv.tv_usec = 0;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
        n = recv(s, buf, buflen - 1, 0);
        if (n > 0) break;
    }
    return n;
}

/* mode -b: raw TCP banner grab, prints "<host>:<port>:<banner>" */
static void do_banner(const target_t *t)
{
    sock_t s = connect_host(t->host, t->port, opt_ctimeout);
    if (s == (sock_t)-1) return;
    char buf[1025];
    ssize_t n = banner_recv(s, buf, sizeof(buf));
    char clean[1024];
    if (n > 0) {
        buf[n] = '\0';
        sanitize_banner(clean, sizeof(clean), buf, (size_t)n);
        if (!*clean) snprintf(clean, sizeof(clean), "<NO BANNER>");
        printf("%s:%d:%s\n", t->host, t->port, clean);
    } else {
        printf("%s:%d:<NO BANNER>\n", t->host, t->port);
    }
    fflush(stdout);
    close_socket(s);
}

/* mode -p: libssh2 handshake + one dummy password attempt.
 * Prints "<host>:<port>:pwauth=yes|no (<auth-methods>)" -- never a real
 * login attempt; the probe password is random hex and the username
 * cannot collide with real accounts. Shared probe logic lives in
 * probe_target() so --classify can reuse the exact same signals. */

/* One-connection probe: banner -> handshake -> hostkey -> auth.
 * Fills ev (zeroed by caller). Never prints. Used by --classify. */
static void probe_target(const target_t *t, evidence_t *ev)
{
    long t0 = now_ms();
    sock_t s = connect_host(t->host, t->port, opt_ctimeout);
    if (s == (sock_t)-1) { ev->probed = 1; return; }

    /* 1. banner (raw) -------------------------------------------------- */
    char buf[1025];
    ssize_t n = banner_recv(s, buf, sizeof(buf));
    ev->banner_ms = now_ms() - t0;
    if (n > 0) {
        buf[n] = '\0';
        sanitize_banner(ev->banner, sizeof(ev->banner), buf, (size_t)n);
        ev->banner_ok = (strncmp(ev->banner, "SSH-", 4) == 0);
    }

    /* 2. handshake + hostkey + auth on a FRESH connection (banner_recv
     *    already consumed the first bytes of this socket). ------------- */
    close_socket(s);
    s = connect_host(t->host, t->port, opt_ctimeout);
    if (s == (sock_t)-1) { ev->probed = 1; return; }

    LIBSSH2_SESSION *session = libssh2_session_init();
    if (!session) { close_socket(s); ev->probed = 1; return; }
    libssh2_session_set_timeout(session, (long)opt_ctimeout * 1000L);
    libssh2_session_set_blocking(session, 1);
    /* Negotiate a classic kex libssh2 1.11.1 supports. Modern paramiko
       (and some OpenSSH builds) list mlkem768x25519-sha256 first; without
       this pref libssh2 picks it and the handshake dies with
       LIBSSH2_ERROR_KEY_EXCHANGE_FAILURE (-8). curve25519/ecdh/group14
       are in every real sshd and in libssh2. Applied in probe_target()
       (classify) and do_pwauth() (-p) alike. */
    libssh2_session_method_pref(session, LIBSSH2_METHOD_KEX,
        "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
        "diffie-hellman-group14-sha256,diffie-hellman-group14-sha1");
    if (opt_version)
        libssh2_session_banner_set(session, opt_version);

    long h0 = now_ms();
    int rc = libssh2_session_handshake(session, (libssh2_socket_t)s);
    ev->handshake_ms = now_ms() - t0;
    (void)h0;
    if (rc != 0) {
        libssh2_session_free(session);
        close_socket(s);
        ev->probed = 1;
        return;
    }
    ev->handshake_ok = 1;

    const char *hb = libssh2_session_banner_get(session);
    if (hb && *hb && !ev->banner_ok) {
        sanitize_banner(ev->banner, sizeof(ev->banner), hb, strlen(hb));
        ev->banner_ok = (strncmp(ev->banner, "SSH-", 4) == 0);
    }

    /* hostkey SHA256 fingerprint */
    {
        size_t hklen = 0; int hktype = 0;
        const unsigned char *hk = (const unsigned char *)
            libssh2_session_hostkey(session, &hklen, &hktype);
        (void)hktype;
        if (hk && hklen > 0) {
            const unsigned char *fp = (const unsigned char *)
                libssh2_hostkey_hash(session, LIBSSH2_HOSTKEY_HASH_SHA256);
            if (fp) {
                ev->hostkey_len = 32;
                memcpy(ev->hostkey, fp, 32);
            }
        }
    }

    /* 3. auth probe (same dummy credentials as do_pwauth) ------------- */
    char probe_user[] = "__sshprank_probe__";
    char probe_pass[17];
    {
        unsigned char rnd[8] = {0};
        int have_rnd = 0;
#ifdef _WIN32
        HCRYPTPROV hProv = 0;
        if (CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL,
                                CRYPT_VERIFYCONTEXT)) {
            if (CryptGenRandom(hProv, sizeof(rnd), rnd)) have_rnd = 1;
            CryptReleaseContext(hProv, 0);
        }
        if (!have_rnd) {
            unsigned v = (unsigned)time(NULL) ^ (unsigned)getpid() ^
                         (unsigned)(uintptr_t)t->host ^ (unsigned)clock();
            for (size_t i = 0; i < sizeof(rnd); i++) {
                v = v * 1664525u + 1013904223u;
                rnd[i] = (unsigned char)(v >> 24);
            }
        }
#else
        FILE *ur = fopen("/dev/urandom", "rb");
        if (ur) {
            if (fread(rnd, 1, sizeof(rnd), ur) == sizeof(rnd)) have_rnd = 1;
            fclose(ur);
        }
        if (!have_rnd) {
            unsigned v = (unsigned)time(NULL) ^ (unsigned)getpid() ^
                         (unsigned)(uintptr_t)t->host ^ (unsigned)clock();
            for (size_t i = 0; i < sizeof(rnd); i++) {
                v = v * 1664525u + 1013904223u;
                rnd[i] = (unsigned char)(v >> 24);
            }
        }
#endif
        (void)have_rnd;
        for (int i = 0; i < 8; i++)
            snprintf(probe_pass + i * 2, 3, "%02x", (unsigned)rnd[i]);
        probe_pass[16] = '\0';
    }

    char *methods = libssh2_userauth_list(session, probe_user,
                                          (unsigned)strlen(probe_user));
    if (methods) {
        snprintf(ev->methods, sizeof(ev->methods), "%s", methods);
        /* NOTE: do NOT libssh2_free() here. On some libssh2 builds
           (MSYS2 1.11.1 mingw64) the returned buffer is freed by the
           session itself on the next userauth call, and freeing it
           here double-frees and corrupts the heap (c0000374). Copy it
           and let the session own it; it is released in session_free. */
    }
    ev->pwauth = -1;
    int auth_rc = libssh2_userauth_password(session, probe_user, probe_pass);
    /* Same trap as do_pwauth(): -18 covers both outcomes; methods wins. */
    if (auth_rc == 0) { ev->pwauth = 1; ev->auth_answered = 1; }
    else if (ev->methods[0]) {
        ev->auth_answered = 1;
        ev->pwauth = strstr(ev->methods, "password") ? 1 : 0;
    }
    else if (auth_rc == LIBSSH2_ERROR_AUTHENTICATION_FAILED) {
        ev->pwauth = 1; ev->auth_answered = 1;
    } else if (auth_rc == LIBSSH2_ERROR_METHOD_NOT_SUPPORTED ||
               auth_rc == LIBSSH2_ERROR_METHOD_NONE) {
        ev->pwauth = 0; ev->auth_answered = 1;
    }

    libssh2_session_disconnect(session, "sshprank probe done");
    libssh2_session_free(session);
    close_socket(s);
    ev->probed = 1;
}

static void do_pwauth(const target_t *t)
{
    sock_t s = connect_host(t->host, t->port, opt_ctimeout);
    if (s == (sock_t)-1) return;

    LIBSSH2_SESSION *session = libssh2_session_init();
    if (!session) { close_socket(s); return; }
    libssh2_session_set_timeout(session, (long)opt_ctimeout * 1000L);
    libssh2_session_set_blocking(session, 1);
    libssh2_session_method_pref(session, LIBSSH2_METHOD_KEX,
        "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
        "diffie-hellman-group14-sha256,diffie-hellman-group14-sha1");
    if (opt_version) {
        /* libssh2 appends its own version after the given string, so pass
         * the full ident the same way paramiko's -i is used ("SSH-2.0-X"). */
        libssh2_session_banner_set(session, opt_version);
    }
    int rc = libssh2_session_handshake(session, (libssh2_socket_t)s);
    if (rc != 0) {
        libssh2_session_free(session);
        close_socket(s);
        return;   /* not SSH / unreachable during handshake: silent */
    }
    const char *banner = libssh2_session_banner_get(session);
    if (banner && *banner) {
        /* handshake already proves an SSH banner; report it on stderr
           only when verbose-ish is impossible here -- keep stdout pure. */
        (void)banner;
    }

    char probe_user[] = "__sshprank_probe__";
    char probe_pass[17];
    {
        unsigned char rnd[8] = {0};
        int have_rnd = 0;
#ifdef _WIN32
        HCRYPTPROV hProv = 0;
        if (CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL,
                                CRYPT_VERIFYCONTEXT)) {
            if (CryptGenRandom(hProv, sizeof(rnd), rnd)) have_rnd = 1;
            CryptReleaseContext(hProv, 0);
        }
        if (!have_rnd) {
            /* fallback: mix time/pid/address bits (still not a credential) */
            unsigned v = (unsigned)time(NULL) ^ (unsigned)getpid() ^
                         (unsigned)(uintptr_t)t->host ^ (unsigned)clock();
            for (size_t i = 0; i < sizeof(rnd); i++) {
                v = v * 1664525u + 1013904223u;
                rnd[i] = (unsigned char)(v >> 24);
            }
        }
#else
        FILE *ur = fopen("/dev/urandom", "rb");
        if (ur) {
            if (fread(rnd, 1, sizeof(rnd), ur) == sizeof(rnd)) have_rnd = 1;
            fclose(ur);
        }
        if (!have_rnd) {
            unsigned v = (unsigned)time(NULL) ^ (unsigned)getpid() ^
                         (unsigned)(uintptr_t)t->host ^ (unsigned)clock();
            for (size_t i = 0; i < sizeof(rnd); i++) {
                v = v * 1664525u + 1013904223u;
                rnd[i] = (unsigned char)(v >> 24);
            }
        }
#endif
        (void)have_rnd;
        for (int i = 0; i < 8; i++)
            snprintf(probe_pass + i * 2, 3, "%02x", (unsigned)rnd[i]);
        probe_pass[16] = '\0';
    }

    char *methods = libssh2_userauth_list(session, probe_user,
                                          (unsigned)strlen(probe_user));
    int auth_rc = libssh2_userauth_password(session, probe_user, probe_pass);

    /* libssh2 returns AUTHENTICATION_FAILED (-18) for BOTH "password
       offered, wrong password" and "method not offered at all" -- the
       methods list from the 'none' query is the only reliable signal,
       so it wins whenever we have it. */
    int has_pw_method = (methods && strstr(methods, "password") != NULL);
    const char *verdict = "unknown";
    if (auth_rc == 0) verdict = "yes";                       /* improbable */
    else if (methods) verdict = has_pw_method ? "yes" : "no";
    else if (auth_rc == LIBSSH2_ERROR_AUTHENTICATION_FAILED) verdict = "yes";
    else if (auth_rc == LIBSSH2_ERROR_METHOD_NOT_SUPPORTED ||
             auth_rc == LIBSSH2_ERROR_METHOD_NONE) verdict = "no";

    printf("%s:%d:pwauth=%s (%s)\n", t->host, t->port, verdict,
           methods ? methods : "?");
    fflush(stdout);
    /* no libssh2_free(methods): session owns it (see probe_target). */
    libssh2_session_disconnect(session, "sshprank probe done");
    libssh2_session_free(session);
    close_socket(s);
}

static void *worker(void *arg)
{
    (void)arg;
    for (;;) {
        if (g_stop) break;
        pthread_mutex_lock(&g_list_mu);
        if (g_done >= (long)g_targets.len) {
            pthread_mutex_unlock(&g_list_mu);
            break;
        }
        long idx = g_done++;
        target_t t = g_targets.v[idx];
        pthread_mutex_unlock(&g_list_mu);

        if (opt_mode_classify) {
            evidence_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.pwauth = -1;
            probe_target(&t, &ev);
            pthread_mutex_lock(&g_ev_mu);
            if (g_evidence) g_evidence[idx] = ev;
            pthread_mutex_unlock(&g_ev_mu);
            continue;
        }
        if (opt_mode_banner) do_banner(&t);
        if (opt_mode_pwauth) do_pwauth(&t);
        if (!opt_mode_banner && !opt_mode_pwauth) {
            do_banner(&t);
            do_pwauth(&t);
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* --classify: per-IP verdict from collected evidence                  */
/* ------------------------------------------------------------------ */

static const char *classify_str(int c)
{
    return c == 2 ? "HONEYPOT_SUSPECT" : (c == 1 ? "CLEAN" : "UNKNOWN");
}

/* Score one IP's targets. >0 honeypot points vs clean points; pure
 * heuristic -- see README-C.md. Returns 2=honeypot,1=clean,0=unknown
 * in *verdict, and a human reason string in reason[rsz]. */
static int classify_host(const char *host, size_t *n_targets,
                         int *verdict, char *reason, size_t rsz)
{
    int honey = 0, clean = 0;
    size_t n = 0, n_banner_ok = 0, n_hs_ok = 0;
    int ports_seen = 0;
    char first_banner[256] = "";
    char rbuf[512] = "";

    for (size_t i = 0; i < g_targets.len; i++) {
        if (strcmp(g_targets.v[i].host, host) != 0) continue;
        n++;
        ports_seen++;
        const evidence_t *e = &g_evidence[i];
        if (!first_banner[0] && e->banner[0])
            snprintf(first_banner, sizeof(first_banner), "%s", e->banner);
        if (e->banner_ok) n_banner_ok++;
        if (e->handshake_ok) n_hs_ok++;
        (void)e;
    }
    *n_targets = n;
    if (n == 0) { *verdict = 0; snprintf(reason, rsz, "no targets"); return 0; }

    /* -- per-target signals -- */
    for (size_t i = 0; i < g_targets.len; i++) {
        if (strcmp(g_targets.v[i].host, host) != 0) continue;
        const evidence_t *e = &g_evidence[i];
        int port = g_targets.v[i].port;

        if (e->banner_ok) {
            /* realistic OpenSSH banners look like SSH-2.0-OpenSSH_8.x */
            if (strstr(e->banner, "OpenSSH_") == NULL &&
                strstr(e->banner, "dropbear") == NULL &&
                strstr(e->banner, "libssh") == NULL) {
                honey += 2;
                snprintf(rbuf + strlen(rbuf), sizeof(rbuf) - strlen(rbuf),
                         "port %d: odd banner '%s'; ", port, e->banner);
            } else {
                clean += 1;
            }
        }
        if (e->handshake_ok) {
            clean += 1;
            /* banner present but handshake failed on sibling port would
               be caught below via hs_missing; here: sub-20ms handshake
               to a non-loopback host is suspiciously fast for real KEX. */
            if (e->handshake_ms >= 0 && e->handshake_ms < 20 &&
                strcmp(host, "127.0.0.1") != 0 && strcmp(host, "::1") != 0 &&
                strcmp(host, "localhost") != 0) {
                honey += 1;
                snprintf(rbuf + strlen(rbuf), sizeof(rbuf) - strlen(rbuf),
                         "port %d: handshake %ldms (too fast); ", port, e->handshake_ms);
            }
        } else if (e->banner_ok) {
            /* banner spoke SSH but libssh2 couldn't handshake: fake stack */
            honey += 3;
            snprintf(rbuf + strlen(rbuf), sizeof(rbuf) - strlen(rbuf),
                     "port %d: banner SSH but handshake failed; ", port);
        }
        if (e->auth_answered) clean += 1;
        if (e->hostkey_len == 32) clean += 1;
        if (e->banner_ms >= 0 && e->banner_ms < 5 &&
            strcmp(host, "127.0.0.1") != 0 && strcmp(host, "::1") != 0 &&
            strcmp(host, "localhost") != 0 && e->banner_ok) {
            honey += 1;
            snprintf(rbuf + strlen(rbuf), sizeof(rbuf) - strlen(rbuf),
                     "port %d: banner %ldms (instant); ", port, e->banner_ms);
        }
    }

    /* -- cross-target signals (same IP) -- */
    if (ports_seen >= 4) {
        honey += 2;
        snprintf(rbuf + strlen(rbuf), sizeof(rbuf) - strlen(rbuf),
                 "%d SSH ports on one IP; ", ports_seen);
    }
    if (n_hs_ok > 0 && n_hs_ok < n) {
        honey += 1;
        snprintf(rbuf + strlen(rbuf), sizeof(rbuf) - strlen(rbuf),
                 "mixed handshake results (%zu/%zu ok); ", n_hs_ok, n);
    }
    /* identical banner on every port of this IP */
    if (n_banner_ok >= 2) {
        int all_same = 1;
        for (size_t i = 0; i < g_targets.len && all_same; i++) {
            if (strcmp(g_targets.v[i].host, host) != 0) continue;
            if (!g_evidence[i].banner_ok) continue;
            if (strcmp(g_evidence[i].banner, first_banner) != 0) all_same = 0;
        }
        if (all_same) {
            honey += 1;
            snprintf(rbuf + strlen(rbuf), sizeof(rbuf) - strlen(rbuf),
                     "identical banner on all ports; ");
        }
    }

    /* -- cross-host signals (fleet-wide): same banner+hostkey on many
     *    distinct IPs is the classic mass-honeypot / cloned-image tell -- */
    {
        const evidence_t *ref = NULL;
        size_t ref_idx = 0;
        for (size_t i = 0; i < g_targets.len; i++) {
            if (strcmp(g_targets.v[i].host, host) == 0 && g_evidence[i].probed) {
                ref = &g_evidence[i]; ref_idx = i; break;
            }
        }
        if (ref && ref->hostkey_len == 32) {
            int distinct_ips = 0;
            for (size_t i = 0; i < g_targets.len; i++) {
                if (i == ref_idx) continue;
                if (g_evidence[i].hostkey_len != 32) continue;
                if (memcmp(g_evidence[i].hostkey, ref->hostkey, 32) != 0) continue;
                /* count each distinct other host once */
                int seen = 0;
                for (size_t j = 0; j < i; j++)
                    if (strcmp(g_targets.v[j].host, g_targets.v[i].host) == 0) { seen = 1; break; }
                if (!seen) distinct_ips++;
            }
            if (distinct_ips >= 2) {
                honey += 3;
                snprintf(rbuf + strlen(rbuf), sizeof(rbuf) - strlen(rbuf),
                         "same hostkey on %d other IPs; ", distinct_ips);
            }
        }
        if (ref && ref->banner_ok) {
            int distinct_ips = 0;
            for (size_t i = 0; i < g_targets.len; i++) {
                if (strcmp(g_targets.v[i].host, host) == 0) continue;
                if (!g_evidence[i].banner_ok) continue;
                if (strcmp(g_evidence[i].banner, ref->banner) != 0) continue;
                int seen = 0;
                for (size_t j = 0; j < i; j++)
                    if (strcmp(g_targets.v[j].host, g_targets.v[i].host) == 0) { seen = 1; break; }
                if (!seen) distinct_ips++;
            }
            if (distinct_ips >= 3) {
                honey += 2;
                snprintf(rbuf + strlen(rbuf), sizeof(rbuf) - strlen(rbuf),
                         "same banner on %d other IPs; ", distinct_ips);
            }
        }
    }

    int v;
    if (n_hs_ok == 0 && n_banner_ok == 0) v = 0;              /* nothing answered */
    else if (honey >= 4 && honey > clean) v = 2;
    else if (clean >= 2 && honey == 0) v = 1;
    else if (clean > honey) v = 1;
    else v = 0;
    *verdict = v;
    if (rbuf[0]) {
        size_t L = strlen(rbuf);
        while (L > 0 && (rbuf[L-1] == ' ' || rbuf[L-1] == ';')) rbuf[--L] = '\0';
    }
    snprintf(reason, rsz, "%s", rbuf[0] ? rbuf :
             (v == 1 ? "consistent banner+handshake+auth" :
              v == 2 ? "suspicious signals" : "insufficient signals"));
    return v;
}

/* Print one line per distinct host IP: verdict, host, ports, banner,
 * pwauth, hostkey fingerprint, latency, reasons. To stdout (or file). */
static void print_classifications(FILE *out)
{
    /* distinct hosts in first-seen order */
    for (size_t i = 0; i < g_targets.len; i++) {
        const char *host = g_targets.v[i].host;
        int dup = 0;
        for (size_t j = 0; j < i; j++)
            if (strcmp(g_targets.v[j].host, host) == 0) { dup = 1; break; }
        if (dup) continue;

        size_t n = 0; int verdict = 0;
        char reason[512] = "";
        classify_host(host, &n, &verdict, reason, sizeof(reason));

        fprintf(out, "%s %s", classify_str(verdict), host);
        /* ports + per-port detail */
        int first = 1;
        for (size_t k = 0; k < g_targets.len; k++) {
            if (strcmp(g_targets.v[k].host, host) != 0) continue;
            const evidence_t *e = &g_evidence[k];
            fprintf(out, "%s%d", first ? " ports=" : ",", g_targets.v[k].port);
            first = 0;
            if (!e->probed) continue;
            if (e->banner[0])
                fprintf(out, " [%d:b=%s hs=%s pw=%s hk=%s %ld/%ldms]",
                        g_targets.v[k].port,
                        e->banner,
                        e->handshake_ok ? "ok" : "-",
                        e->pwauth == 1 ? "yes" : e->pwauth == 0 ? "no" : "?",
                        e->hostkey_len == 32 ? "SHA256" : "-",
                        e->banner_ms, e->handshake_ms);
            else
                fprintf(out, " [%d hs=%s pw=%s]",
                        g_targets.v[k].port,
                        e->handshake_ok ? "ok" : "-",
                        e->pwauth == 1 ? "yes" : e->pwauth == 0 ? "no" : "?");
        }
        fprintf(out, " reasons=%s\n", reason);
    }
    fflush(out);
}

/* ------------------------------------------------------------------ */

static void usage(const char *argv0)
{
    fprintf(stderr,
"sshprank v%s -- SSH banner grabber + password-auth checker (C recode of modes -b/-p/--classify)\n"
"\n"
"usage: %s (-b | -p) -i <masscan-output> [opts]\n"
"       %s -i <masscan-output>            (both checks)\n"
"       %s -m '<masscan args>' [-b|-p] [opts]   (scan, then check)\n"
"       %s --classify -i <file> [opts]          (CLEAN/HONEYPOT per IP)\n"
"\n"
"mode options\n"
"  -m <args>             run masscan with <args>, then banner/pwauth-check\n"
"                        its -oL results (Linux/Codespaces; see below)\n"
"  -b <...>              grab SSH banner (same target formats as -i file)\n"
"  -p <...>              check sshd(s) for password auth support\n"
"  --classify            probe + print CLEAN/HONEYPOT_SUSPECT/UNKNOWN\n"
"                        per IP (do not combine with -b/-p)\n"
"  --classify-out <file> write classifications to file (implies --classify)\n"
"  -i <file>             input: masscan output (-oL/-oG/-oX/-oJ) or\n"
"                        sshprank host:port list (auto-detected)\n"
"  --masscan-bin <path>  masscan binary for -m (default: masscan in PATH)\n"
"  --list-only           parse + print deduped targets, make no connections\n"
"\n"
"filter options\n"
"  --port <num>[,<num>...]  only keep these ports (default: all from file)\n"
"\n"
"thread/timeout options\n"
"  -T <num>              num threads (default: 70)\n"
"  -t <sec>              connect + auth timeout in seconds (default: 5)\n"
"  -r <sec>              banner read timeout in seconds (default: 3, parity)\n"
"  --version-string <str>  spoof SSH client version, e.g. SSH-2.0-OpenSSH_8.9p1\n"
"\n"
"misc options\n"
"  -H, --help            print this help\n"
"  -V, --version         print version\n"
"\n"
"examples\n"
"  masscan 10.0.0.0/24 -p22 --banners -oL results.txt\n"
"  %s -m '10.0.0.0/24 -p22' -b > sshds.txt\n"
"  %s -b -i results.txt > sshds.txt\n"
"  %s -p -i results.xml -T 100\n"
"  %s --classify -i results.txt\n"
"  %s --list-only -i results.json\n",
    SSHPRANK_VERSION, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0);
}

static int parse_port_filter(const char *arg)
{
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", arg);
    char *save = NULL;
    char *tok = strtok_r(buf, ",", &save);
    while (tok) {
        int p = parse_port_token(tok);
        if (p < 0) return -1;
        if (opt_port_filter_n < MAX_PORTS)
            opt_port_filter[opt_port_filter_n++] = p;
        tok = strtok_r(NULL, ",", &save);
    }
    return 0;
}

int main(int argc, char **argv)
{
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[-] WSAStartup failed\n");
        return 1;
    }
    signal(SIGINT, sigint_handler);
#else
    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);
#endif
    if (libssh2_init(0) != 0) {
        fprintf(stderr, "[-] libssh2_init failed\n");
        return 1;
    }

    const char *input = NULL;
    int seen_b = 0, seen_p = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-H") == 0 || strcmp(a, "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if (strcmp(a, "-V") == 0 || strcmp(a, "--version") == 0) {
            printf("sshprank v%s\n", SSHPRANK_VERSION);
            return 0;
        } else if (strcmp(a, "-b") == 0) {
            seen_b = 1; opt_mode_banner = 1;
        } else if (strcmp(a, "-p") == 0) {
            seen_p = 1; opt_mode_pwauth = 1;
        } else if (strcmp(a, "--classify") == 0) {
            opt_mode_classify = 1;
        } else if (strcmp(a, "--classify-out") == 0 && i + 1 < argc) {
            opt_classify_out = argv[++i];
            opt_mode_classify = 1;   /* implies --classify */
        } else if (strcmp(a, "-m") == 0 && i + 1 < argc) {
            opt_masscan_opts = argv[++i];
        } else if (strcmp(a, "--masscan-bin") == 0 && i + 1 < argc) {
            opt_masscan_bin = argv[++i];
        } else if (strcmp(a, "--list-only") == 0) {
            opt_list_only = 1;
        } else if (strcmp(a, "-i") == 0 && i + 1 < argc) {
            input = argv[++i];
        } else if (strcmp(a, "-T") == 0 && i + 1 < argc) {
            opt_threads = atoi(argv[++i]);
        } else if (strcmp(a, "-t") == 0 && i + 1 < argc) {
            opt_ctimeout = atoi(argv[++i]);
        } else if (strcmp(a, "-r") == 0 && i + 1 < argc) {
            opt_rtimeout = atoi(argv[++i]);
        } else if (strcmp(a, "--port") == 0 && i + 1 < argc) {
            if (parse_port_filter(argv[++i]) != 0) {
                fprintf(stderr, "[-] invalid --port value\n");
                return 1;
            }
        } else if (strcmp(a, "--version-string") == 0 && i + 1 < argc) {
            opt_version = argv[++i];
        } else {
            fprintf(stderr, "[-] unknown or incomplete option: %s\n", a);
            usage(argv[0]);
            return 1;
        }
    }

    if (seen_b && seen_p) {
        fprintf(stderr, "[-] choose only one check: -b or -p\n");
        return 1;
    }
    if (opt_mode_classify && (seen_b || seen_p)) {
        fprintf(stderr, "[-] --classify runs its own probe; "
                        "do not combine with -b/-p\n");
        return 1;
    }
    if (opt_masscan_opts && input) {
        fprintf(stderr, "[-] choose one source: -m <masscan args> or -i <file>\n");
        return 1;
    }
    if (!opt_masscan_opts && !input) {
        fprintf(stderr, "[-] missing input: use -i <masscan-output> or -m '<masscan args>'\n");
        usage(argv[0]);
        return 1;
    }
    if (opt_threads < 1) opt_threads = 1;
    if (opt_rtimeout < 1) opt_rtimeout = 3;
    if (opt_ctimeout < 1) opt_ctimeout = 5;

    char *masscan_tmp = NULL;
    if (opt_masscan_opts) {
        if (run_masscan(opt_masscan_bin, opt_masscan_opts, &masscan_tmp) != 0)
            return 1;
        input = masscan_tmp;
    }
    if (load_targets(input) != 0) {
        if (masscan_tmp) { unlink(masscan_tmp); free(masscan_tmp); }
        return 1;
    }

    fprintf(stderr, "[+] loaded %zu unique target(s) from %s\n",
            g_targets.len, input);

    if (opt_list_only) {
        for (size_t i = 0; i < g_targets.len; i++)
            printf("%s:%d\n", g_targets.v[i].host, g_targets.v[i].port);
        fflush(stdout);
        free(g_targets.v);
        if (masscan_tmp) { unlink(masscan_tmp); free(masscan_tmp); }
        libssh2_exit();
        return 0;
    }

    if (g_targets.len == 0) {
        fprintf(stderr, "[!] no targets parsed from %s\n", input);
        free(g_targets.v);
        if (masscan_tmp) { unlink(masscan_tmp); free(masscan_tmp); }
        libssh2_exit();
        return 0;
    }

    int nthreads = opt_threads;
    if ((size_t)nthreads > g_targets.len) nthreads = (int)g_targets.len;
    if (nthreads < 1) nthreads = 1;

    if (opt_mode_classify) {
        g_evidence = (evidence_t *)calloc(g_targets.len, sizeof(evidence_t));
        if (!g_evidence) { fprintf(stderr, "[-] out of memory\n"); return 1; }
        for (size_t i = 0; i < g_targets.len; i++) g_evidence[i].pwauth = -1;
    }

    pthread_t *ths = (pthread_t *)malloc((size_t)nthreads * sizeof(*ths));
    if (!ths) { fprintf(stderr, "[-] out of memory\n"); return 1; }
    for (int i = 0; i < nthreads; i++)
        pthread_create(&ths[i], NULL, worker, NULL);
    for (int i = 0; i < nthreads; i++)
        pthread_join(ths[i], NULL);
    free(ths);

    fprintf(stderr, "[+] game over (%ld/%zu done)\n", g_done, g_targets.len);

    if (opt_mode_classify) {
        FILE *cf = stdout;
        if (opt_classify_out) {
            cf = fopen(opt_classify_out, "w");
            if (!cf) {
                fprintf(stderr, "[-] could not write classify output to %s: %s\n",
                        opt_classify_out, strerror(errno));
            }
        }
        if (cf) {
            print_classifications(cf);
            fprintf(stderr, "[+] classification written%s\n",
                    opt_classify_out ? "" : " to stdout");
            if (cf != stdout) fclose(cf);
        }
        free(g_evidence);
        g_evidence = NULL;
    }
    free(g_targets.v);
    if (masscan_tmp) { unlink(masscan_tmp); free(masscan_tmp); }
    libssh2_exit();
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
