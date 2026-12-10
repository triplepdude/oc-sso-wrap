/*
 * oc-sso-wrap -- a tiny, dependency-free launcher around OpenConnect for a
 * Cisco AnyConnect (ASA) VPN that uses Microsoft SAML single-sign-on.
 *
 * AnyConnect's own client is painful on Linux. OpenConnect speaks the same
 * protocol and is open source, but connecting to an SSO-only gateway takes a fistful of
 * non-obvious steps, all of which this wrapper handles:
 *
 *   - The gateway uses Microsoft (Entra/Azure AD) SAML single-sign-on, but it
 *     only OFFERS the SSO flow to clients that look like the genuine Cisco
 *     AnyConnect app. Plain openconnect gets a dead-end password form instead,
 *     so we spoof the AnyConnect User-Agent.
 *   - The login happens in an EXTERNAL browser, which must run as YOU (to reach
 *     your display and saved Microsoft session), while openconnect needs ROOT
 *     to create the tunnel. So we use openconnect's two-phase flow:
 *         phase 1 (as you):  `openconnect --authenticate` opens the browser and
 *                            prints an auth cookie once you've signed in.
 *         phase 2 (as root): `openconnect --cookie-on-stdin` builds the tunnel.
 *   - openconnect execve()s the --external-browser command directly and does
 *     NOT search $PATH, so we resolve the browser to an absolute path.
 *   - The gateway hostname may be load-balanced (e.g. via a DNS traffic
 *     manager) across several gateways. The SAML
 *     token is bound to the gateway that issued it, so if the browser and
 *     openconnect resolve to different gateways the token is rejected. We pin
 *     the hostname to a single IP in /etc/hosts for the session (and remove it
 *     afterward, including on Ctrl-C).
 *   - If the server cert chains to a private CA (not in the public trust
 *     store), its public key can be pinned.
 *
 * Bake your gateway's settings in at build time (none are committed here):
 *
 *     make SERVER=vpn.example.edu GROUP=MY_SSO_GROUP SERVERCERT=pin-sha256:...
 *
 * Run it WITHOUT sudo; it asks for your sudo password for pinning and the
 * tunnel:
 *
 *     ./oc-sso-wrap
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>

#define OC_SSO_WRAP_VERSION "4.1.0"

/*
 * Gateway defaults. Site-specific values are deliberately NOT committed; supply
 * them at build time (make SERVER=... GROUP=... SERVERCERT=..., see Makefile)
 * or at run time (-s / -g / -c). Empty means "not set".
 */
#ifndef DEFAULT_SERVER
#define DEFAULT_SERVER   ""
#endif
#ifndef DEFAULT_GROUP
#define DEFAULT_GROUP    ""
#endif
#define DEFAULT_PROTOCOL "anyconnect"
/*
 * The gateway only serves the SAML SSO flow to clients that look like the real
 * Cisco AnyConnect app; with openconnect's own User-Agent it falls back to a
 * dead-end AAA password form. So we impersonate a recent AnyConnect release.
 */
#define DEFAULT_USERAGENT "AnyConnect Linux_64 4.10.05111"
/*
 * Optional SHA-256 public-key pin of the gateway certificate, used as a
 * fallback if the authenticate phase doesn't report one. Needed when the
 * gateway's cert chains to a private CA not in the system trust store.
 * Derive it with:
 *   openconnect --authenticate <your-gateway>   (it prints the pin)
 */
#ifndef DEFAULT_SERVERCERT
#define DEFAULT_SERVERCERT ""
#endif

#define OPENCONNECT_BIN "openconnect"
#define HOSTS_TAG       "# oc-sso-wrap"   /* marks the /etc/hosts line we own */

/* Set once we add an /etc/hosts pin, so cleanup knows to remove it. Touched
 * from a signal handler, hence sig_atomic_t. */
static volatile sig_atomic_t g_pinned = 0;
static char g_sudo[4096];                 /* absolute path to sudo, for cleanup */

static void usage(const char *argv0)
{
    fprintf(stderr,
"oc-sso-wrap %s -- OpenConnect launcher for AnyConnect SAML SSO VPNs\n"
"\n"
"Usage: %s [options] [-- openconnect-connect-args...]\n"
"\n"
"Run this WITHOUT sudo. It pins the gateway IP, opens your browser for\n"
"Microsoft (SAML) sign-in, then brings the tunnel up (asking for sudo).\n"
"\n"
"Options:\n"
"  -b, --browser CMD      browser to open for SSO  (default: %s)\n"
"  -g, --group GROUP      auth group               (default: %s)\n"
"  -s, --server HOST      VPN gateway              (default: %s)\n"
"  -p, --protocol PROTO   openconnect protocol     (default: %s)\n"
"  -c, --servercert PIN   server cert pin fallback (default: %s)\n"
"  -A, --useragent STR    HTTP User-Agent          (default: built-in)\n"
"      --no-pin           don't pin the gateway IP in /etc/hosts\n"
"      --aaa              use the legacy username/password path instead\n"
"  -u, --user USER        username (only used with --aaa)\n"
"  -n, --dry-run          print the commands and exit\n"
"  -h, --help             this help\n"
"  -V, --version          version\n"
"\n"
"Anything after `--' is passed straight through to the phase-2 (tunnel)\n"
"openconnect, e.g. `-- --background'.\n",
        OC_SSO_WRAP_VERSION, argv0, "xdg-open",
        *DEFAULT_GROUP ? DEFAULT_GROUP : "(none)",
        *DEFAULT_SERVER ? DEFAULT_SERVER : "(none, required)",
        DEFAULT_PROTOCOL,
        *DEFAULT_SERVERCERT ? "built-in" : "(none)");
}

/* fork/exec FILE with ARGV, wait, return its exit status (-1 on spawn error).
 * Uses only async-signal-safe calls so it's also usable from a handler. */
static int spawn_wait(const char *file, char *const argv[])
{
    pid_t p = fork();
    if (p < 0)
        return -1;
    if (p == 0) {
        execvp(file, argv);
        _exit(127);
    }
    int st;
    while (waitpid(p, &st, 0) < 0 && errno == EINTR)
        ;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* Remove our /etc/hosts pin if we added one. Idempotent and handler-safe. */
static void unpin(void)
{
    if (!g_pinned)
        return;
    g_pinned = 0;
    char *argv[] = { (char *)"sudo", (char *)"sed", (char *)"-i",
                     (char *)"/" HOSTS_TAG "$/d", (char *)"/etc/hosts", NULL };
    /* execv via the resolved sudo path keeps this async-signal-safe. */
    pid_t p = fork();
    if (p < 0)
        return;
    if (p == 0) {
        execv(g_sudo, argv);
        _exit(127);
    }
    int st;
    while (waitpid(p, &st, 0) < 0 && errno == EINTR)
        ;
}

static void on_signal(int s)
{
    unpin();
    _exit(128 + s);
}

/* Resolve HOST to its first IPv4 address, into OUT. Returns 0 / -1. */
static int resolve_ipv4(const char *host, char *out, size_t n)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res)
        return -1;
    struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
    int rc = inet_ntop(AF_INET, &sa->sin_addr, out, (socklen_t)n) ? 0 : -1;
    freeaddrinfo(res);
    return rc;
}

/* Add an `IP HOST # oc-sso-wrap` line to /etc/hosts (removing any stale one
 * first). IP and HOST are passed as sh positional args to avoid injection. */
static int pin_hosts(const char *ip, const char *host)
{
    char *rm[] = { (char *)"sudo", (char *)"sed", (char *)"-i",
                   (char *)"/" HOSTS_TAG "$/d", (char *)"/etc/hosts", NULL };
    spawn_wait("sudo", rm);
    char *add[] = {
        (char *)"sudo", (char *)"sh", (char *)"-c",
        (char *)"printf '%s %s " HOSTS_TAG "\\n' \"$1\" \"$2\" >> /etc/hosts",
        (char *)"sh", (char *)ip, (char *)host, NULL
    };
    return spawn_wait("sudo", add);
}

/* Resolve a command to an absolute path via $PATH, because openconnect
 * execve()s the --external-browser value directly and does NOT search PATH.
 * A value already containing '/' is returned as-is. malloc'd or NULL. */
static char *which(const char *cmd)
{
    if (strchr(cmd, '/'))
        return strdup(cmd);
    const char *path = getenv("PATH");
    if (!path || !*path)
        path = "/usr/local/bin:/usr/bin:/bin";
    char *dirs = strdup(path);
    if (!dirs)
        return NULL;
    char *saveptr = NULL, *found = NULL;
    for (char *d = strtok_r(dirs, ":", &saveptr); d;
         d = strtok_r(NULL, ":", &saveptr)) {
        char cand[4096];
        snprintf(cand, sizeof cand, "%s/%s", d, cmd);
        if (access(cand, X_OK) == 0) { found = strdup(cand); break; }
    }
    free(dirs);
    return found;
}

/* Read FD to EOF into a NUL-terminated malloc'd buffer. */
static char *slurp_fd(int fd)
{
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    if (!buf)
        return NULL;
    for (;;) {
        if (len + 1 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) { free(buf); return NULL; }
            buf = nb;
        }
        ssize_t r = read(fd, buf + len, cap - len - 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf); return NULL;
        }
        if (r == 0) break;
        len += (size_t)r;
    }
    buf[len] = '\0';
    return buf;
}

/* Extract VALUE from a `KEY='VALUE'` line in BUF. malloc'd or NULL. */
static char *extract(const char *buf, const char *key)
{
    char needle[64];
    snprintf(needle, sizeof needle, "%s='", key);
    const char *p = strstr(buf, needle);
    if (!p)
        return NULL;
    p += strlen(needle);
    const char *end = strchr(p, '\'');
    if (!end)
        return NULL;
    size_t n = (size_t)(end - p);
    char *v = malloc(n + 1);
    if (!v)
        return NULL;
    memcpy(v, p, n);
    v[n] = '\0';
    return v;
}

int main(int argc, char **argv)
{
    const char *user       = NULL;
    const char *group      = DEFAULT_GROUP;
    const char *server     = DEFAULT_SERVER;
    const char *protocol   = DEFAULT_PROTOCOL;
    const char *servercert = DEFAULT_SERVERCERT;
    const char *useragent  = DEFAULT_USERAGENT;
    const char *browser    = "xdg-open";
    int use_aaa = 0, dry_run = 0, ua_set = 0, no_pin = 0;

    /* Find a `--' separator: args after it go to the phase-2 openconnect. */
    int passthrough_at = argc;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) { passthrough_at = i; break; }
    }

    for (int i = 1; i < passthrough_at; i++) {
        const char *a = argv[i];
        #define NEEDARG() do { \
            if (i + 1 >= passthrough_at) { \
                fprintf(stderr, "error: %s requires an argument\n", a); \
                return 2; \
            } \
        } while (0)
        if (!strcmp(a,"-b")||!strcmp(a,"--browser"))         { NEEDARG(); browser=argv[++i]; }
        else if (!strcmp(a,"-g")||!strcmp(a,"--group"))      { NEEDARG(); group=argv[++i]; }
        else if (!strcmp(a,"-s")||!strcmp(a,"--server"))     { NEEDARG(); server=argv[++i]; }
        else if (!strcmp(a,"-p")||!strcmp(a,"--protocol"))   { NEEDARG(); protocol=argv[++i]; }
        else if (!strcmp(a,"-c")||!strcmp(a,"--servercert")) { NEEDARG(); servercert=argv[++i]; }
        else if (!strcmp(a,"-A")||!strcmp(a,"--useragent"))  { NEEDARG(); useragent=argv[++i]; ua_set=1; }
        else if (!strcmp(a,"-u")||!strcmp(a,"--user"))       { NEEDARG(); user=argv[++i]; }
        else if (!strcmp(a,"--no-pin"))                      { no_pin=1; }
        else if (!strcmp(a,"--aaa"))                         { use_aaa=1; }
        else if (!strcmp(a,"-n")||!strcmp(a,"--dry-run"))    { dry_run=1; }
        else if (!strcmp(a,"-h")||!strcmp(a,"--help"))       { usage(argv[0]); return 0; }
        else if (!strcmp(a,"-V")||!strcmp(a,"--version"))    { printf("oc-sso-wrap %s\n", OC_SSO_WRAP_VERSION); return 0; }
        else { fprintf(stderr, "error: unknown option '%s' (try --help)\n", a); return 2; }
        #undef NEEDARG
    }

    /* In --aaa mode we want the plain password form, which the gateway only
     * serves when we DON'T look like AnyConnect. Drop the spoof unless set. */
    if (use_aaa && !ua_set)
        useragent = NULL;

    if (!server || !*server) {
        fprintf(stderr, "error: no VPN gateway set; pass -s HOST or build with\n"
                        "  make SERVER=vpn.example.edu\n\n");
        usage(argv[0]);
        return 2;
    }

    if (use_aaa && !user) {
        fprintf(stderr, "error: --aaa requires --user\n\n");
        usage(argv[0]);
        return 2;
    }

    if (geteuid() == 0 && !dry_run) {
        fprintf(stderr,
            "error: run this WITHOUT sudo.\n"
            "Phase 1 must open the browser as you (root has no display or\n"
            "saved login); the wrapper escalates with sudo when it needs to.\n");
        return 2;
    }

    /* --- Build phase-1 (authenticate as the current user) argv --- */
    char proto_arg[64], cert_arg[256], group_arg[256], ua_arg[320],
         browser_arg[256], user_arg[256];
    snprintf(proto_arg, sizeof proto_arg, "--protocol=%s", protocol);
    snprintf(cert_arg,  sizeof cert_arg,  "--servercert=%s", servercert);
    snprintf(group_arg, sizeof group_arg, "--authgroup=%s", group);

    char *p1[24];
    int n = 0;
    p1[n++] = (char *)OPENCONNECT_BIN;
    p1[n++] = proto_arg;
    if (*servercert)
        p1[n++] = cert_arg;
    if (*group)
        p1[n++] = group_arg;
    if (useragent) {
        snprintf(ua_arg, sizeof ua_arg, "--useragent=%s", useragent);
        p1[n++] = ua_arg;
    }
    if (use_aaa) {
        snprintf(user_arg, sizeof user_arg, "--user=%s", user);
        p1[n++] = user_arg;
    } else {
        char *bpath = which(browser);
        if (!bpath) {
            fprintf(stderr,
                "error: browser '%s' not found in PATH.\n"
                "openconnect needs an absolute path; pass one with -b, e.g.\n"
                "  -b /usr/bin/firefox\n", browser);
            return 2;
        }
        snprintf(browser_arg, sizeof browser_arg, "--external-browser=%s", bpath);
        free(bpath);
        p1[n++] = browser_arg;
    }
    p1[n++] = (char *)"--authenticate";
    p1[n++] = (char *)server;
    p1[n] = NULL;

    if (dry_run) {
        printf("pin:              %s -> (first IPv4) in /etc/hosts%s\n", server,
               no_pin ? " [disabled]" : "");
        printf("phase 1 (as you):");
        for (int i = 0; p1[i]; i++) printf(" %s", p1[i]);
        printf("\nphase 2 (sudo):   sudo %s %s --cookie-on-stdin"
               " --servercert=<from phase 1> <CONNECT_URL from phase 1>\n",
               OPENCONNECT_BIN, proto_arg);
        return 0;
    }

    /* --- Pin the gateway to one IP so browser and openconnect agree --- */
    if (!no_pin) {
        char ip[64];
        if (resolve_ipv4(server, ip, sizeof ip) != 0) {
            fprintf(stderr, "warning: could not resolve %s; continuing "
                            "without IP pin (SSO may fail if load-balanced)\n",
                    server);
        } else {
            char *s = which("sudo");
            if (!s) {
                fprintf(stderr, "warning: sudo not found; skipping IP pin\n");
            } else {
                strncpy(g_sudo, s, sizeof g_sudo - 1);
                free(s);
                struct sigaction sa;
                memset(&sa, 0, sizeof sa);
                sa.sa_handler = on_signal;
                sigemptyset(&sa.sa_mask);
                sigaction(SIGINT, &sa, NULL);
                sigaction(SIGTERM, &sa, NULL);
                sigaction(SIGHUP, &sa, NULL);
                atexit(unpin);
                fprintf(stderr, "Pinning %s -> %s for this session (sudo)...\n",
                        server, ip);
                if (pin_hosts(ip, server) == 0)
                    g_pinned = 1;
                else
                    fprintf(stderr, "warning: could not pin gateway IP; "
                                    "SSO may fail if load-balanced\n");
            }
        }
    }

    /* --- Phase 1: run authenticate, capture its stdout (COOKIE=... block) --- */
    int out[2];
    if (pipe(out) != 0) {
        fprintf(stderr, "error: pipe: %s\n", strerror(errno));
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "error: fork: %s\n", strerror(errno));
        return 1;
    }
    if (pid == 0) {
        close(out[0]);
        if (dup2(out[1], STDOUT_FILENO) < 0) _exit(127);
        close(out[1]);
        execvp(OPENCONNECT_BIN, p1);
        fprintf(stderr, "error: failed to exec %s: %s\n",
                OPENCONNECT_BIN, strerror(errno));
        _exit(127);
    }
    close(out[1]);
    char *info = slurp_fd(out[0]);
    close(out[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (!info || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "error: authentication failed (phase 1 did not complete)\n");
        free(info);
        return WIFEXITED(status) && WEXITSTATUS(status) ? WEXITSTATUS(status) : 1;
    }

    char *cookie  = extract(info, "COOKIE");
    char *curl    = extract(info, "CONNECT_URL");
    char *fp      = extract(info, "FINGERPRINT");
    char *resolve = extract(info, "RESOLVE");
    free(info);

    if (!cookie || !*cookie) {
        fprintf(stderr, "error: no cookie returned by authentication\n");
        return 1;
    }
    if (!curl || !*curl)
        curl = (char *)server;            /* fall back to the gateway host */
    if (!fp || !*fp)
        fp = (char *)servercert;          /* fall back to the built-in pin (may be empty) */

    /* --- Phase 2: build the tunnel as root, feeding the cookie on stdin --- */
    char fp_arg[256], resolve_arg[256];
    snprintf(fp_arg, sizeof fp_arg, "--servercert=%s", fp);

    char *p2[28];
    int m = 0;
    p2[m++] = (char *)"sudo";
    p2[m++] = (char *)OPENCONNECT_BIN;
    p2[m++] = proto_arg;
    if (*fp)
        p2[m++] = fp_arg;
    p2[m++] = (char *)"--cookie-on-stdin";
    if (useragent)
        p2[m++] = ua_arg;
    if (resolve && *resolve) {
        snprintf(resolve_arg, sizeof resolve_arg, "--resolve=%s", resolve);
        p2[m++] = resolve_arg;
    }
    for (int i = passthrough_at + 1; i < argc && m < 26; i++)
        p2[m++] = argv[i];
    p2[m++] = curl;
    p2[m] = NULL;

    int in[2];
    if (pipe(in) != 0) {
        fprintf(stderr, "error: pipe: %s\n", strerror(errno));
        return 1;
    }
    pid_t pid2 = fork();
    if (pid2 < 0) {
        fprintf(stderr, "error: fork: %s\n", strerror(errno));
        return 1;
    }
    if (pid2 == 0) {
        close(in[1]);
        if (dup2(in[0], STDIN_FILENO) < 0) _exit(127);
        close(in[0]);
        /* sudo reads its own password from /dev/tty, so feeding the cookie on
         * stdin doesn't interfere with the sudo prompt. */
        execvp("sudo", p2);
        fprintf(stderr, "error: failed to exec sudo: %s\n", strerror(errno));
        _exit(127);
    }
    close(in[0]);
    size_t clen = strlen(cookie);
    if (write(in[1], cookie, clen) != (ssize_t)clen ||
        write(in[1], "\n", 1) != 1) {
        /* not fatal; openconnect may already have what it needs */
    }
    memset(cookie, 0, clen);
    close(in[1]);

    int status2 = 0;
    while (waitpid(pid2, &status2, 0) < 0 && errno == EINTR)
        ;

    /* atexit(unpin) removes the /etc/hosts pin on the way out. */
    if (WIFEXITED(status2))
        return WEXITSTATUS(status2);
    if (WIFSIGNALED(status2))
        return 128 + WTERMSIG(status2);
    return 1;
}
