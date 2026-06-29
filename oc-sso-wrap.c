/*
 * oc-sso-wrap -- a tiny, dependency-free launcher around OpenConnect for the
 * Example Org (vpn.example.edu) Cisco AnyConnect VPN.
 *
 * AnyConnect's own client is painful on Linux. OpenConnect speaks the same
 * protocol and is open source, but connecting to Example Org takes a fistful of
 * non-obvious steps:
 *
 *   - the gateway uses Microsoft (Entra/Azure AD) SAML single-sign-on, but it
 *     only OFFERS the SSO flow when the client identifies itself as the real
 *     Cisco AnyConnect app. Plain openconnect gets a (dead-end) password form
 *     instead, so we spoof the AnyConnect User-Agent.
 *   - the SSO is "external browser" mode, so the login happens in your real
 *     browser -- which must run as YOU, not root, or it can't find your display
 *     or your saved Microsoft session.
 *   - openconnect itself needs root to create the tun device.
 *
 * Those last two pull in opposite directions, so this wrapper uses
 * openconnect's documented two-phase flow:
 *
 *   1. as you (no sudo):  `openconnect --authenticate` opens the browser and,
 *      once you've signed in, prints an auth cookie.
 *   2. as root (sudo):    `openconnect --cookie-on-stdin` uses that cookie to
 *      bring the tunnel up.
 *
 * So you run it WITHOUT sudo; it asks for your sudo password only for phase 2:
 *
 *     ./oc-sso-wrap
 *
 * A legacy username/password path (the gateway's AAA fallback) is available
 * with --aaa; it uses the same two-phase flow, just prompting for a password
 * in the terminal instead of opening a browser.
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>

#define OC_SSO_WRAP_VERSION "3.0.0"

/* Example Org gateway defaults. Override any of these on the command line. */
#define DEFAULT_SERVER   "vpn.example.edu"
#define DEFAULT_GROUP    "EXAMPLE_SSO"
#define DEFAULT_PROTOCOL "anyconnect"
/*
 * The gateway only serves the SAML SSO flow to clients that look like the real
 * Cisco AnyConnect app; with openconnect's own User-Agent it falls back to a
 * dead-end AAA password form. So we impersonate a recent AnyConnect release.
 */
#define DEFAULT_USERAGENT "AnyConnect Linux_64 4.10.05111"
/*
 * SHA-256 public-key pin of the gateway certificate, used as a fallback if the
 * authenticate phase doesn't report one. Example Org chains its server cert to
 * an internal CA ("Example Org Issuing CA") not in the system trust store, so
 * without a pin openconnect would fail verification. Re-derive it any time:
 *   openconnect --authenticate vpn.example.edu   (it prints the pin)
 */
#define DEFAULT_SERVERCERT "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

#define OPENCONNECT_BIN "openconnect"

static void usage(const char *argv0)
{
    fprintf(stderr,
"oc-sso-wrap %s -- OpenConnect launcher for vpn.example.edu\n"
"\n"
"Usage: %s [options] [-- openconnect-connect-args...]\n"
"\n"
"Run this WITHOUT sudo. It opens your browser for Microsoft (SAML) sign-in,\n"
"then asks for your sudo password to bring the tunnel up.\n"
"\n"
"Options:\n"
"  -b, --browser CMD      browser to open for SSO  (default: %s)\n"
"  -g, --group GROUP      auth group               (default: %s)\n"
"  -s, --server HOST      VPN gateway              (default: %s)\n"
"  -p, --protocol PROTO   openconnect protocol     (default: %s)\n"
"  -c, --servercert PIN   server cert pin fallback (default: built-in)\n"
"  -A, --useragent STR    HTTP User-Agent          (default: built-in)\n"
"      --aaa              use the legacy username/password path instead\n"
"  -u, --user USER        username (only used with --aaa)\n"
"  -n, --dry-run          print the commands and exit\n"
"  -h, --help             this help\n"
"  -V, --version          version\n"
"\n"
"Anything after `--' is passed straight through to the phase-2 (tunnel)\n"
"openconnect, e.g. `-- --background'.\n",
        OC_SSO_WRAP_VERSION, argv0, "xdg-open", DEFAULT_GROUP, DEFAULT_SERVER,
        DEFAULT_PROTOCOL);
}

/* Read an fd to EOF into a NUL-terminated malloc'd buffer. */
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

/* Resolve a command to an absolute path by searching $PATH, because
 * openconnect execve()s the --external-browser value directly and does NOT
 * search PATH itself. Returns malloc'd path, or NULL if not found/executable.
 * A value that already contains '/' is returned as-is. */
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

/* Extract VALUE from a `KEY='VALUE'` line in buf. Returns malloc'd or NULL. */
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
    int use_aaa = 0, dry_run = 0, ua_set = 0;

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

    if (use_aaa && !user) {
        fprintf(stderr, "error: --aaa requires --user\n\n");
        usage(argv[0]);
        return 2;
    }

    if (geteuid() == 0 && !dry_run) {
        fprintf(stderr,
            "error: run this WITHOUT sudo.\n"
            "Phase 1 must open the browser as you (root has no display or\n"
            "saved login); the wrapper escalates with sudo for the tunnel.\n");
        return 2;
    }

    /* --- Phase 1: authenticate as the current user --- */
    char proto_arg[64], cert_arg[256], group_arg[256], ua_arg[320],
         browser_arg[256], user_arg[256];
    snprintf(proto_arg, sizeof proto_arg, "--protocol=%s", protocol);
    snprintf(cert_arg,  sizeof cert_arg,  "--servercert=%s", servercert);
    snprintf(group_arg, sizeof group_arg, "--authgroup=%s", group);

    char *p1[24];
    int n = 0;
    p1[n++] = (char *)OPENCONNECT_BIN;
    p1[n++] = proto_arg;
    p1[n++] = cert_arg;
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
        printf("phase 1 (as you):");
        for (int i = 0; p1[i]; i++) printf(" %s", p1[i]);
        printf("\nphase 2 (sudo):   sudo %s %s --cookie-on-stdin"
               " --servercert=<from phase 1> <CONNECT_URL from phase 1>\n",
               OPENCONNECT_BIN, proto_arg);
        return 0;
    }

    /* Run phase 1, capturing its stdout (the COOKIE=... block) while letting
     * its stderr and stdin stay on the terminal (browser prompts, etc.). */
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
        fp = (char *)servercert;          /* fall back to the built-in pin */

    /* --- Phase 2: build the tunnel as root, feeding the cookie on stdin --- */
    char fp_arg[256], resolve_arg[256];
    snprintf(fp_arg, sizeof fp_arg, "--servercert=%s", fp);

    char *p2[28];
    int m = 0;
    p2[m++] = (char *)"sudo";
    p2[m++] = (char *)OPENCONNECT_BIN;
    p2[m++] = proto_arg;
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
    if (WIFEXITED(status2))
        return WEXITSTATUS(status2);
    if (WIFSIGNALED(status2))
        return 128 + WTERMSIG(status2);
    return 1;
}
