/*
 * oc-sso-wrap -- a tiny, dependency-free launcher around OpenConnect for the
 * Example Org (vpn.example.edu) Cisco AnyConnect VPN.
 *
 * AnyConnect's own client is painful on Linux. OpenConnect speaks the same
 * protocol and is open source, but you have to remember a fistful of flags:
 * the protocol, the server-cert pin (Example Org uses an internal CA that
 * isn't in the public trust store), and the auth group. This wrapper bakes
 * those defaults in and handles the VPN password securely so a connection is
 * a single command:
 *
 *     sudo oc-sso-wrap -u your.name
 *
 * It reads the password straight from the terminal (never the shell history
 * or argv) and feeds it to openconnect over a pipe via --passwd-on-stdin.
 *
 * The gateway also advertises SAML single-sign-on as a fallback; pass --sso
 * to let openconnect drive an external browser for that flow instead.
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
#include <sys/types.h>

#define OC_SSO_WRAP_VERSION "1.0.0"

/* Example Org gateway defaults. Override any of these on the command line. */
#define DEFAULT_SERVER   "vpn.example.edu"
#define DEFAULT_GROUP    "EXAMPLE_SSO"
#define DEFAULT_PROTOCOL "anyconnect"
/*
 * SHA-256 public-key pin of the gateway certificate. Example Org chains its
 * server cert to an internal CA ("Example Org Issuing CA") that is not in the
 * system trust store, so without this pin openconnect would fail verification.
 * Re-derive it any time with:
 *   openconnect --authenticate vpn.example.edu   (it prints the pin)
 */
#define DEFAULT_SERVERCERT "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

#define OPENCONNECT_BIN "openconnect"

static void usage(const char *argv0)
{
    fprintf(stderr,
"oc-sso-wrap %s -- OpenConnect launcher for vpn.example.edu\n"
"\n"
"Usage: sudo %s -u USER [options] [-- openconnect-args...]\n"
"\n"
"Options:\n"
"  -u, --user USER        VPN username (required unless --sso)\n"
"  -g, --group GROUP      auth group              (default: %s)\n"
"  -s, --server HOST      VPN gateway             (default: %s)\n"
"  -p, --protocol PROTO   openconnect protocol    (default: %s)\n"
"  -c, --servercert PIN   server cert pin         (default: built-in)\n"
"      --sso              use SAML external-browser SSO instead of password\n"
"  -b, --browser CMD      browser to open for --sso (default: xdg-open)\n"
"  -n, --dry-run          print the openconnect command and exit\n"
"  -h, --help             this help\n"
"  -V, --version          version\n"
"\n"
"Anything after `--' is passed straight through to openconnect.\n"
"\n"
"openconnect needs root to create the tun device, so run this with sudo.\n"
"The password is read from the terminal and piped to openconnect; it is\n"
"never placed in argv or your shell history.\n",
        OC_SSO_WRAP_VERSION, argv0, DEFAULT_GROUP, DEFAULT_SERVER,
        DEFAULT_PROTOCOL);
}

/* Read a password from the controlling terminal with echo disabled.
 * Returns a malloc'd string the caller must free, or NULL on error. */
static char *read_password(const char *prompt)
{
    char *pw = getpass(prompt); /* reads from /dev/tty, not stdin */
    if (!pw)
        return NULL;
    char *dup = strdup(pw);
    /* Scrub the static buffer getpass() may have left the password in. */
    memset(pw, 0, strlen(pw));
    return dup;
}

int main(int argc, char **argv)
{
    const char *user       = NULL;
    const char *group      = DEFAULT_GROUP;
    const char *server     = DEFAULT_SERVER;
    const char *protocol   = DEFAULT_PROTOCOL;
    const char *servercert = DEFAULT_SERVERCERT;
    const char *browser    = "xdg-open";
    int use_sso = 0, dry_run = 0;

    /* Find a `--` separator: args after it go to openconnect verbatim. */
    int passthrough_at = argc;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) { passthrough_at = i; break; }
    }

    static const struct { const char *s, *l; int has_arg; } opts[] = {
        {"-u","--user",1},{"-g","--group",1},{"-s","--server",1},
        {"-p","--protocol",1},{"-c","--servercert",1},{"-b","--browser",1},
        {0,0,0}
    };
    (void)opts;

    for (int i = 1; i < passthrough_at; i++) {
        const char *a = argv[i];
        #define NEEDARG() do { \
            if (i + 1 >= passthrough_at) { \
                fprintf(stderr, "error: %s requires an argument\n", a); \
                return 2; \
            } \
        } while (0)
        if (!strcmp(a,"-u")||!strcmp(a,"--user"))        { NEEDARG(); user=argv[++i]; }
        else if (!strcmp(a,"-g")||!strcmp(a,"--group"))      { NEEDARG(); group=argv[++i]; }
        else if (!strcmp(a,"-s")||!strcmp(a,"--server"))     { NEEDARG(); server=argv[++i]; }
        else if (!strcmp(a,"-p")||!strcmp(a,"--protocol"))   { NEEDARG(); protocol=argv[++i]; }
        else if (!strcmp(a,"-c")||!strcmp(a,"--servercert")) { NEEDARG(); servercert=argv[++i]; }
        else if (!strcmp(a,"-b")||!strcmp(a,"--browser"))    { NEEDARG(); browser=argv[++i]; }
        else if (!strcmp(a,"--sso"))                         { use_sso=1; }
        else if (!strcmp(a,"-n")||!strcmp(a,"--dry-run"))    { dry_run=1; }
        else if (!strcmp(a,"-h")||!strcmp(a,"--help"))       { usage(argv[0]); return 0; }
        else if (!strcmp(a,"-V")||!strcmp(a,"--version"))    { printf("oc-sso-wrap %s\n", OC_SSO_WRAP_VERSION); return 0; }
        else { fprintf(stderr, "error: unknown option '%s' (try --help)\n", a); return 2; }
        #undef NEEDARG
    }

    if (!use_sso && !user) {
        fprintf(stderr, "error: --user is required (or use --sso)\n\n");
        usage(argv[0]);
        return 2;
    }

    if (geteuid() != 0 && !dry_run)
        fprintf(stderr,
            "warning: not running as root; openconnect will likely fail to "
            "create the tun device. Re-run with sudo.\n");

    /* Build the openconnect argv. */
    char proto_arg[64], cert_arg[256], group_arg[256], user_arg[256], browser_arg[256];
    snprintf(proto_arg,  sizeof proto_arg,  "--protocol=%s", protocol);
    snprintf(cert_arg,   sizeof cert_arg,   "--servercert=%s", servercert);
    snprintf(group_arg,  sizeof group_arg,  "--authgroup=%s", group);

    char *oc_argv[24];
    int n = 0;
    oc_argv[n++] = (char *)OPENCONNECT_BIN;
    oc_argv[n++] = proto_arg;
    oc_argv[n++] = cert_arg;
    oc_argv[n++] = group_arg;
    if (user) {
        snprintf(user_arg, sizeof user_arg, "--user=%s", user);
        oc_argv[n++] = user_arg;
    }
    if (use_sso) {
        snprintf(browser_arg, sizeof browser_arg, "--external-browser=%s", browser);
        oc_argv[n++] = browser_arg;
    } else {
        oc_argv[n++] = (char *)"--passwd-on-stdin";
    }
    /* user-supplied passthrough args */
    for (int i = passthrough_at + 1; i < argc && n < 22; i++)
        oc_argv[n++] = argv[i];
    oc_argv[n++] = (char *)server;
    oc_argv[n] = NULL;

    if (dry_run) {
        printf("would exec:");
        for (int i = 0; oc_argv[i]; i++) printf(" %s", oc_argv[i]);
        printf("%s\n", use_sso ? "" : "   (password piped on stdin)");
        return 0;
    }

    if (use_sso) {
        /* No password: hand off entirely to openconnect's SSO handling. */
        execvp(OPENCONNECT_BIN, oc_argv);
        fprintf(stderr, "error: failed to exec %s: %s\n",
                OPENCONNECT_BIN, strerror(errno));
        return 127;
    }

    /* Password path: read it from the tty, then feed it to openconnect's
     * stdin so it never appears in argv or the process list. */
    char *pw = read_password("VPN password: ");
    if (!pw) {
        fprintf(stderr, "error: could not read password\n");
        return 1;
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        fprintf(stderr, "error: pipe: %s\n", strerror(errno));
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "error: fork: %s\n", strerror(errno));
        return 1;
    }

    if (pid == 0) {
        /* child: openconnect reads the password from stdin */
        close(pipefd[1]);
        if (dup2(pipefd[0], STDIN_FILENO) < 0) _exit(127);
        close(pipefd[0]);
        execvp(OPENCONNECT_BIN, oc_argv);
        fprintf(stderr, "error: failed to exec %s: %s\n",
                OPENCONNECT_BIN, strerror(errno));
        _exit(127);
    }

    /* parent: write the password line, then scrub and wait */
    close(pipefd[0]);
    size_t len = strlen(pw);
    if (write(pipefd[1], pw, len) != (ssize_t)len ||
        write(pipefd[1], "\n", 1) != 1) {
        /* openconnect may have already taken what it needs; not fatal */
    }
    memset(pw, 0, len);
    free(pw);
    close(pipefd[1]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;

    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    return 1;
}
