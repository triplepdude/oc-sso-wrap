/*
 * oc-sso-wrap -- a tiny, dependency-free launcher around OpenConnect for the
 * Example Org (vpn.example.edu) Cisco AnyConnect VPN.
 *
 * AnyConnect's own client is painful on Linux. OpenConnect speaks the same
 * protocol and is open source, but connecting to Example Org takes a fistful of
 * flags that aren't obvious:
 *
 *   - the gateway uses Microsoft (Entra/Azure AD) SAML single-sign-on, but it
 *     only OFFERS the SSO flow when the client identifies itself as the real
 *     Cisco AnyConnect app. Plain openconnect gets a (dead-end) password form
 *     instead, so we must spoof the AnyConnect User-Agent.
 *   - the SSO is "external browser" mode: the login happens in your real
 *     browser, and openconnect captures the SAML token when it redirects back.
 *   - the server cert chains to Example Org's internal CA (not in the public
 *     trust store), so its public-key must be pinned.
 *   - the auth group is EXAMPLE_SSO.
 *
 * This wrapper bakes all of that in, so connecting is one command:
 *
 *     sudo oc-sso-wrap            # opens your browser for Microsoft SSO
 *
 * A legacy username/password path (the gateway's AAA fallback) is available
 * with --aaa for the rare account that uses it.
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#define OC_SSO_WRAP_VERSION "2.0.0"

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
"Usage: sudo %s [options] [-- openconnect-args...]\n"
"\n"
"By default it opens your browser for Microsoft (SAML) single-sign-on.\n"
"\n"
"Options:\n"
"  -b, --browser CMD      browser to open for SSO  (default: %s)\n"
"  -g, --group GROUP      auth group               (default: %s)\n"
"  -s, --server HOST      VPN gateway              (default: %s)\n"
"  -p, --protocol PROTO   openconnect protocol     (default: %s)\n"
"  -c, --servercert PIN   server cert pin          (default: built-in)\n"
"  -A, --useragent STR    HTTP User-Agent          (default: built-in)\n"
"      --aaa              use the legacy username/password path instead\n"
"  -u, --user USER        username (only used with --aaa)\n"
"  -n, --dry-run          print the openconnect command and exit\n"
"  -h, --help             this help\n"
"  -V, --version          version\n"
"\n"
"Anything after `--' is passed straight through to openconnect.\n"
"\n"
"openconnect needs root to create the tun device, so run this with sudo.\n",
        OC_SSO_WRAP_VERSION, argv0, "xdg-open", DEFAULT_GROUP, DEFAULT_SERVER,
        DEFAULT_PROTOCOL);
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

    /* Find a `--' separator: args after it go to openconnect verbatim. */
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

    /*
     * The AnyConnect User-Agent is what makes the gateway offer SSO. In --aaa
     * mode we deliberately want the plain password form, so drop the spoof
     * unless the user explicitly set one.
     */
    if (use_aaa && !ua_set)
        useragent = NULL;

    if (use_aaa && !user) {
        fprintf(stderr, "error: --aaa requires --user\n\n");
        usage(argv[0]);
        return 2;
    }

    if (geteuid() != 0 && !dry_run)
        fprintf(stderr,
            "warning: not running as root; openconnect will likely fail to "
            "create the tun device. Re-run with sudo.\n");

    /* Build the openconnect argv. */
    char proto_arg[64], cert_arg[256], group_arg[256], ua_arg[320],
         browser_arg[256], user_arg[256];
    snprintf(proto_arg, sizeof proto_arg, "--protocol=%s", protocol);
    snprintf(cert_arg,  sizeof cert_arg,  "--servercert=%s", servercert);
    snprintf(group_arg, sizeof group_arg, "--authgroup=%s", group);

    char *oc_argv[24];
    int n = 0;
    oc_argv[n++] = (char *)OPENCONNECT_BIN;
    oc_argv[n++] = proto_arg;
    oc_argv[n++] = cert_arg;
    oc_argv[n++] = group_arg;
    if (useragent) {
        snprintf(ua_arg, sizeof ua_arg, "--useragent=%s", useragent);
        oc_argv[n++] = ua_arg;
    }
    if (use_aaa) {
        snprintf(user_arg, sizeof user_arg, "--user=%s", user);
        oc_argv[n++] = user_arg;
    } else {
        snprintf(browser_arg, sizeof browser_arg, "--external-browser=%s", browser);
        oc_argv[n++] = browser_arg;
    }
    /* user-supplied passthrough args */
    for (int i = passthrough_at + 1; i < argc && n < 22; i++)
        oc_argv[n++] = argv[i];
    oc_argv[n++] = (char *)server;
    oc_argv[n] = NULL;

    if (dry_run) {
        printf("would exec:");
        for (int i = 0; oc_argv[i]; i++) printf(" %s", oc_argv[i]);
        printf("\n");
        return 0;
    }

    /*
     * Hand off to openconnect. In SSO mode it opens the browser and waits for
     * the SAML token; in --aaa mode it owns the terminal and prompts for the
     * password (and any retries) itself.
     */
    execvp(OPENCONNECT_BIN, oc_argv);
    fprintf(stderr, "error: failed to exec %s: %s\n",
            OPENCONNECT_BIN, strerror(errno));
    return 127;
}
