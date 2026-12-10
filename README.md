# oc-sso-wrap

AnyConnect is not fun on Linux. This is a tiny, dependency-free launcher around
[OpenConnect](https://www.infradead.org/openconnect/) — the open-source client
that speaks Cisco AnyConnect — for gateways (Cisco ASA) that use Microsoft
SAML single-sign-on. Your gateway's settings are baked in at build time, so
none of them live in this repository (see [Build](#build)).

## Status (not yet connecting)

**Current state: every layer works except the gateway's final authorization.**
The full Microsoft (Entra/Azure AD) SAML login succeeds and the gateway issues a
valid SSO token, but submitting that token always returns
`<error id="24">Authentication failed.</error>`.

This is **not** a bug in any one client — it reproduces identically across four
independent implementations:

| Approach | Result |
| --- | --- |
| openconnect external-browser (HPKE/STRAP), v9.12 and v9.21 | `error 24` |
| openconnect v9.21 + a patch adding `X-AnyConnect-STRAP-Verify` | `error 24` |
| `sso-login.py` — hand-written `single-sign-on-v2` webview, one session, full cookie replay | `error 24` |
| Same, spoofing a Windows User-Agent + device-id | `error 24` |

The official Cisco Secure Client connects fine on the same account from
**Windows and Mac**. Since every Linux client fails the same way after a *successful* login, the most likely
cause is **server-side authorization** — Azure conditional access / device
compliance (managed Win/Mac present a device certificate or PRT so the SAML
assertion carries a "compliant device" claim the gateway requires; an unmanaged
Linux box gets a valid login but an assertion without that claim).

What's needed to get past it (any one):

1. Confirmation from your IT department whether Linux/openconnect is supported and
   what it requires (managed device, client certificate, specific group).
2. The device/user **certificate** the official client presents — feed it to
   openconnect via `--certificate`/`--key`.
3. A capture of the working Mac/Windows client's auth-reply to diff against.

Everything below documents the working plumbing that gets all the way to the
token; only the final authorization is unresolved.

---

It bakes in the things you'd otherwise have to discover and remember every time:

- the **protocol** (`anyconnect`),
- a real **AnyConnect User-Agent** — without it the gateway hides SSO and only
  offers a dead-end password form (see below),
- **external-browser SAML SSO** so you log in with Microsoft like you normally
  do,
- the gateway's **server-certificate pin** (needed when the gateway's cert
  chains to a private CA that isn't in the public trust store),
- the **auth group**, and
- the **two-phase split** that lets the browser run as you while the tunnel runs
  as root.

So connecting becomes one command and a browser login.

## How the gateway actually authenticates

The gateway is a Cisco ASA running the AnyConnect protocol with
Microsoft (Entra/Azure AD) **SAML single-sign-on**. Two catches:

1. The ASA only serves the SSO flow to clients that identify themselves as the
   genuine Cisco AnyConnect app. Stock openconnect, with its own User-Agent,
   instead gets a plain username/password form that authenticates against
   nothing useful and just loops forever. The wrapper spoofs the AnyConnect
   User-Agent so the gateway returns its real flow (`sso-v2-login` /
   `browser-mode=external`).

2. The login happens in an **external browser**, which must run as *you* (to
   reach your display and your saved Microsoft session) — but openconnect needs
   **root** to create the tunnel device. Those conflict, so the wrapper uses
   openconnect's documented two-phase flow:

   - **Phase 1 (as you, no sudo):** `openconnect --authenticate` opens your
     browser; you sign in (with MFA); it prints an auth cookie.
   - **Phase 2 (as root):** `openconnect --cookie-on-stdin` uses that cookie to
     bring the tunnel up.

   You run the wrapper **without** sudo; it asks for your sudo password only for
   phase 2.

A legacy username/password path is still available via `--aaa` for the rare
account that uses it (same two-phase flow, prompting for a password in the
terminal instead of opening a browser), but SSO is the default and the one that
works with SSO-only gateways.

## Requirements (Ubuntu / Debian)

```sh
sudo apt update
sudo apt install openconnect build-essential
```

`openconnect` does the real work; `build-essential` provides `gcc`/`make` to
build this wrapper. Nothing else is needed — the wrapper is a single C file with
no third-party dependencies.

## Build

Pass your gateway's settings to `make`; they're compiled into the binary as
defaults so they never have to be committed:

```sh
make SERVER=vpn.example.edu GROUP=MY_SSO_GROUP SERVERCERT=pin-sha256:...
```

All three are optional. Without `SERVER`, pass `-s HOST` every time you run it;
without `SERVERCERT`, openconnect verifies the certificate normally (see
[Verifying / updating the certificate pin](#verifying--updating-the-certificate-pin)
to derive one). `sso-login.py` reads the same settings from `-s`/`-g`/
`--cert-sha256` or the `OC_SERVER`/`OC_GROUP`/`OC_CERT_SHA256` environment
variables.

Optionally install it system-wide:

```sh
sudo make install        # -> /usr/local/bin/oc-sso-wrap
```

## Use

Run it **without** sudo:

```sh
./oc-sso-wrap
```

Your browser opens to the Microsoft sign-in page. Authenticate (and approve
MFA); the wrapper then asks for your **sudo** password and brings the tunnel up.
Leave the terminal running; press `Ctrl-C` to disconnect.

To pick a specific browser:

```sh
./oc-sso-wrap -b firefox
```

### Legacy username/password (`--aaa`)

Only if your account uses the old AAA path instead of SSO:

```sh
./oc-sso-wrap --aaa -u your.name
```

### Options

```
  -b, --browser CMD      browser to open for SSO  (default: xdg-open)
  -g, --group GROUP      auth group               (default: built-in, if any)
  -s, --server HOST      VPN gateway              (default: built-in, else required)
  -p, --protocol PROTO   openconnect protocol     (default: anyconnect)
  -c, --servercert PIN   server cert pin fallback (default: built-in, if any)
  -A, --useragent STR    HTTP User-Agent          (default: built-in)
      --aaa              use the legacy username/password path instead
  -u, --user USER        username (only used with --aaa)
  -n, --dry-run          print the commands and exit
  -h, --help             help
  -V, --version          version
```

Anything after a `--` is passed straight through to the phase-2 (tunnel)
`openconnect`, e.g.:

```sh
./oc-sso-wrap -- --background
```

## Verifying / updating the certificate pin

The built-in pin changes if the gateway certificate is rotated. To
re-derive it, run:

```sh
openconnect --authenticate vpn.example.edu   # your gateway
```

openconnect prints a line like `--servercert pin-sha256:...`. Pass that value
with `-c`, or rebuild with `make SERVERCERT=pin-sha256:...`.

## License

MIT — see [LICENSE](LICENSE).
