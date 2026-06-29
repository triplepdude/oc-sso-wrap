# oc-sso-wrap

AnyConnect is not fun on Linux. This is a tiny, dependency-free launcher around
[OpenConnect](https://www.infradead.org/openconnect/) — the open-source client
that speaks Cisco AnyConnect — preconfigured for **Example Org's VPN**
(`vpn.example.edu`).

It bakes in the things you'd otherwise have to discover and remember every time:

- the **protocol** (`anyconnect`),
- a real **AnyConnect User-Agent** — without it the gateway hides SSO and only
  offers a dead-end password form (see below),
- **external-browser SAML SSO** so you log in with Microsoft like you normally
  do,
- the gateway's **server-certificate pin** (Example Org uses an internal CA that
  isn't in the public trust store, so verification fails without it), and
- the **auth group** (`EXAMPLE_SSO`).

So connecting becomes one command and a browser login.

## How the gateway actually authenticates

`vpn.example.edu` is a Cisco ASA running the AnyConnect protocol with
Microsoft (Entra/Azure AD) **SAML single-sign-on**. The catch: the ASA only
serves the SSO flow to clients that identify themselves as the genuine Cisco
AnyConnect app. Stock openconnect, with its own User-Agent, instead gets a
plain username/password form that authenticates against nothing useful and just
loops forever.

This wrapper spoofs the AnyConnect User-Agent, which makes the gateway return
its real flow (`sso-v2-login` / `browser-mode=external`). openconnect then opens
your browser to the Microsoft login, you authenticate (with MFA), and the SAML
token is handed back to openconnect to bring up the tunnel.

A legacy username/password path is still available via `--aaa` for the rare
account that uses it, but SSO is the default and the one that works for West
Point.

## Requirements (Ubuntu / Debian)

```sh
sudo apt update
sudo apt install openconnect build-essential
```

`openconnect` does the real work; `build-essential` provides `gcc`/`make` to
build this wrapper. Nothing else is needed — the wrapper is a single C file with
no third-party dependencies.

## Build

```sh
make
```

Optionally install it system-wide:

```sh
sudo make install        # -> /usr/local/bin/oc-sso-wrap
```

## Use

openconnect needs root to create the tunnel device, so run with `sudo`:

```sh
sudo ./oc-sso-wrap
```

Your browser opens to the Microsoft sign-in page. Authenticate (and approve
MFA); the tunnel comes up automatically. Leave the terminal running; press
`Ctrl-C` to disconnect.

If `sudo` launches the browser as root or not at all, pick the browser
explicitly:

```sh
sudo ./oc-sso-wrap -b firefox
```

### Legacy username/password (`--aaa`)

Only if your account uses the old AAA path instead of SSO:

```sh
sudo ./oc-sso-wrap --aaa -u your.name
```

### Options

```
  -b, --browser CMD      browser to open for SSO  (default: xdg-open)
  -g, --group GROUP      auth group               (default: EXAMPLE_SSO)
  -s, --server HOST      VPN gateway              (default: vpn.example.edu)
  -p, --protocol PROTO   openconnect protocol     (default: anyconnect)
  -c, --servercert PIN   server cert pin          (default: built-in)
  -A, --useragent STR    HTTP User-Agent          (default: built-in)
      --aaa              use the legacy username/password path instead
  -u, --user USER        username (only used with --aaa)
  -n, --dry-run          print the openconnect command and exit
  -h, --help             help
  -V, --version          version
```

Anything after a `--` is passed straight through to `openconnect`, e.g.:

```sh
sudo ./oc-sso-wrap -- --background --pid-file /run/oc.pid
```

## Verifying / updating the certificate pin

The built-in pin can change if Example Org rotates the gateway certificate. To
re-derive it, run:

```sh
openconnect --authenticate vpn.example.edu
```

openconnect prints a line like `--servercert pin-sha256:...`. Pass that value
with `-c`, or update `DEFAULT_SERVERCERT` in `oc-sso-wrap.c` and rebuild.

## License

MIT — see [LICENSE](LICENSE).
