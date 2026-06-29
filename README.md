# oc-sso-wrap

AnyConnect is not fun on Linux. This is a tiny, dependency-free launcher around
[OpenConnect](https://www.infradead.org/openconnect/) — the open-source client
that speaks Cisco AnyConnect — preconfigured for **Example Org's VPN**
(`vpn.example.edu`).

It bakes in the three things you'd otherwise have to remember every time:

- the **protocol** (`anyconnect`),
- the gateway's **server-certificate pin** (Example Org uses an internal CA that
  isn't in the public trust store, so verification fails without it), and
- the **auth group** (`EXAMPLE_SSO`).

So connecting becomes one command. openconnect prompts for the password itself
(echo off, never in `argv` or your shell history), and because it owns the
terminal it also handles retries and any second-factor / challenge prompts the
gateway returns.

## How the gateway actually authenticates

`vpn.example.edu` is a Cisco ASA running the AnyConnect protocol. It offers a
single auth group, `EXAMPLE_SSO`, which presents a **username + password** form
(authenticated against the directory). The gateway *also* advertises SAML
single-sign-on as a fallback (`--sso` below). Username/password is the default
path and the one most people want.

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
sudo ./oc-sso-wrap -u your.name
```

You'll be prompted for your VPN password, and the tunnel comes up. Leave it
running; press `Ctrl-C` to disconnect.

### SAML single-sign-on (fallback)

If you'd rather authenticate in a browser via the gateway's SSO flow:

```sh
sudo ./oc-sso-wrap --sso -b firefox
```

This hands the SAML exchange to openconnect's external-browser support.

### Options

```
  -u, --user USER        VPN username (required unless --sso)
  -g, --group GROUP      auth group              (default: EXAMPLE_SSO)
  -s, --server HOST      VPN gateway             (default: vpn.example.edu)
  -p, --protocol PROTO   openconnect protocol    (default: anyconnect)
  -c, --servercert PIN   server cert pin         (default: built-in)
      --sso              use SAML external-browser SSO instead of password
  -b, --browser CMD      browser to open for --sso (default: xdg-open)
  -n, --dry-run          print the openconnect command and exit
  -h, --help             help
  -V, --version          version
```

Anything after a `--` is passed straight through to `openconnect`, e.g.:

```sh
sudo ./oc-sso-wrap -u your.name -- --background --pid-file /run/oc.pid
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
