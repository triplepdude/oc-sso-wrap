#!/usr/bin/python3
"""
sso-login.py -- get a Cisco AnyConnect connection cookie for an ASA gateway
via Microsoft (SAML) single-sign-on, done ENTIRELY inside one WebKitGTK session.

Why one session: the gateway binds the SSO token to the exact session (cookies
+ CSRF + User-Agent) that performed the SAML login. openconnect's
external-browser flow (separate browser) and a split Python-init/webview-SAML
flow both submit the token from a *different* session, so the gateway returns
"Authentication failed" (error 24) even though the token is valid. The real
AnyConnect client does init + SAML + token-submit all in one session; so do we:

  1. Load the gateway origin in a webview whose User-Agent is spoofed to
     AnyConnect, then run the AnyConnect "init" POST via a same-origin request
     -> read back the <sso-v2-login> URL and <opaque> block.
  2. Navigate the same webview to that URL; you log in to Microsoft (+MFA).
     The gateway sets the plaintext acSamlv2Token cookie.
  3. From the returned same-origin page, run the "auth-reply" POST (carrying the
     whole cookie jar automatically) submitting the token.
  4. Read the resulting "webvpn" connection cookie and print it for openconnect:
         COOKIE=webvpn=...
         SERVER=https://vpn.example.edu

Site settings are not committed; pass them as options or environment variables:
    -s / OC_SERVER   gateway host            (required)
    -g / OC_GROUP    auth group              (optional)
    --cert-sha256 / OC_CERT_SHA256  SHA-256 of the gateway's leaf cert (optional
                     but recommended: WebKit can't pin, so this is checked first)

Run with the SYSTEM python (needs gi/WebKit2): /usr/bin/python3, as your user.
Deps: python3-gi, gir1.2-webkit2-4.1 (stock Ubuntu/GNOME).
"""

import os
import sys
import ssl
import json
import hashlib
import argparse
import http.client
import xml.etree.ElementTree as ET

DEFAULT_SERVER = os.environ.get("OC_SERVER", "")
DEFAULT_GROUP = os.environ.get("OC_GROUP", "")
# Present as the Windows client (the gateway/Azure side may authorize by
# platform; the real client that works for this account is on Windows).
DEFAULT_UA = "AnyConnect Windows 4.10.05111"
DEFAULT_DEVICE = "win"
DEFAULT_CERT_SHA256 = os.environ.get("OC_CERT_SHA256", "")


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def verify_pin(host, expected_sha256):
    """Quick TLS-pin check before we hand the session to WebKit (which can't
    pin). Confirms we're really talking to the real gateway."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(host, 443, context=ctx, timeout=30)
    conn.connect()
    der = conn.sock.getpeercert(binary_form=True)
    conn.close()
    got = hashlib.sha256(der).hexdigest()
    if got != expected_sha256.lower().replace(":", ""):
        raise SystemExit(
            f"FATAL: gateway cert SHA-256 mismatch (possible MITM)\n"
            f"  expected {expected_sha256}\n  got      {got}"
        )


def strip_ns(elem):
    for e in elem.iter():
        if "}" in e.tag:
            e.tag = e.tag.split("}", 1)[1]
    return elem


def init_xml(host, group, ver, device=DEFAULT_DEVICE):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<config-auth client="vpn" type="init" aggregate-auth-version="2">'
        f"<version who=\"vpn\">{ver}</version>"
        f"<device-id>{device}</device-id>"
        "<capabilities><auth-method>single-sign-on-v2</auth-method></capabilities>"
        f"<group-access>https://{host}/</group-access>"
        + (f"<group-select>{group}</group-select>" if group else "")
        + "</config-auth>"
    )


def auth_reply_xml(group, opaque_xml, token, ver, device=DEFAULT_DEVICE):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<config-auth client="vpn" type="auth-reply" aggregate-auth-version="2">'
        f"<version who=\"vpn\">{ver}</version>"
        f"<device-id>{device}</device-id>"
        f"{opaque_xml}"
        f"<auth><sso-token>{token}</sso-token></auth>"
        + (f"<group-select>{group}</group-select>" if group else "")
        + "</config-auth>"
    )


def xhr_post(host, body):
    """JS that does a synchronous same-origin POST and returns the response."""
    return (
        "(function(){try{"
        "var x=new XMLHttpRequest();"
        f"x.open('POST','https://{host}/',false);"
        "x.setRequestHeader('Content-Type','application/xml; charset=utf-8');"
        "x.setRequestHeader('X-Aggregate-Auth','1');"
        "x.setRequestHeader('X-Transcend-Version','1');"
        f"x.send({json.dumps(body)});"
        "return x.responseText;"
        "}catch(e){return 'XHRERROR:'+e;}})()"
    )


def main():
    ap = argparse.ArgumentParser(description="AnyConnect SAML SSO cookie grabber")
    ap.add_argument("-s", "--server", default=DEFAULT_SERVER)
    ap.add_argument("-g", "--group", default=DEFAULT_GROUP)
    ap.add_argument("-A", "--useragent", default=DEFAULT_UA)
    ap.add_argument("--cert-sha256", default=DEFAULT_CERT_SHA256)
    args = ap.parse_args()
    if not args.server:
        ap.error("no gateway set: pass -s HOST or set OC_SERVER")
    host = args.server
    ver = args.useragent.split()[-1]

    if args.cert_sha256:
        log(f"[*] pin-checking {host} ...")
        verify_pin(host, args.cert_sha256)
    else:
        log("[!] no --cert-sha256 given: gateway certificate NOT verified")

    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import Gtk, WebKit2, GLib

    st = {"phase": "init", "login": None, "opaque": None,
          "cookie_name": "acSamlv2Token", "err_name": "acSamlv2Error",
          "webvpn": None, "error": None}

    ctx = WebKit2.WebContext.get_default()
    ctx.set_tls_errors_policy(WebKit2.TLSErrorsPolicy.IGNORE)
    cookiemgr = ctx.get_cookie_manager()

    win = Gtk.Window()
    win.set_default_size(540, 760)
    win.set_title("VPN sign-in")
    view = WebKit2.WebView()
    view.get_settings().set_user_agent(args.useragent)
    win.add(view)

    def finish():
        try:
            Gtk.main_quit()
        except Exception:
            pass

    def fail(msg):
        st["error"] = msg
        finish()

    def eval_js(script, cb):
        def done(view, res):
            try:
                val = view.evaluate_javascript_finish(res)
                cb(val.to_string() if val else None)
            except Exception as e:
                fail(f"JS eval failed: {e}")
        view.evaluate_javascript(script, -1, None, None, None, done)

    def on_host_origin():
        uri = view.get_uri() or ""
        return uri.startswith(f"https://{host}/")

    # ---- phase 1: init ----
    def do_init():
        st["phase"] = "initing"
        eval_js(xhr_post(host, init_xml(host, args.group, ver)), got_init)

    def got_init(resp):
        if not resp or resp.startswith("XHRERROR:"):
            return fail(f"init request failed: {resp}")
        try:
            root = strip_ns(ET.fromstring(resp))
        except Exception as e:
            return fail(f"init parse failed: {e}\n{resp[:400]}")
        login = root.findtext(".//sso-v2-login")
        opaque = root.find(".//opaque")
        if login is None or opaque is None:
            return fail(f"init: no sso-v2-login\n{resp[:400]}")
        st["login"] = login
        st["opaque"] = ET.tostring(opaque, encoding="unicode")
        st["cookie_name"] = root.findtext(".//sso-v2-token-cookie-name") or st["cookie_name"]
        st["err_name"] = root.findtext(".//sso-v2-error-cookie-name") or st["err_name"]
        log("    sso-v2-login:", login[:90])
        log("[*] complete the Microsoft login in the window...")
        st["phase"] = "saml"
        view.load_uri(login)

    # ---- phase 2/3: detect token, then auth-reply ----
    def check_token():
        if st["phase"] != "saml" or not on_host_origin():
            return
        cookiemgr.get_cookies(f"https://{host}/", None, on_cookies)

    def on_cookies(cm, res):
        try:
            lst = cm.get_cookies_finish(res)
        except Exception:
            return
        jar = {c.get_name(): c.get_value() for c in (lst or [])}
        if jar.get(st["err_name"]):
            return fail(f"SAML error cookie: {jar[st['err_name']]}")
        tok = jar.get(st["cookie_name"])
        if not tok:
            return  # not logged in yet
        st["phase"] = "replying"
        log(f"    got {st['cookie_name']} ({len(tok)} chars); submitting token...")
        eval_js(xhr_post(host, auth_reply_xml(args.group, st["opaque"], tok, ver)),
                got_reply)

    def got_reply(resp):
        if not resp or resp.startswith("XHRERROR:"):
            return fail(f"auth-reply failed: {resp}")
        try:
            root = strip_ns(ET.fromstring(resp))
        except Exception as e:
            return fail(f"auth-reply parse failed: {e}\n{resp[:400]}")
        err = root.findtext(".//error")
        if err:
            return fail(f"gateway rejected token: {err}\n--- full response ---\n{resp}")
        st["_session_token"] = root.findtext(".//session-token")
        # The webvpn cookie should now be in the jar.
        cookiemgr.get_cookies(f"https://{host}/", None, on_final)

    def on_final(cm, res):
        try:
            lst = cm.get_cookies_finish(res)
        except Exception:
            lst = []
        jar = {c.get_name(): c.get_value() for c in (lst or [])}
        if jar.get("webvpn"):
            st["webvpn"] = "webvpn=" + jar["webvpn"]
        elif st.get("_session_token"):
            st["webvpn"] = "webvpn=" + st["_session_token"]
        finish()

    def on_load(view, event):
        if event == WebKit2.LoadEvent.FINISHED:
            if st["phase"] == "init" and on_host_origin():
                do_init()
            elif st["phase"] == "saml":
                check_token()

    def poll():
        if st["webvpn"] or st["error"]:
            return False
        if st["phase"] == "saml":
            check_token()
        return True

    view.connect("load-changed", on_load)
    win.connect("destroy", lambda *_: finish())
    GLib.timeout_add(800, poll)

    log(f"[*] loading {host} ...")
    view.load_uri(f"https://{host}/")
    win.show_all()
    Gtk.main()

    if st["error"]:
        raise SystemExit(st["error"])
    if not st["webvpn"]:
        raise SystemExit("no connection cookie obtained (closed too early?)")
    print(f"COOKIE={st['webvpn']}")
    print(f"SERVER=https://{host}")
    log("[*] OK: got connection cookie")


if __name__ == "__main__":
    main()
