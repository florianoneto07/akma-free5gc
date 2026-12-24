#!/usr/bin/env python3
"""Tests of CAPIF in operation: the CAPIF core function and the NEF as API
exposing function.

A second API invoker, independent of the Go code of this repository: raw
HTTP/1.1 requests over mutual TLS (module ssl), at the CAPIF core function and
at the NEF with the certificate of the onboarding, and the OpenSSL command line for its
key pair. It onboards with the onboarding credential, discovers the AKMA
API, obtains the security method and an access token, requests K_AF through
the NEF with the token, and offboards at the end. A third API invoker checks
that the access token and the certificate are of the same API invoker. The
expected answers come from TS 29.222 cl. 5.2, 5.5, 5.6 and 6.2.2.2, TS 33.122
cl. 6.1, 6.3, 6.5.2.3, 6.8 and Annex C, TS 33.310 cl. 6.3.1, TS 29.522 cl. 7.2
and TS 33.535 cl. 6.3.

With --capif5, it is also the API management function of the provider of the
NEF (TS 23.222 cl. 6.3.6): it subscribes to CAPIF events at CAPIF-5 with the
certificate capif-mgmt of the CA of the operator (TS 33.122 cl. 6.6), serves
their notifications on port 8092 of this machine (TS 29.222 cl. 5.4 and 8.3),
and deletes its subscriptions at the end: CP22 to CP26. Two more test API
invokers then have their authorization revoked (TS 23.222 cl. 8.23), one by
the NEF past its usage limit, the other by the API management function, with
the notifications of the CCF to the API invokers served on port 8091 of this
machine (TS 29.222 cl. 8.5.3.2): CP27 to CP29. Last, it queries at CAPIF-5 the
logs of the K_AF requests of the first API invoker, which the NEF sends to the
CCF (TS 23.222 cl. 8.19; TS 29.222 cl. 5.9 and 8.8), and checks the
notifications of these invocations (TS 29.222 cl. 8.3.4.3.3): CP32 to CP34,
and CP35.audit.

Usage: capif_api.py [--capif5 <CCF name:port of CAPIF-5>]
                    <CCF host:port> <CA of the CCF> <onboarding credential file>
                    <NEF host:port> <AAnF host:port> <registered A-KID> <API invoker ID of the AF>
                    <directory of the certificates of the SBI>
                    [<A-KID with an External Identifier for af6> <that External Identifier>
                     <A-KID of a UE with an MSISDN only>]
With the last three arguments, it also checks the GPSI (external ID) of the UE
through the NEF (TS 33.535 cl. 6.3 step 5): M10 to M13.
Prints one PASS, FAIL or SKIP line per test; exits 1 when any fails. No key,
secret, credential or token is printed.
"""
import base64
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid

AF_ID = "af1.akma.example.FF00000001"
# In the policy of the NEF, outside the profile of the API invoker.
AF_ID_OUTSIDE_PROFILE = "af3.akma.example.FF00000001"
# In the profile of the API invoker, outside the policy of the NEF.
AF_ID_OUTSIDE_POLICY = "af4.akma.example.FF00000001"
# With the GPSI policy of the NEF (gpsi: true in nefcfg.yaml).
AF_ID_GPSI = "af6.akma.example.FF00000001"
AEF_ID = "nef-aef"
SCOPE = "3gpp#nef-aef:3gpp-akma"
# This machine: the notifications of the CCF to the API invoker (TS 29.222
# cl. 8.5.3.2) and to the API management function (cl. 8.3.3) go there; the
# host is in the certificate of the API invoker (TS 33.122 cl. 6.3.1.1).
HOST = "192.168.16.129"
INVOKER_PORT = 8091
INVOKER_PATH = "/capif/notify"
NOTIFY = f"https://{HOST}:{INVOKER_PORT}{INVOKER_PATH}"
# The API management function of the provider of the NEF (providers of
# ccfcfg.yaml) and where its notifications go.
MGMT_ID = "nef-mgmt"
MGMT_PORT = 8092
MGMT_PATH = "/capif/events"
MGMT_NOTIFY = f"https://{HOST}:{MGMT_PORT}{MGMT_PATH}"
# The name of the CCF in the certificates of the CA of the operator.
CCF_NAME = "ccf.5gc.mnc093.mcc208.3gppnetwork.org"
# The events of CP22: the three of the API invokers and the two of the API
# invocations (TS 29.222 cl. 8.3.4.3.3).
MGMT_EVENTS = ["API_INVOKER_ONBOARDED", "API_INVOKER_OFFBOARDED", "API_INVOKER_AUTHORIZATION_REVOKED",
               "SERVICE_API_INVOCATION_SUCCESS", "SERVICE_API_INVOCATION_FAILURE"]
# How long a notification may take to come.
NOTICE_WAIT = 10
# capif.usageLimit of nefcfg.yaml: the K_AF requests of an API invoker that
# the NEF serves in a minute (TS 23.222 cl. 8.23.1).
USAGE_LIMIT = 20
# capif.invokerCrlMaxAge of nefcfg.yaml, plus a margin: how long the NEF may
# still use the CRL it fetched before an API invoker offboarded.
CRL_WAIT = 7
# How far the clock of the free5GC host may be from the one of this machine,
# for the time range of the audit (CP32).
CLOCK_MARGIN = 30

failures = 0


def report(tid, desc, ok, got):
    global failures
    if ok:
        print(f"PASS {tid} {desc}: {got}")
    else:
        failures += 1
        print(f"FAIL {tid} {desc}: got {got}")
    sys.stdout.flush()


def skip(tid, desc, why):
    print(f"SKIP {tid} {desc}: {why}")
    sys.stdout.flush()


def as_json(data):
    try:
        return json.loads(data)
    except ValueError:
        return {}


def split(hostport):
    host, port = hostport.rsplit(":", 1)
    return host, int(port)


def tls_request(ctx, hostport, method, path, body=b"", headers=None):
    conn = http.client.HTTPSConnection(*split(hostport), context=ctx, timeout=30)
    conn.request(method, path, body=body, headers=headers or {})
    rsp = conn.getresponse()
    data = rsp.read()
    conn.close()
    return rsp.status, {k.lower(): v for k, v in rsp.getheaders()}, data


def refused(call):
    """Whether a request is refused in TLS: an alert, and no HTTP answer."""
    try:
        s = call()[0]
    except (ssl.SSLError, OSError, http.client.HTTPException) as e:
        return True, type(e).__name__
    return False, f"HTTP {s}"


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, text=True)


def ocsp_status(cert, ca):
    """The status of a certificate of the CA of the CCF at the OCSP responder
    of its authority information access (TS 33.310 cl. 6.1b; RFC 6960), asked
    by OpenSSL: a SHA-256 CertID, without nonce, the response checked with the
    CA. The output of OpenSSL on one line."""
    url = openssl("x509", "-in", cert, "-noout", "-ocsp_uri").stdout.strip()
    if not url.startswith("http://"):
        return f"no OCSP responder in the AIA ({url!r})"
    r = openssl("ocsp", "-sha256", "-no_nonce", "-issuer", ca, "-cert", cert, "-url", url, "-CAfile", ca)
    return " ".join((r.stderr + " " + r.stdout).split())


def crl_point(cert, ca):
    """The CRL distribution points of a certificate of the CA of the CCF, as
    openssl x509 -text prints them, checked: one point, with the name by LDAPv3
    of the entry of the CA in the directory of the revocation service and then
    the one by HTTP (TS 33.310 cl. 6.1a; RFC 5280 cl. 4.2.1.13; RFC 4516). The
    names and "one point, ldap:// then http://", or what differs."""
    text = openssl("x509", "-in", cert, "-noout", "-text").stdout.splitlines()
    points, on = [], False
    for line in text:
        if "X509v3 CRL Distribution Points:" in line:
            on = True
            continue
        if not on or not line.strip():
            continue
        if len(line) - len(line.lstrip()) < 16:
            break
        if line.strip() == "Full Name:":
            points.append([])
        elif line.strip().startswith("URI:") and points:
            points[-1].append(line.strip()[4:])
    dn = openssl("x509", "-in", ca, "-noout", "-subject", "-nameopt", "RFC2253").stdout.strip()
    dn = dn.removeprefix("subject=").strip()
    if len(points) != 1 or len(points[0]) != 2:
        return f"{len(points)} points: {points}"
    ldap, web = (urllib.parse.urlsplit(n) for n in points[0])
    if ldap.scheme != "ldap" or web.scheme != "http":
        return f"not ldap:// then http://: {points[0]}"
    if urllib.parse.unquote(ldap.path[1:]) != dn or ldap.query != "certificateRevocationList;binary":
        return f"not the entry {dn!r} with certificateRevocationList;binary: {points[0][0]}"
    return f"one point, ldap:// then http://: {' '.join(points[0])}"


class Invoker:
    """The API invoker: its key pair, certificate and onboarding secret."""

    def __init__(self, ccf, ca, workdir):
        self.ccf, self.ca, self.dir = ccf, ca, workdir
        self.key = os.path.join(workdir, "invoker.key")
        self.cert = os.path.join(workdir, "invoker.pem")
        self.id = ""
        self.secret = ""
        # Whether it has a security context at the AEF: only then is its
        # offboarding notified to the AEF and to the API management function
        # (TS 33.122 cl. 6.8 step 7).
        self.secured = False
        # The times before its first and after its last K_AF request with an
        # access token of the CCF, for the audit (CP32).
        self.logged = None
        if openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.key).returncode:
            sys.exit("openssl genpkey failed")
        os.chmod(self.key, 0o600)
        self.public_key = openssl("pkey", "-in", self.key, "-pubout").stdout

    def request(self, method, path, body=b"", headers=None, cert=True):
        """CAPIF-1e: TLS with the CA of the CCF, and the client certificate when cert."""
        ctx = ssl.create_default_context(cafile=self.ca)
        if cert:
            ctx.load_cert_chain(self.cert, self.key)
        conn = http.client.HTTPSConnection(*split(self.ccf), context=ctx, timeout=30)
        conn.request(method, path, body=body, headers=headers or {})
        rsp = conn.getresponse()
        data = rsp.read()
        conn.close()
        return rsp.status, {k.lower(): v for k, v in rsp.getheaders()}, data

    def nef_tls(self, sba):
        """CAPIF-2e: the CA of the operator, and the certificate of the onboarding
        (TS 33.122 cl. 6.5.2.3 step 5)."""
        ctx = ssl.create_default_context(cafile=f"{sba}/sba-ca.pem")
        ctx.load_cert_chain(self.cert, self.key)
        return ctx

    def onboard(self, credential):
        headers = {"Content-Type": "application/json"}
        if credential:
            headers["Authorization"] = "Bearer " + credential
        body = {"onboardingInformation": {"apiInvokerPublicKey": self.public_key},
                "notificationDestination": NOTIFY, "apiInvokerInformation": "capif_api.py",
                "supportedFeatures": "0"}
        return self.request("POST", "/api-invoker-management/v1/onboardedInvokers", json.dumps(body).encode(),
                            headers, cert=False)

    def enrol(self, credential):
        """Onboarding (TS 33.122 cl. 6.1): keeps the identifier, the secret and the certificate."""
        s, h, d = self.onboard(credential)
        rsp = as_json(d)
        info = rsp.get("onboardingInformation", {})
        self.id, self.secret = rsp.get("apiInvokerId", ""), info.get("onboardingSecret", "")
        with open(self.cert, "w") as f:
            f.write(info.get("apiInvokerCertificate", ""))
        return s, h

    def security_method(self):
        """OAUTH at the NEF (TS 29.222 cl. 5.6.2.2)."""
        body = {"securityInfo": [{"aefId": AEF_ID, "prefSecurityMethods": ["OAUTH"]}],
                "notificationDestination": NOTIFY}
        s, h, d = self.request("PUT", f"/capif-security/v1/trustedInvokers/{self.id}", json.dumps(body).encode(),
                               {"Content-Type": "application/json"})
        self.secured = self.secured or s in (200, 201)
        return s, h, d

    def check_authentication(self, ctx, nef):
        """check-authentication at the NEF (TS 29.222 cl. 6.2.2.2; TS 33.122 cl. 6.5.2.3 step 5)."""
        return tls_request(ctx, nef, "POST", "/aef-security/v1/check-authentication",
                           json.dumps({"apiInvokerId": self.id, "supportedFeatures": "0"}).encode(),
                           {"Content-Type": "application/json"})

    def token(self, form):
        return self.request("POST", f"/capif-security/v1/securities/{self.id}/token",
                            urllib.parse.urlencode(form).encode(),
                            {"Content-Type": "application/x-www-form-urlencoded"})

    def token_form(self, **change):
        form = {"grant_type": "client_credentials", "client_id": self.id, "client_secret": self.secret,
                "scope": SCOPE}
        form.update(change)
        return form

    def offboard(self):
        return self.request("DELETE", f"/api-invoker-management/v1/onboardedInvokers/{self.id}")


class NoticeHandler(http.server.BaseHTTPRequestHandler):
    """The notifications of the CCF to a server of this script: only from the
    CCF, by the name or the address in its client certificate (TS 33.122
    cl. 6.6 and 6.3.1.1); 204 to each one."""
    protocol_version = "HTTP/1.1"

    def answer(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        sink = self.server.sink
        if sink.ccf not in self.connection.getpeercert().get("subjectAltName", ()):
            self.answer(403)
        elif self.path != sink.path or self.headers.get_content_type() != "application/json":
            self.answer(404 if self.path != sink.path else 415)
        else:
            sink.received(as_json(body))
            self.answer(204)

    def log_message(self, *args):
        pass


class NoticeServer:
    """A server of the notifications of the CCF on a port of this machine, in
    mutual TLS: its certificate and key, the CA of the client certificate of
    the CCF, and the subjectAltName of the CCF in it, such as ("DNS", CCF_NAME)."""

    def __init__(self, port, path, cert, key, ca, ccf):
        self.path, self.ccf = path, ccf
        self.notices = []
        self.cond = threading.Condition()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        ctx.load_verify_locations(ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
        self.server = http.server.ThreadingHTTPServer((HOST, port), NoticeHandler)
        self.server.daemon_threads = True
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.server.sink = self
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def received(self, notice):
        with self.cond:
            self.notices.append(notice)
            self.cond.notify_all()

    def mark(self):
        with self.cond:
            return len(self.notices)

    def wait(self, match, timeout=NOTICE_WAIT, since=0):
        """The first notification from the index since that match accepts; None after timeout."""
        def found():
            return next((n for n in self.notices[since:] if match(n)), None)
        with self.cond:
            self.cond.wait_for(found, timeout)
            return found()

    def matching(self, match, count, timeout=NOTICE_WAIT, since=0):
        """The notifications from the index since that match accepts, once
        there are count of them or after timeout."""
        def found():
            return [n for n in self.notices[since:] if match(n)]
        with self.cond:
            self.cond.wait_for(lambda: len(found()) >= count, timeout)
            return found()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Management:
    """The API management function of the provider of the NEF (TS 23.222
    cl. 6.3.6): CAPIF-5 with the certificate capif-mgmt, of the CA of the
    operator, and the server of its notifications."""

    def __init__(self, capif5, sba):
        self.capif5 = capif5
        self.ctx = ssl.create_default_context(cafile=f"{sba}/sba-ca.pem")
        self.ctx.load_cert_chain(f"{sba}/capif-mgmt.pem", f"{sba}/capif-mgmt.key")
        self.subscriptions = []
        # The subscription of CP22, where the notifications of CP23, CP25 and CP27 come.
        self.main = ""
        self.notices = NoticeServer(MGMT_PORT, MGMT_PATH, f"{sba}/capif-mgmt.pem", f"{sba}/capif-mgmt.key",
                                    f"{sba}/sba-ca.pem", ("DNS", CCF_NAME))

    def wait(self, subscription, event, invokers=None, timeout=NOTICE_WAIT, since=0):
        """The first notification of the subscription for the event, from the
        index since, naming the API invokers when given; None after timeout."""
        def match(n):
            ids = (n.get("eventDetail") or {}).get("apiInvokerIds", [])
            return (n.get("subscriptionId") == subscription and n.get("events") == event
                    and (invokers is None or all(i in ids for i in invokers)))
        return self.notices.wait(match, timeout, since)

    def mark(self):
        return self.notices.mark()

    def invocations(self, event, invoker, count):
        """The notifications of the subscription of CP22 for the event of
        API invocations of the API invoker, once there are count of them or
        after NOTICE_WAIT (TS 29.222 table 8.3.4.2.3-1: invocationLogs)."""
        def match(n):
            logs = (n.get("eventDetail") or {}).get("invocationLogs") or []
            return (n.get("subscriptionId") == self.main and n.get("events") == event
                    and any(log.get("apiInvokerId") == invoker for log in logs))
        return self.notices.matching(match, count)

    def request(self, method, path, body=None, content_type="application/json"):
        data, headers = b"", {}
        if body is not None:
            data, headers = json.dumps(body).encode(), {"Content-Type": content_type}
        try:
            return tls_request(self.ctx, self.capif5, method, path, data, headers)
        except (ssl.SSLError, OSError, http.client.HTTPException) as e:
            # No HTTP answer: status 0, and the error in place of the body.
            return 0, {}, type(e).__name__.encode()

    def subscribe(self, events, subscriber=MGMT_ID, **extra):
        body = {"events": events, "eventFilters": [{} for _ in events], "notificationDestination": MGMT_NOTIFY,
                "supportedFeatures": "4", **extra}
        s, h, d = self.request("POST", f"/capif-events/v1/{subscriber}/subscriptions", body)
        path = urllib.parse.urlparse(h.get("location", "")).path
        if s == 201 and path:
            self.subscriptions.append(path)
        return s, h, d, path

    def unsubscribe(self, path):
        s, h, d = self.request("DELETE", path)
        if s == 204 and path in self.subscriptions:
            self.subscriptions.remove(path)
        return s, h, d

    def close(self):
        """Deletes the subscriptions that are left and stops the server."""
        for path in list(self.subscriptions):
            self.unsubscribe(path)
        self.notices.close()


def closed_by_peer(sock, timeout=NOTICE_WAIT):
    """Whether the other end closes a TLS connection within timeout."""
    sock.settimeout(timeout)
    try:
        return sock.recv(1) == b""
    except TimeoutError:
        return False
    except (ssl.SSLError, OSError):
        return True


def tamper(jws):
    """The JWS with a character of its signature changed: the one before the
    last, because the low bits of the last one are padding, which decoders ignore."""
    i = len(jws) - 2
    return jws[:i] + ("A" if jws[i] != "A" else "B") + jws[i + 1:]


def claims(jws):
    payload = jws.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def jws_header(jws):
    header = jws.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))


def x5t_s256(pem_file):
    """The "x5t#S256" of a certificate: the base64url SHA-256 of its DER (RFC 7515 cl. 4.1.8)."""
    with open(pem_file) as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode()


def aanf_tls(sba):
    """The AF inside the operator network: the certificate of af1 (TS 33.501 cl. 13.1.0)."""
    ctx = ssl.create_default_context(cafile=f"{sba}/sba-ca.pem")
    ctx.load_cert_chain(f"{sba}/af1.pem", f"{sba}/af1.key")
    return ctx


def retrieve(ctx, nef, token, body):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    return tls_request(ctx, nef, "POST", "/3gpp-akma/v1/retrieve", json.dumps(body).encode(), headers)


def ccf_san(ccf):
    """The subjectAltName of the host of the CCF, as in its certificate of CAPIF-1e."""
    host = split(ccf)[0]
    try:
        ipaddress.ip_address(host)
        return ("IP Address", host)
    except ValueError:
        return ("DNS", host)


def main():
    args = sys.argv[1:]
    capif5 = ""
    if args[:1] == ["--capif5"] and len(args) > 1:
        capif5, args = args[1], args[2:]
    if len(args) not in (8, 11):
        sys.exit(__doc__)
    ccf, ca, cred_file, nef, aanf, akid, af_invoker, sba = args[:8]
    gpsi = args[8:]
    with open(cred_file) as f:
        credential = f.read().strip()
    dirs = [tempfile.mkdtemp(prefix="capif-api-") for _ in range(4)]
    # The API invoker of CP01, the third one of S16, and the two test API
    # invokers of CP27 and CP29.
    invokers = [Invoker(ccf, ca, d) for d in dirs]
    inv, other, limited, revoked = invokers
    try:
        mgmt = Management(capif5, sba) if capif5 else None
    except OSError as e:
        sys.exit(f"the API management function cannot serve its notifications on {HOST}:{MGMT_PORT}: {e}")
    servers = []
    try:
        run(inv, other, credential, nef, aanf, akid, af_invoker or str(uuid.uuid4()), sba, gpsi, mgmt)
        if mgmt:
            revocations(mgmt, limited, revoked, credential, nef, akid, sba, servers)
            audit(mgmt, inv, akid, sba, gpsi)
        else:
            for tid in ("CP27", "CP28", "CP29"):
                skip(tid, "the revocation of the authorization of an API invoker", "no --capif5")
            for tid in ("CP32", "CP33", "CP34", "CP35.audit"):
                skip(tid, "the audit of the API invocations", "no --capif5")
    finally:
        mark = mgmt.mark() if mgmt else 0
        gone = []
        for i in invokers:
            if i.id and i.secret:
                i.offboard()
                if i.secured:
                    gone.append(i.id)
        if mgmt:
            # The notifications of these offboardings come before the end of
            # the subscriptions, so that the CCF has none to try again.
            if gone and mgmt.subscriptions:
                mgmt.wait(mgmt.main, "API_INVOKER_OFFBOARDED", gone, since=mark)
            mgmt.close()
        for server in servers:
            server.close()
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)
    sys.exit(1 if failures else 0)


def subscribe_management(mgmt, af_invoker):
    """CP22: the API management function subscribes to the events of the API
    invokers and of the API invocations, with the immediate report
    (TS 29.222 cl. 5.4.2.2; TS 29.523 ReportingInformation)."""
    s, h, d, path = mgmt.subscribe(MGMT_EVENTS, eventReq={"immRep": True})
    sub = path.rsplit("/", 1)[-1] if path.startswith(f"/capif-events/v1/{MGMT_ID}/subscriptions/") else ""
    mgmt.main = sub
    notice = mgmt.wait(sub, "API_INVOKER_ONBOARDED", [af_invoker]) if sub else None
    ids = ((notice or {}).get("eventDetail") or {}).get("apiInvokerIds", [])
    report("CP22", "the API management function subscribes at CAPIF-5 to the events of the API invokers and of "
           "the invocations, with immRep: 201, Location, supportedFeatures 4; the immediate "
           "API_INVOKER_ONBOARDED names the AF in CAPIF mode",
           s == 201 and sub != "" and as_json(d).get("supportedFeatures") == "4" and af_invoker in ids,
           f"{s or d.decode()} subscription {sub or '-'}, features {as_json(d).get('supportedFeatures')}, "
           f"immediate report of {len(ids)} API invokers" + ("" if af_invoker in ids else ", without the AF"))


def update_management(mgmt):
    """CP24: Update_Event_Subscription with PUT and PATCH, and
    Unsubscribe_Event twice (TS 29.222 cl. 5.4.2.5 and 5.4.2.3; TS 29.500
    table 5.2.7.2-1), on a subscription of its own."""
    s, _, d, path = mgmt.subscribe(["SERVICE_API_AVAILABLE"])
    if s != 201 or not path:
        report("CP24", "subscription for PUT, PATCH and DELETE", False, f"{s or d.decode()}")
        return
    events = ["SERVICE_API_AVAILABLE", "SERVICE_API_UNAVAILABLE"]
    s1, _, d1 = mgmt.request("PUT", path, {"events": events, "eventFilters": [{}, {}],
                                           "notificationDestination": MGMT_NOTIFY})
    s2, _, d2 = mgmt.request("PATCH", path, {"eventReq": {"maxReportNbr": 1}}, "application/merge-patch+json")
    s3, _, _ = mgmt.unsubscribe(path)
    s4, _, d4 = mgmt.request("DELETE", path)
    ok = (s1 == 200 and as_json(d1).get("events") == events
          and s2 == 200 and (as_json(d2).get("eventReq") or {}).get("maxReportNbr") == 1
          and as_json(d2).get("events") == events
          and s3 == 204 and s4 == 404 and as_json(d4).get("cause") == "SUBSCRIPTION_NOT_FOUND")
    report("CP24", "PUT and PATCH of a subscription; DELETE, and again: 200, 200, 204 and 404 SUBSCRIPTION_NOT_FOUND",
           ok, f"{s1} {s2} {s3} {s4} {as_json(d4).get('cause')}")


def refused_subscriptions(mgmt, inv):
    """CP26: an event that the CCF does not detect; an API invoker that asks
    for an event it may not see; the API management function with the
    identifier of an AEF (TS 29.222 cl. 5.4.2.2.2 step 1)."""
    s1, _, d1, _ = mgmt.subscribe(["API_INVOKER_UPDATED"])
    body = {"events": ["API_INVOKER_ONBOARDED"], "eventFilters": [{}], "notificationDestination": NOTIFY,
            "supportedFeatures": "4"}
    s2, _, _ = inv.request("POST", f"/capif-events/v1/{inv.id}/subscriptions", json.dumps(body).encode(),
                           {"Content-Type": "application/json"})
    s3, _, _, _ = mgmt.subscribe(["API_INVOKER_ONBOARDED"], subscriber=AEF_ID)
    cause = as_json(d1).get("cause")
    report("CP26", "event not detected by the CCF: 400 MANDATORY_IE_INCORRECT; the API invoker subscribing to "
           "API_INVOKER_ONBOARDED: 403; the API management function as nef-aef: 403",
           s1 == 400 and cause == "MANDATORY_IE_INCORRECT" and s2 == 403 and s3 == 403, f"{s1} {cause}, {s2}, {s3}")


def run(inv, other, credential, nef, aanf, akid, af_invoker, sba, gpsi, mgmt):
    if mgmt:
        subscribe_management(mgmt, af_invoker)
    else:
        for tid in ("CP22", "CP23", "CP24", "CP25", "CP26"):
            skip(tid, "the API management function", "no --capif5")

    # CP08: onboarding without the credential, and with a tampered one
    # (TS 29.222 cl. 5.5.2.2.2 NOTE 4; RFC 6750 cl. 3).
    s1, h1, _ = inv.onboard("")
    s2, h2, _ = inv.onboard(tamper(credential))
    ok = (s1 == 401 and h1.get("www-authenticate", "").startswith("Bearer") and s2 == 401
          and 'error="invalid_token"' in h2.get("www-authenticate", ""))
    report("CP08", "onboarding without credential and with a tampered one: 401 with WWW-Authenticate Bearer", ok,
           f"{s1} {h1.get('www-authenticate', '')!r}, {s2} {h2.get('www-authenticate', '')!r}")

    # CP01: onboarding (TS 33.122 cl. 6.1): the certificate of the API invoker, CN = its identifier
    # (TS 29.222 table 8.4.4.2.5-1), issued by the CA of the CCF.
    s, h = inv.enrol(credential)
    subject = openssl("x509", "-in", inv.cert, "-noout", "-subject", "-nameopt", "multiline").stdout
    verify = openssl("verify", "-CAfile", inv.ca, inv.cert).stdout.strip()
    ok = (s == 201 and h.get("location", "").endswith("/api-invoker-management/v1/onboardedInvokers/" + inv.id)
          and inv.id != "" and f"commonName                = {inv.id}" in subject and verify.endswith(": OK"))
    report("CP01", "onboarding: 201 and Location; certificate with CN = API invoker ID, issued by the CA of the CCF",
           ok, f"{s} invoker {inv.id}, verify {verify.rsplit(':', 1)[-1].strip()}")
    if s != 201:
        return

    # OC05, OC06: the OCSP responder of the CA of the CCF in the authority
    # information access of the certificate, without the TLS feature (RFC 7633),
    # and the status of the certificate there: good after the onboarding
    # (TS 33.310 cl. 6.1b; RFC 6960).
    url = openssl("x509", "-in", inv.cert, "-noout", "-ocsp_uri").stdout.strip()
    text = openssl("x509", "-in", inv.cert, "-noout", "-text").stdout
    report("OC05.invoker", "the certificate of CP01: the OCSP responder in its AIA, without the TLS feature",
           url.startswith("http://") and url.endswith("/ocsp") and "TLS Feature" not in text, url or "no AIA")
    got = ocsp_status(inv.cert, inv.ca)
    report("OC06.good", "the certificate of CP01 at the OCSP responder of its AIA: good, the response verified with "
           "the CA of the CCF", "Response verify OK" in got and f"{inv.cert}: good" in got, got[:160])
    # LD04: one CRL distribution point, with the directory first.
    got = crl_point(inv.cert, inv.ca)
    report("LD04.invoker", "the certificate of CP01: one CRL distribution point, with the ldap:// name of the entry of "
           "the CA of the CCF and then the http:// name", got.startswith("one point, ldap:// then http://"), got[:200])

    # CP23: the onboarding notified to the API management function
    # (TS 29.222 cl. 5.4.2.4; TS 33.122 cl. 6.1).
    if mgmt:
        notice = mgmt.wait(mgmt.main, "API_INVOKER_ONBOARDED", [inv.id]) if mgmt.main else None
        ids = ((notice or {}).get("eventDetail") or {}).get("apiInvokerIds", [])
        report("CP23", "the onboarding of CP01 notified to the API management function: API_INVOKER_ONBOARDED "
               "with the API invoker ID, answered 204", ids == [inv.id], f"{ids}")

    query = "/service-apis/v1/allServiceAPIs?" + urllib.parse.urlencode(
        {"api-invoker-id": inv.id, "api-name": "3gpp-akma", "api-version": "v1"})
    # CP09, CP10: discovery without the client certificate, and for another API invoker
    # (TS 33.122 cl. 6.3.1.1).
    s, _, _ = inv.request("GET", query, cert=False)
    report("CP09", "discovery without client certificate: 403", s == 403, f"{s}")
    s, _, _ = inv.request("GET", query.replace(inv.id, af_invoker))
    report("CP10", "discovery with the api-invoker-id of the AF of the repository: 403", s == 403, f"{s}")

    # CP02: discovery of the AKMA API (TS 29.222 cl. 5.2.2.2).
    s, _, d = inv.request("GET", query)
    api_root, methods = "", []
    for api in as_json(d).get("serviceAPIDescriptions", []):
        for p in api.get("aefProfiles", []):
            if p.get("aefId") == AEF_ID and p.get("interfaceDescriptions"):
                i = p["interfaceDescriptions"][0]
                api_root = f"https://{i.get('fqdn')}:{i.get('port')}"
                methods = i.get("securityMethods") or p.get("securityMethods")
    report("CP02", f"discovery: apiRoot https://{nef}, aefId {AEF_ID}, securityMethods [OAUTH]",
           s == 200 and api_root == f"https://{nef}" and methods == ["OAUTH"], f"{s} {api_root} {methods}")

    # CP03: security method (TS 29.222 cl. 5.6.2.2).
    s, _, d = inv.security_method()
    sel = [i.get("selSecurityMethod") for i in as_json(d).get("securityInfo", [])]
    report("CP03", "security method: 201, selSecurityMethod OAUTH", s == 201 and sel == ["OAUTH"], f"{s} {sel}")

    # CP04: check-authentication at the NEF (TS 29.222 cl. 6.2.2.2; TS 33.122 cl. 6.5.2.3 step 5).
    ctx = inv.nef_tls(sba)
    s, _, d = inv.check_authentication(ctx, nef)
    report("CP04", "check-authentication at the NEF: 200", s == 200 and as_json(d).get("supportedFeatures") == "0",
           f"{s}")

    if mgmt:
        update_management(mgmt)
        refused_subscriptions(mgmt, inv)

    # CP05: access token (TS 29.222 cl. 5.6.2.3; TS 33.122 Annex C.2.2).
    before = int(time.time())
    s, h, d = inv.token(inv.token_form())
    after = int(time.time())
    rsp = as_json(d)
    token = rsp.get("access_token", "")
    c = claims(token) if token.count(".") == 2 else {}
    life = rsp.get("expires_in", 0)
    ok = (s == 200 and rsp.get("token_type") == "Bearer" and h.get("cache-control") == "no-store"
          and rsp.get("scope") == SCOPE and c.get("iss") == inv.id and c.get("client_id") == inv.id
          and c.get("scope") == SCOPE and before + life - 5 <= c.get("exp", 0) <= after + life + 5)
    report("CP05", "access token: Bearer, no-store; iss = client_id = API invoker ID; scope; exp = now + expires_in",
           ok, f"{s} expires_in {life}, claims {sorted(c)}")
    # H02: the x5t#S256 of the token is the one of the certificate of its key
    # (TS 33.210 cl. 6.3.3.4), next to the CA of the CCF.
    cert = os.path.join(os.path.dirname(inv.ca), "ccf-token.pem")
    hdr = jws_header(token) if token.count(".") == 2 else {}
    want = x5t_s256(cert) if os.path.exists(cert) else None
    report("H02", "x5t#S256 of the access token: the SHA-256 of the certificate of the token key (TS 33.210 cl. 6.3.3.4)",
           want is not None and hdr.get("x5t#S256") == want and hdr.get("alg") == "ES256" and "kid" in hdr,
           f"header {sorted(hdr)}" + ("" if want else f", {cert} missing"))

    # CP11 to CP13: refused token requests (TS 29.222 table 8.5.5.3-1; RFC 6749 cl. 5.2).
    for tid, desc, form, want in [
        ("CP11", "token with a wrong secret: 400 invalid_client", inv.token_form(client_secret="wrong"),
         "invalid_client"),
        ("CP12", "token with a scope outside the profile: 400 invalid_scope",
         inv.token_form(scope="3gpp#nef-aef:3gpp-traffic-influence"), "invalid_scope"),
        ("CP13", "grant_type=password: 400 unsupported_grant_type", inv.token_form(grant_type="password"),
         "unsupported_grant_type"),
    ]:
        s, _, d = inv.token(form)
        got = as_json(d).get("error")
        report(tid, desc, s == 400 and got == want, f"{s} {got}")

    if not token:
        return
    first = time.time()
    # CP06: K_AF through the NEF with the token of the CCF (TS 29.522 cl. 7.2), the same as the AAnF
    # gives directly, without SUPI (TS 33.535 cl. 6.3 step 5).
    s, _, d = retrieve(ctx, nef, token, {"afId": AF_ID, "aKId": akid})
    rsp = as_json(d)
    s2, _, d2 = tls_request(aanf_tls(sba), aanf, "POST", "/naanf-akma/v1/retrieve-applicationkey",
                            json.dumps({"afId": AF_ID, "aKId": akid}).encode(), {"Content-Type": "application/json"})
    same = s == 200 and s2 == 200 and len(rsp.get("kaf", "")) == 64 and rsp.get("kaf") == as_json(d2).get("kaf")
    report("CP06", "K_AF through the NEF with the token of the CCF: the K_AF of the AAnF, without supi",
           same and "supi" not in rsp, "equal, no supi" if same and "supi" not in rsp else f"NEF {s}, AAnF {s2}")

    # CP07: the same, anonymous (TS 33.535 cl. 6.2.2).
    s, _, d = retrieve(ctx, nef, token, {"afId": AF_ID, "aKId": akid, "anonInd": True})
    rsp = as_json(d)
    report("CP07", "anonymous access through the NEF with the token of the CCF: without supi and gpsi",
           s == 200 and "kaf" in rsp and "supi" not in rsp and "gpsi" not in rsp, f"{s}")

    # CP14, CP15: no token, and a tampered token (F12: the middleware of the NRF answers).
    s, _, _ = retrieve(ctx, nef, "", {"afId": AF_ID, "aKId": akid})
    report("CP14", "NEF without token: 401", s == 401, f"{s}")
    s, _, _ = retrieve(ctx, nef, tamper(token), {"afId": AF_ID, "aKId": akid})
    report("CP15", "NEF with a tampered token: 401", s == 401, f"{s}")

    # CP16, CP17: AF_ID outside the profile of the API invoker, and outside the policy of the NEF:
    # 403 without cause (TS 29.522 cl. 7.2; TS 33.535 cl. 6.3 step 2).
    for tid, desc, af_id in [
        ("CP16", f"AF_ID {AF_ID_OUTSIDE_PROFILE}, in the policy of the NEF and outside the profile: 403 without cause",
         AF_ID_OUTSIDE_PROFILE),
        ("CP17", f"AF_ID {AF_ID_OUTSIDE_POLICY}, in the profile and outside the policy of the NEF: 403 without cause",
         AF_ID_OUTSIDE_POLICY),
    ]:
        s, _, d = retrieve(ctx, nef, token, {"afId": af_id, "aKId": akid})
        pd = as_json(d)
        report(tid, desc, s == 403 and not pd.get("cause"), f"{s} {pd.get('detail', '')}")

    # M10 to M13: the GPSI (external ID) of the UE through the NEF, by its local policy
    # (TS 33.535 cl. 6.3 step 5; TS 29.522 cl. 4.4.23.2 and table 5.14.5.3.3-1), translated by the UDM
    # with the AF_ID in af-id (TS 29.503 cl. 5.2.2.2.10).
    if gpsi:
        akid_gpsi, extid, akid_msisdn = gpsi
        s, _, d = retrieve(ctx, nef, token, {"afId": AF_ID_GPSI, "aKId": akid_gpsi})
        rsp = as_json(d)
        report("M10", f"AF_ID {AF_ID_GPSI}, of the GPSI policy: the External Identifier of the UE for that AF, "
               "without supi (TS 33.535 cl. 6.3 step 5)",
               s == 200 and rsp.get("gpsi") == extid and "supi" not in rsp, f"{s} {rsp.get('gpsi')}")
        s, _, d = retrieve(ctx, nef, token, {"afId": AF_ID_GPSI, "aKId": akid_gpsi, "anonInd": True})
        rsp = as_json(d)
        report("M11", "the same with the UE Id not needed indication: without gpsi (TS 29.522 table 5.14.5.3.3-1 "
               "NOTE 3)", s == 200 and "kaf" in rsp and "gpsi" not in rsp and "supi" not in rsp, f"{s}")
        s, _, d = retrieve(ctx, nef, token, {"afId": AF_ID, "aKId": akid_gpsi})
        rsp = as_json(d)
        report("M12", f"AF_ID {AF_ID}, outside the GPSI policy: without gpsi",
               s == 200 and "kaf" in rsp and "gpsi" not in rsp and "supi" not in rsp, f"{s}")
        s, _, d = retrieve(ctx, nef, token, {"afId": AF_ID_GPSI, "aKId": akid_msisdn})
        rsp = as_json(d)
        report("M13", "a UE with an MSISDN only: 200 without gpsi, an external ID (TS 29.522 table 5.14.5.3.3-1)",
               s == 200 and "kaf" in rsp and "gpsi" not in rsp, f"{s} {rsp.get('gpsi')}")
    inv.logged = (first, time.time())

    # S16: the access token and the certificate on CAPIF-2e are of the same API invoker
    # (TS 33.122 cl. 6.5.2.3 step 5; TS 33.501 cl. 13.3.1.3), and the groups of the SBI of the NEF
    # are not for the certificates of the CA of the CCF. The token of the NRF is S16.nrf, in nef_api.py.
    s, _ = other.enrol(credential)
    if s == 201:
        other_ctx = other.nef_tls(sba)
        s, h, _ = retrieve(other_ctx, nef, token, {"afId": AF_ID, "aKId": akid})
        challenge = h.get("www-authenticate", "")
        report("S16.token", "token of an API invoker with the certificate of another: 401 invalid_token",
               s == 401 and 'error="invalid_token"' in challenge, f"{s} {challenge}")
        s, _, _ = inv.check_authentication(other_ctx, nef)
        report("S16.check", "check-authentication of an API invoker with the certificate of another: 403",
               s == 403, f"{s}")
    else:
        report("S16.token", "onboarding of the third API invoker", False, f"{s}")
    s, _, d = tls_request(ctx, nef, "GET", "/nnef-pfdmanagement/v1/applications")
    got = as_json(d).get("cause")
    report("S16.sbi", "certificate of an API invoker on a group of the SBI of the NEF: 403 without cause",
           s == 403 and not got, f"{s} {got}")

    # CP25: a TLS connection of the API invoker kept open at the NEF, with two
    # requests, before the offboarding.
    keep, kept, ports, mark = None, [], set(), 0
    if mgmt:
        keep = http.client.HTTPSConnection(*split(nef), context=ctx, timeout=30)
        body = json.dumps({"apiInvokerId": inv.id, "supportedFeatures": "0"}).encode()
        try:
            for _ in range(2):
                keep.request("POST", "/aef-security/v1/check-authentication", body,
                             {"Content-Type": "application/json"})
                r = keep.getresponse()
                r.read()
                kept.append(r.status)
                ports.add(keep.sock.getsockname()[1] if keep.sock else 0)
        except (ssl.SSLError, OSError, http.client.HTTPException) as e:
            kept.append(type(e).__name__)
        mark = mgmt.mark()

    # CP18: offboarding (TS 33.122 cl. 6.8): the CCF revokes the certificate and refuses it on CAPIF-1e.
    s, _, _ = inv.offboard()
    if s == 204:
        inv.secret = ""
    gone, got = refused(lambda: inv.token(inv.token_form()))
    report("CP18", "offboarding: 204; token requested after: the certificate is refused in TLS", s == 204 and gone,
           f"{s}, {got}")
    # OC06: after the offboarding, revoked, with the cause cessationOfOperation
    # of the CRL of the CCF (RFC 5280 cl. 5.3.1).
    got = ocsp_status(inv.cert, inv.ca)
    report("OC06.revoked", "the certificate of CP01 after the offboarding of CP18, at the OCSP responder: revoked, "
           "cessationOfOperation", f"{inv.cert}: revoked" in got and "Reason: cessationOfOperation" in got, got[:200])

    # CP25: the offboarding notified to the API management function, and the
    # NEF, notified too, closes the TLS connection of the API invoker
    # (TS 33.122 cl. 6.8 steps 7 to 10).
    if mgmt:
        notice = mgmt.wait(mgmt.main, "API_INVOKER_OFFBOARDED", [inv.id], since=mark) if mgmt.main else None
        # The two answers on one connection, still open after them.
        one = kept == [200, 200] and len(ports) == 1 and 0 not in ports
        closed = one and closed_by_peer(keep.sock)
        report("CP25", "offboarding of CP18 with a TLS connection of the API invoker open at the NEF: "
               "API_INVOKER_OFFBOARDED to the API management function, and the connection closed by the NEF",
               one and notice is not None and closed,
               f"connection {kept}{'' if one else ' not kept'}, notification {'received' if notice else 'missing'}, "
               f"{'closed' if closed else 'not closed'}")
        keep.close()

    # S18: the NEF sees it in the CRL of the CA of the CCF (TS 33.310 cl. 6.3.1).
    time.sleep(CRL_WAIT)
    gone, got = refused(lambda: inv.check_authentication(ctx, nef))
    report("S18", "certificate of an API invoker that offboarded, at the NEF: refused in TLS", gone, got)


def ready(t, credential, sba, nef):
    """A test API invoker ready for K_AF requests: onboarding, the security
    method OAUTH, check-authentication at the NEF and an access token
    (TS 33.122 cl. 6.1 and 6.5.2.3). Its token and the TLS of CAPIF-2e, or
    no token and why."""
    s, _ = t.enrol(credential)
    if s != 201:
        return "", None, f"onboarding {s}"
    s, _, d = t.security_method()
    sel = [i.get("selSecurityMethod") for i in as_json(d).get("securityInfo", [])]
    if s != 201 or sel != ["OAUTH"]:
        return "", None, f"security method {s} {sel}"
    ctx = t.nef_tls(sba)
    s, _, _ = t.check_authentication(ctx, nef)
    if s != 200:
        return "", None, f"check-authentication {s}"
    s, _, d = t.token(t.token_form())
    token = as_json(d).get("access_token", "")
    return token, ctx, "" if s == 200 and token else f"token {s}"


def akma_api_id(t):
    """The apiId of the AKMA API, discovered by an API invoker (TS 29.222 cl. 5.2.2.2)."""
    s, _, d = t.request("GET", "/service-apis/v1/allServiceAPIs?" + urllib.parse.urlencode(
        {"api-invoker-id": t.id, "api-name": "3gpp-akma", "api-version": "v1"}))
    ids = [a.get("apiId") for a in as_json(d).get("serviceAPIDescriptions", []) if a.get("apiId")]
    return ids[0] if s == 200 and ids else ""


def revocations(mgmt, limited, revoked, credential, nef, akid, sba, servers):
    """CP27 to CP29: the revocation of the authorization of two test API
    invokers (TS 23.222 cl. 8.23), with the server of their notifications on
    port 8091, with the certificate of the first one: the CCF checks it with
    its CA and the host of the notificationDestination."""
    # CP27: K_AF requests past the usage limit of the NEF (TS 23.222
    # cl. 8.23.1): the NEF has the CCF revoke the authorization of the API
    # invoker, and refuses the request with 401 after its success (cl. 8.23.3
    # step 5; TS 29.222 cl. 5.6.2.5.2); the CCF notifies the API invoker with
    # OVERLIMIT_USAGE (cl. 8.5.3.2.2) and the API management function with
    # API_INVOKER_AUTHORIZATION_REVOKED (cl. 5.4.2.2.2).
    token, ctx, why = ready(limited, credential, sba, nef)
    if not token:
        report("CP27", "a test API invoker ready for K_AF requests", False, why)
        return
    api_id = akma_api_id(limited)
    try:
        server = NoticeServer(INVOKER_PORT, INVOKER_PATH, limited.cert, limited.key, limited.ca,
                              ccf_san(limited.ccf))
    except OSError as e:
        report("CP27", f"the server of the notifications to the API invokers on {HOST}:{INVOKER_PORT}", False, e)
        return
    servers.append(server)
    mark, since = mgmt.mark(), server.mark()
    statuses, challenge = [], ""
    for _ in range(USAGE_LIMIT + 1):
        s, h, _ = retrieve(ctx, nef, token, {"afId": AF_ID, "aKId": akid})
        statuses.append(s)
        challenge = h.get("www-authenticate", "")
    notice = server.wait(lambda n: n.get("apiInvokerId") == limited.id, since=since)
    event = mgmt.wait(mgmt.main, "API_INVOKER_AUTHORIZATION_REVOKED", [limited.id], since=mark) \
        if mgmt.main else None
    if statuses[-1] == 401:
        # The CCF deletes the security context of the API invoker, left
        # without the item of the AEF.
        limited.secured = False
    notice = notice or {}
    ok = (statuses == [200] * USAGE_LIMIT + [401] and 'error="invalid_token"' in challenge and "revoked" in challenge
          and notice.get("cause") == "OVERLIMIT_USAGE" and notice.get("aefId") == AEF_ID
          and api_id != "" and notice.get("apiIds") == [api_id] and event is not None)
    report("CP27", f"{USAGE_LIMIT + 1} K_AF requests of a test API invoker: {USAGE_LIMIT} x 200, then 401 "
           "invalid_token (revoked); the notification to the API invoker with OVERLIMIT_USAGE, answered 204; "
           "API_INVOKER_AUTHORIZATION_REVOKED to the API management function", ok,
           f"invoker {limited.id}, {statuses.count(200)} x 200, then {statuses[-1]} {challenge}; notification "
           f"{notice.get('cause', 'missing')} {notice.get('apiIds', [])} (apiId {api_id or '-'}), event "
           f"{'received' if event else 'missing'}")

    # CP28: the same API invoker after the revocation: the item of the AEF
    # without selSecurityMethod (TS 29.222 table 8.5.4.2.3-1), and the token
    # refused (RFC 6749 cl. 5.2).
    s1, _, d1 = limited.security_method()
    sel = [i.get("selSecurityMethod") for i in as_json(d1).get("securityInfo", [])]
    s2, _, d2 = limited.token(limited.token_form())
    err = as_json(d2).get("error")
    report("CP28", "the API invoker of CP27: security method 201 without selSecurityMethod; token 400 invalid_scope",
           s1 == 201 and sel == [None] and s2 == 400 and err == "invalid_scope", f"{s1} {sel}, {s2} {err}")

    # CP29: the API management function revokes the authorization of the
    # other test API invoker by OAM (TS 23.222 cl. 8.23.4), with a TLS
    # connection of it open at the NEF: the CCF has the NEF revoke it
    # (TS 29.222 cl. 6.2.2.3), which closes the connection, notifies the API
    # invoker with UNEXPECTED_REASON, and its access token is refused.
    token, ctx, why = ready(revoked, credential, sba, nef)
    if not token:
        report("CP29", "a second test API invoker ready for K_AF requests", False, why)
        return
    keep = http.client.HTTPSConnection(*split(nef), context=ctx, timeout=30)
    try:
        keep.request("POST", "/3gpp-akma/v1/retrieve", json.dumps({"afId": AF_ID, "aKId": akid}).encode(),
                     {"Content-Type": "application/json", "Authorization": "Bearer " + token})
        r = keep.getresponse()
        r.read()
        first = r.status
    except (ssl.SSLError, OSError, http.client.HTTPException) as e:
        first = type(e).__name__
    since = server.mark()
    s, _, d = mgmt.request("POST", "/ccf-oam/v1/revocations", {"apiInvokerId": revoked.id, "apiNames": ["3gpp-akma"]})
    aefs = as_json(d).get("aefs", [])
    notice = server.wait(lambda n: n.get("apiInvokerId") == revoked.id, since=since) or {}
    closed = first == 200 and keep.sock is not None and closed_by_peer(keep.sock)
    keep.close()
    if s == 200:
        revoked.secured = False
    s2, h2, _ = retrieve(ctx, nef, token, {"afId": AF_ID, "aKId": akid})
    challenge = h2.get("www-authenticate", "")
    ok = (s == 200 and aefs == [{"aefId": AEF_ID, "status": 200}] and notice.get("cause") == "UNEXPECTED_REASON"
          and closed and s2 == 401 and 'error="invalid_token"' in challenge and "revoked" in challenge)
    report("CP29", "revocation by the API management function, with a TLS connection of the API invoker open at "
           "the NEF: 200 with the 200 of the NEF; the notification with UNEXPECTED_REASON; the connection closed; "
           "its token 401", ok,
           f"invoker {revoked.id}, {s or d.decode()} {aefs}; notification {notice.get('cause', 'missing')}; "
           f"connection {first}, "
           f"{'closed' if closed else 'not closed'}; token {s2} {challenge}")


def audit(mgmt, inv, akid, sba, gpsi):
    """CP32 to CP34 and CP35.audit: the API management function queries the
    logs of the K_AF requests of the API invoker of CP01, which the NEF sent
    to the CCF (Query_API_Invocation_Log, TS 29.222 cl. 5.9.2.2 and 8.8;
    TS 23.222 cl. 8.19), and the notifications of these invocations
    (TS 29.222 cl. 8.3.4.3.3)."""
    if not inv.logged:
        report("CP32", "the K_AF requests of the API invoker of CP01", False, "none made")
        return
    # The requests of CP06, CP07, CP16, CP17 and M10 to M13, in that order:
    # their input parameters and the result.
    expected = [(AF_ID, akid, False, "200"), (AF_ID, akid, True, "200"),
                (AF_ID_OUTSIDE_PROFILE, akid, False, "403"), (AF_ID_OUTSIDE_POLICY, akid, False, "403")]
    if gpsi:
        akid_gpsi, _, akid_msisdn = gpsi
        expected += [(AF_ID_GPSI, akid_gpsi, False, "200"), (AF_ID_GPSI, akid_gpsi, True, "200"),
                     (AF_ID, akid_gpsi, False, "200"), (AF_ID_GPSI, akid_msisdn, False, "200")]
    results = [e[3] for e in expected]
    start, end = (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
                  for t in (inv.logged[0] - CLOCK_MARGIN, inv.logged[1] + CLOCK_MARGIN))
    window = {"api-invoker-id": inv.id, "time-range-start": start, "time-range-end": end}

    def query(params):
        return mgmt.request("GET", "/logs/v1/apiInvocationLogs?" + urllib.parse.urlencode(params))

    def entries(log):
        return [(e.get("inputParameters", {}).get("afId"), e.get("inputParameters", {}).get("aKId"),
                 e.get("inputParameters", {}).get("anonInd"), e.get("result")) for e in log.get("logs", [])]

    # The NEF sends the logs after its answers (TS 23.222 cl. 8.19.3 NOTE 1).
    deadline = time.time() + NOTICE_WAIT
    while True:
        s1, _, d1 = query({**window, "supported-features": "1"})
        many = as_json(d1).get("multipleInvocationLogs") or []
        got = [x for log in many for x in entries(log)]
        if len(got) >= len(expected) or time.time() > deadline:
            break
        time.sleep(0.5)
    one = many[0] if len(many) == 1 else {}
    ok1 = (s1 == 200 and as_json(d1).get("supportedFeatures") == "1" and len(many) == 1
           and one.get("aefId") == AEF_ID and one.get("apiInvokerId") == inv.id and "supportedFeatures" not in one
           and entries(one) == expected
           and all(e.get("apiName") == "3gpp-akma" and e.get("resourceName") == "retrieve"
                   and e.get("operation") == "POST" and "outputParameters" not in e
                   and set(e.get("inputParameters", {})) == {"afId", "aKId", "anonInd"} for e in one.get("logs", [])))
    s2, _, d2 = query(window)
    single = as_json(d2)
    ok2 = s2 == 200 and single.get("apiInvokerId") == inv.id and entries(single) == expected
    s3, _, d3 = query({})
    s4, _, _ = query({"api-invoker-id": str(uuid.uuid4())})
    report("CP32", f"audit by API invoker and time range with EnQueryInvokeLog: 200, the {len(expected)} logs "
           f"({results.count('200')} x 200 and {results.count('403')} x 403) with their inputParameters, without "
           "outputParameters; without the feature: 200 with one InvocationLog; no filter and no feature: 400; an "
           "unknown API invoker: 404",
           ok1 and ok2 and s3 == 400 and not as_json(d3).get("cause") and s4 == 404,
           f"{s1 or d1.decode()} {len(many)} InvocationLog, results {[x[3] for x in got]}; {s2} "
           f"{len(single.get('logs', []))} entries; {s3} {as_json(d3).get('cause')}; {s4}")

    # CP33: a certificate of the CA of the operator that is not of an API
    # management function (TS 29.222 cl. 5.9.2.2.2; TS 33.122 cl. 6.6).
    ctx = ssl.create_default_context(cafile=f"{sba}/sba-ca.pem")
    try:
        ctx.load_cert_chain(f"{sba}/seed-af.pem", f"{sba}/seed-af.key")
        s, _, d = tls_request(ctx, mgmt.capif5, "GET",
                              "/logs/v1/apiInvocationLogs?" + urllib.parse.urlencode(window))
        got = f"{s} {as_json(d).get('detail', '')}"
    except (ssl.SSLError, OSError, http.client.HTTPException) as e:
        s, got = 0, type(e).__name__
    report("CP33", "audit with the certificate seed-af, of an AF of the operator and of no API management "
           "function: 403", s == 403, got)

    # CP34: one notification for each log entry, with an InvocationLog of
    # that entry alone (TS 29.222 cl. 5.4.2.2.2; table 8.3.4.2.3-1).
    count_ok, count_ko = results.count("200"), results.count("403")
    success = mgmt.invocations("SERVICE_API_INVOCATION_SUCCESS", inv.id, count_ok)
    failure = mgmt.invocations("SERVICE_API_INVOCATION_FAILURE", inv.id, count_ko)

    def detail(n):
        logs = (n.get("eventDetail") or {}).get("invocationLogs") or []
        one = logs[0] if len(logs) == 1 and logs[0].get("aefId") == AEF_ID else {}
        return [e.get("result") for e in one.get("logs", [])]

    report("CP34", f"SERVICE_API_INVOCATION_SUCCESS and _FAILURE to the API management function: {count_ok} and "
           f"{count_ko}, each with the InvocationLog of its K_AF request",
           len(success) == count_ok and len(failure) == count_ko
           and all(detail(n) == ["200"] for n in success) and all(detail(n) == ["403"] for n in failure),
           f"{len(success)} and {len(failure)}")

    # CP35.audit: what the NEF gave the AFs stays out of the logs
    # (TS 33.535 cl. 6.3 step 5).
    leaks = [w for w in ('"kaf"', '"gpsi"', '"supi"', "imsi-", "msisdn-", "extid-", "outputParameters")
             if w.encode() in d1 + d2]
    report("CP35.audit", "no K_AF, GPSI, SUPI or output parameter in the result of the audit",
           s1 == 200 and s2 == 200 and not leaks, ", ".join(leaks) or "none")


if __name__ == "__main__":
    main()
