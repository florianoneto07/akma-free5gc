#!/usr/bin/env python3
"""Checks of the identifier translation of the UDM, in operation (TS 29.503
cl. 5.2.2.2.10, tables 6.1.3.12.3.1-1, 6.1.3.12.3.1-3 and 6.1.6.2.18-1), with
the identity data of the UDR (TS 29.505 table 5.4.2.7-1).

At the UDM, with the test certificate of the AF of the seed tool, a trusted AF,
one of the consumers of Nudm_SDM (TS 29.503 cl. 5.2.2.1), on the free5GC host:
the UDM is on a loopback address. Raw HTTP/1.1 requests over mutual TLS,
independent of the Go code of this repository, on the Python of that machine
(3.6). The script registers the AF of the seed tool at the NRF for its access
token and deregisters it at the end. The identity data of the test SUPIs are
written before by e2e-remote.sh:
  imsi-208930000000098  MSISDN msisdn-5511999990098, External Identifier
                        extid-ue98@akma.example, the GPSI
                        extid-af6-ue98@akma.example for the AF
                        af6.akma.example.FF00000001, and the allowed AFs af6 and
                        af1 (af1.akma.example.FF00000001);
  imsi-208930000000095  the blank MSISDN "msisdn-" that the web console stores;
  imsi-208930000000094  no identity data.

Usage: udm_sdm.py <sba-entities.conf> <directory of the certificates>
Prints one PASS or FAIL line per test; exits 1 when any fails. No key or token
is printed.
"""
import http.client
import json
import ssl
import sys
import urllib.parse

SUPI = "imsi-208930000000098"
SUPI_BLANK = "imsi-208930000000095"
SUPI_NONE = "imsi-208930000000094"
MSISDN = "msisdn-5511999990098"
EXTID = "extid-ue98@akma.example"
AF_GPSI_AF = "af6.akma.example.FF00000001"
AF_GPSI = "extid-af6-ue98@akma.example"
AF_OUTSIDE = "af9.akma.example.FF00000001"

failures = 0


def report(tid, desc, ok, got):
    global failures
    if ok:
        print(f"PASS {tid} {desc}: {got}")
    else:
        failures += 1
        print(f"FAIL {tid} {desc}: got {got}")


def entities(path):
    found = {}
    with open(path) as f:
        for line in f:
            fields = line.split()
            if len(fields) == 7 and fields[0] in ("nf", "client"):
                found[fields[1]] = {"type": fields[2], "fqdn": fields[3], "port": fields[5], "id": fields[6]}
    return found


def as_json(data):
    try:
        return json.loads(data)
    except ValueError:
        return {}


class Client:
    """A TLS client of the SBI, with the certificate of an entity."""

    def __init__(self, all_entities, certs, name):
        entity = all_entities[name]
        self.id, self.type = entity["id"], entity["type"]
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.load_verify_locations(f"{certs}/sba-ca.pem")
        self.ctx.load_cert_chain(f"{certs}/{name}.pem", f"{certs}/{name}.key")

    def request(self, server, method, path, body=b"", headers=None):
        conn = http.client.HTTPSConnection(server["fqdn"], int(server["port"]), context=self.ctx, timeout=30)
        conn.request(method, path, body=body, headers=headers or {})
        rsp = conn.getresponse()
        data = rsp.read()
        conn.close()
        return rsp.status, data


def token(client, nrf, target, scope):
    form = {"grant_type": "client_credentials", "nfInstanceId": client.id, "nfType": client.type,
            "targetNfType": target, "scope": scope}
    s, d = client.request(nrf, "POST", "/oauth2/token", urllib.parse.urlencode(form).encode(),
                          {"Content-Type": "application/x-www-form-urlencoded"})
    if s != 200:
        raise SystemExit(f"access token of {client.id} for {scope}: {s} {d[:120]!r}")
    return as_json(d)["access_token"]


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    all_entities = entities(sys.argv[1])
    af = Client(all_entities, sys.argv[2], "seed-af")
    nrf, udm = all_entities["nrf"], all_entities["udm"]
    profile = {"nfInstanceId": af.id, "nfType": af.type, "nfStatus": "REGISTERED"}
    s, d = af.request(nrf, "PUT", f"/nnrf-nfm/v1/nf-instances/{af.id}", json.dumps(profile).encode(),
                      {"Content-Type": "application/json"})
    if s not in (200, 201):
        sys.exit(f"registration of {af.id} at the NRF: {s} {d[:120]!r}")
    try:
        run(af, nrf, udm)
    finally:
        bearer = "Bearer " + token(af, nrf, "NRF", "nnrf-nfm")
        af.request(nrf, "DELETE", f"/nnrf-nfm/v1/nf-instances/{af.id}", headers={"Authorization": bearer})
    sys.exit(1 if failures else 0)


def run(af, nrf, udm):
    bearer = "Bearer " + token(af, nrf, "UDM", "nudm-sdm")

    def translate(ue_id, **query):
        path = f"/nudm-sdm/v2/{urllib.parse.quote(ue_id, safe='@')}/id-translation-result"
        if query:
            path += "?" + urllib.parse.urlencode({k.replace("_", "-"): v for k, v in query.items()})
        s, d = af.request(udm, "GET", path, headers={"Authorization": bearer, "Accept": "application/json"})
        return s, as_json(d)

    def show(s, body):
        return f"{s} {json.dumps(body, sort_keys=True)}"

    # M01: SUPI to GPSI (TS 29.503 cl. 5.2.2.2.10): before the fix of F10,
    # "gpsi" had the SUPI itself.
    s, b = translate(SUPI)
    report("M01", "SUPI to GPSI: the first GPSI of the UE, an MSISDN (TS 29.503 cl. 5.2.2.2.10, table 6.1.6.2.18-1)",
           s == 200 and b == {"supi": SUPI, "gpsi": MSISDN}, show(s, b))
    # M02: requested-gpsi-type (table 6.1.3.12.3.1-1).
    s, b = translate(SUPI, requested_gpsi_type="EXT_ID")
    report("M02", "requested-gpsi-type EXT_ID: the External Identifier (TS 29.503 table 6.1.3.12.3.1-1)",
           s == 200 and b == {"supi": SUPI, "gpsi": EXTID}, show(s, b))
    # M03: the GPSI of the AF (table 6.1.6.2.18-1, NOTE).
    s, b = translate(SUPI, af_id=AF_GPSI_AF)
    report("M03", "af-id: the GPSI of that AF in afIdGpsis, and no additionalGpsis (TS 29.503 table 6.1.6.2.18-1)",
           s == 200 and b == {"supi": SUPI, "gpsi": AF_GPSI}, show(s, b))
    # M04: an AF outside allowedAfIds.
    s, b = translate(SUPI, af_id=AF_OUTSIDE)
    report("M04", "af-id outside allowedAfIds: 403 AF_NOT_ALLOWED (TS 29.503 cl. 5.2.2.2.10 step 2c)",
           s == 403 and b.get("cause") == "AF_NOT_ALLOWED", f"{s} {b.get('cause')}")
    # M05: the blank MSISDN of the web console is not a valid GPSI (TS 29.571
    # Gpsi; TS 23.003 cl. 3.3).
    s, b = translate(SUPI_BLANK)
    report("M05", "only the blank MSISDN \"msisdn-\" of the web console: 200 without gpsi (TS 29.503 table 6.1.6.2.18-1)",
           s == 200 and b == {"supi": SUPI_BLANK}, show(s, b))
    # M06: no identity data.
    s, b = translate(SUPI_NONE)
    report("M06", "a SUPI without identity data: 404 (TS 29.503 table 6.1.3.12.3.1-3)",
           s == 404, f"{s} {b.get('cause')}")
    # M07: GPSI to SUPI, with the GPSI of the other type (table
    # 6.1.3.12.3.1-1, requested-gpsi-type), and the SUPI of a GPSI of an AF.
    s, b = translate(MSISDN)
    report("M07", "GPSI to SUPI: the SUPI and the GPSI of the other type (TS 29.503 table 6.1.3.12.3.1-1)",
           s == 200 and b == {"supi": SUPI, "gpsi": EXTID}, show(s, b))
    s, b = translate(AF_GPSI)
    report("M07b", "the SUPI of the GPSI of an AF, found by the UDR (TS 29.505 table 5.4.2.7-1, afIdGpsis)",
           s == 200 and b.get("supi") == SUPI, show(s, b))
    # M08: a query parameter that cannot be used (TS 29.500 table 5.2.7.2-1).
    s, b = translate(SUPI, requested_gpsi_type="IMSI")
    params = [p.get("param") for p in b.get("invalidParams", [])]
    report("M08", "requested-gpsi-type IMSI: 400 OPTIONAL_QUERY_PARAM_INCORRECT (TS 29.500 table 5.2.7.2-1)",
           s == 400 and b.get("cause") == "OPTIONAL_QUERY_PARAM_INCORRECT" and params == ["requested-gpsi-type"],
           f"{s} {b.get('cause')} {params}")


if __name__ == "__main__":
    main()
