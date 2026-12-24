#!/usr/bin/env bash
# End-to-end run of AKMA: free5GC with the AAnF, UERANSIM with the AKMA ME,
# the AF and the Ua* client of the UE, plus the negative tests. Runs on the AF
# machine; drives the free5GC host by SSH and asks once, there, for the sudo
# password (af/scripts/e2e-remote.sh).
#
# Usage: af/scripts/e2e.sh [--keep] [user@host]
#   --keep     leave free5GC, the gNB and the UE running at the end
#   user@host  free5GC host; FREE5GC_HOST when absent
#
# Prerequisites: on the free5GC host, the repository at ~/akma-free5gc, the
# free5GC and UERANSIM patches applied, the AAnF, the service of the CRL and
# the CAPIF core function (CCF, with the certificates of make-capif-certs.sh)
# installed, the certificates of make-sba-certs.sh in ~/free5gc/cert/sba, the
# names of the SBI in /etc/hosts, the seed tool at ~/akma-tools/seed and
# tcpdump; here, af/scripts/build-wolfssl.sh, af/scripts/build-af.sh,
# af/scripts/make-test-ca.sh and free5gc/scripts/build-aanf.sh run, the AF
# configuration of af/config/afcfg.yaml, the names of the AAnF, of the NEF and
# of the CCF (CAPIF-5) in /etc/hosts, and ports 8091 to 8094, 8096, 8097 and
# 8466 open to the free5GC host, for the notifications of the CCF to
# capif_api.py, as API invoker and as API management function, and to the AFs
# in CAPIF mode; and the clients of OpenLDAP (ldapsearch, ldapadd and
# ldapwhoami), for the directories of the two revocation services. The
# certificates of this machine are copied from the free5GC host to
# af/build/sba.
#
# The revocation service of the CA of K.2 runs here, with
# af/config/crlcfg.yaml (ports 8030 and 8389), started before the AF and
# stopped at the end, with the CRL signed again for the run. The UE reaches it,
# and the test servers of OpenSSL on port 8457, over the PDU session.
#
# The AF runs the profiles of af/config/afcfg.yaml and, on port 8080, the
# digest-http test profile. The AAnF is the first uri of aanfList of
# af/config/afcfg.yaml, and the address of the extra AFs is the one of its
# first listen; the AAnF of the free5GC host must have that name (sbi.fqdn of
# ~/free5gc/config/aanfcfg.yaml). In the configurations of the run, that AAnF
# also serves the Routing Indicators 7 and 12 of the test contexts.
#
# OPENSSL_DTLS13=<openssl binary with DTLS 1.3, such as OpenSSL 4.1> runs
# check D03, PSK DTLS 1.3 with a UE independent of wolfSSL; without it, D03 is
# reported as skipped.
#
# LIBCOAP_CLIENT=<coap-client of libcoap with OSCORE> runs checks O04 and O05,
# the OSCORE profile with a UE independent of the code of the AF
# (af/scripts/oscore-check.py); without it, they are reported as skipped.
#
# Output: af/build/e2e/<time>/ with report.md, the results and the logs of
# both machines. Exit code 0 when every check passes.
set -uo pipefail

keep=""
host="${FREE5GC_HOST:-}"
for a in "$@"; do
    case "$a" in
    --keep) keep=--keep ;;
    *) host="$a" ;;
    esac
done
[ -n "$host" ] || { echo "usage: $0 [--keep] user@host (or set FREE5GC_HOST)" >&2; exit 2; }

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/.." && pwd)"
ts="$(date +%Y%m%d-%H%M%S)"
L="$here/build/e2e/$ts"
R="akma-e2e/$ts" # relative to the home directory on the free5GC host
afcfg="$here/config/afcfg.yaml"
afcfg_capif="$here/config/afcfg-capif.yaml"
entities="$repo/free5gc/config/sba-entities.conf"
sba="$here/build/sba"     # the certificates of the SBI on this machine
capif="$here/build/capif" # the enrolment information of CAPIF on this machine
# sbi_host <name>: <FQDN>:<port> of an NF
sbi_host() { awk -v n="$1" '$1 == "nf" && $2 == n { print $4 ":" $6 }' "$entities"; }
aanf="$(sed -n 's#^ *- *uri: *https://\([^/[:space:]]*\).*#\1#p' "$afcfg" | head -1)"
nef="$(sbi_host nef)"
ccf="$(sed -n 's#^ *ccfUri: *https://\([^/[:space:]]*\).*#\1#p' "$afcfg_capif" | head -1)"
# CAPIF-5, of the API management function (TS 23.222 cl. 6.4.8): the name of
# the CCF in the certificates of the operator CA, and the port of capif5 in
# the configuration of the CCF.
capif5="$(awk '$1 == "ccf" { print $4; exit }' "$entities"):$(awk '/^  capif5:/ { f = 1; next }
    f && /^  [^ ]/ { exit } f && $1 == "port:" { print $2; exit }' "$repo/free5gc/config/ccfcfg.yaml")"
af_ip="$(sed -n 's/^ *listen: *\([0-9.]*\):[0-9]*.*/\1/p' "$afcfg" | head -1)"
nrf="https://$(sbi_host nrf)"
seed_local="$repo/free5gc/build/bin/seed"
uaclient="$here/build/bin/uaclient"
vectors="$repo/shared/akma/testdata/vectors.json"
ca="$here/build/cert/ca.pem"
fqdn="af1.akma.example"
k2_cert="$here/build/cert/$fqdn.pem"            # the certificate of the AF on K.2
k2_revoked="$here/build/cert/revoked-$fqdn.pem" # the same profile and name, revoked
# The revocation service of its CA, on this machine: where it listens
k2_setting() { sed -n "s/^ *$1: *\([^ #]*\).*/\1/p" "$here/config/crlcfg.yaml" | head -1; }
k2_http="$(k2_setting bindingIPv4):$(k2_setting port)"
k2_ldap="$(k2_setting bindingIPv4):$(k2_setting ldapPort)"
af_id="$fqdn.FF00000001"
mkdir -p "$L"
results="$L/local-results.txt"
: >"$results"

ssh_b() { ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" "$@"; }
pass() { echo "PASS $1 $2" >>"$results"; }
fail() { echo "FAIL $1 $2" >>"$results"; }
skip() { echo "SKIP $1 $2" >>"$results"; }
expect() { # id description output pattern
    if grep -q -- "$4" <<<"$3"; then pass "$1" "$2"; else fail "$1" "$2 (got: $(head -c 200 <<<"$3" | tr '\n' ' '))"; fi
}
vec() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); x=[x for x in v["vectors"] if x["name"]==sys.argv[2]][0]; print(x[sys.argv[3]] if sys.argv[3]!="a_kid" else x["a_kid"]["base64"])' "$vectors" "$1" "$2"; }
state() { ssh_b "sed -n 's/^$1=//p' $R/state" | tail -1; }
# f5_count <fixed string>: the lines of the log of free5GC of this run with it
f5_count() { ssh_b "grep -acF -- '$1' '$(state FREE5GC_LOG)'"; }
# retrieve <A-KID> [AF_ID]: "200 <expiry>" or the error of the AAnF; K_AF is not printed
retrieve() {
    local out
    out="$("$seed_local" retrieve --cert "$sba/af1.pem" --aanf "https://$aanf" --af-id "${2:-$af_id}" --akid "$1" 2>&1)"
    if grep -q '^expiry:' <<<"$out"; then echo "200 $(sed -n 's/^expiry: //p' <<<"$out")"; else sed -n 's/^seed: AAnF answered //p' <<<"$out"; fi
}
# tvec <vector> <field>: a field of a vector of the SUPI types other than IMSI
# (supi_type_vectors of the oracle).
tvec() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); x=[x for x in v["supi_type_vectors"] if x["name"]==sys.argv[2]][0]; print(x[sys.argv[3]] if sys.argv[3]!="a_kid" else x["a_kid"]["base64"])' "$vectors" "$1" "$2"; }
# kaf_of <vector> <Ua* id>: the K_AF of the K_AKMA of a vector for the AF_ID
# af1.akma.example.<Ua* id> (TS 33.535 A.4), from the Python KDF
kaf_of() {
    python3 -I -c 'import hashlib, hmac, json, sys
v = [x for x in json.load(open(sys.argv[1]))["vectors"] if x["name"] == sys.argv[2]][0]
p0 = sys.argv[3].encode() + bytes.fromhex(sys.argv[4])
print(hmac.new(bytes.fromhex(v["k_akma"]), b"\x82" + p0 + len(p0).to_bytes(2, "big"), hashlib.sha256).hexdigest())' \
        "$vectors" "$1" "$fqdn" "$2"
}
# kaf_for <vector> <FQDN> <Ua* id>: the same for the AF_ID <FQDN>.<Ua* id>
kaf_for() { local fqdn="$2"; kaf_of "$1" "$3"; }
# absolute_paths: the configuration in stdin with absolute paths to its files,
# for a copy in the run directory. The AAnF also serves the Routing
# Indicators of the test contexts: 7, of the vector mnc-3-digits, and 12, of
# the A-KID unknown to the AAnF of groups T, D and O; 012 stays outside, for
# I01 (TS 23.003 cl. 2.2B: every digit is significant).
absolute_paths() {
    awk -v dir="$here/config" '
        /^ *(certificate|key|ca|ccfCa|aefCa|credential): / && $2 !~ /^\// { sub(/: /, ": " dir "/") }
        /^ *routingIndicators: *\[/ { sub(/\]/, ", \"7\", \"12\"]") }
        { print }'
}
# af_config <base> [digest-http listen]: the base configuration with absolute
# paths and, when given, the digest-http test profile
af_config() {
    absolute_paths <"$1" | awk -v dh="${2:-}" '
        { print }
        /^  profiles:/ && dh != "" { print "    - type: digest-http"; print "      listen: " dh }'
}
# digest_http_only <base> <listen>: the base configuration with one
# digest-http server at <listen> in place of its profiles
digest_http_only() {
    absolute_paths <"$1" | awk -v listen="$2" '
        /^  profiles:/ { skip = 1; print "  listen: " listen; next }
        skip && /^(  [^ #-]|[^ #])/ { skip = 0 }
        skip { next }
        /^  listen:/ { print "  listen: " listen; next }
        { print }'
}
af_instance() { # name listen clockOffset -> pid of an extra AF
    digest_http_only "$afcfg" "$2" | awk -v off="$3" '
        /^  aanfList:/ && off != "" { print "  clockOffset: " off }
        { print }' >"$L/afcfg-$1.yaml"
    "$here/build/bin/af" -c "$L/afcfg-$1.yaml" >"$L/af-$1.log" 2>&1 &
    echo $!
}

# af_variant <name> <base configuration> <listen> [line for the configuration]
# -> pid of an extra AF; the line replaces an "anonymous:" line of the base.
af_variant() {
    digest_http_only "$2" "$3" | awk -v extra="${4:-}" '
        /^  anonymous:/ { next }
        { print }
        /^  listen:/ && extra != "" { print "  " extra }' >"$L/afcfg-$1.yaml"
    "$here/build/bin/af" -c "$L/afcfg-$1.yaml" >"$L/af-$1.log" 2>&1 &
    echo $!
}

# capif_config <name> <port>: the CAPIF configuration of an extra AF, in the
# run directory: a state of its own, offboarding when it stops, and the
# notifications of the CCF served on <port> (TS 29.222 cl. 8.5.3.2).
capif_config() {
    sed -E \
        -e "s#^(      state: ).*#\1$L/capif-state-$1.json#" \
        -e "s#^(      offboardOnExit: ).*#\1true#" \
        -e "s#^(      notificationDestination: https://[^/:]+):[0-9]+#\1:$2#" \
        -e "s#^(      notificationListen: [^:]+):[0-9]+#\1:$2#" "$afcfg_capif" >"$L/capif-$1.yaml"
    echo "$L/capif-$1.yaml"
}
# capif_variant <name> <listen> [line for the configuration] -> pid of an
# extra AF as API invoker of CAPIF, with one digest-http server at <listen>
# and the notifications of the CCF on the port of <listen> plus 10.
capif_variant() { af_variant "$1" "$(capif_config "$1" $((${2##*:} + 10)))" "$2" "${3:-}"; }
# capif_state <field>: a field of the state of the AF in CAPIF mode
capif_state() {
    python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' \
        "$L/capif-state-capif.json" "$1" 2>/dev/null
}

# psk_variant <name> <listen> ["key: value"]... -> pid of an extra AF with one
# server of the profile $PSK_TYPE, psk-tls13 when unset; each line replaces
# the key of the base or is added. The base is $PSK_BASE, af/config/afcfg.yaml
# when unset.
psk_variant() {
    local name="$1" listen="$2"
    shift 2
    digest_http_only "${PSK_BASE:-$afcfg}" "$listen" | awk -v listen="$listen" -v type="${PSK_TYPE:-psk-tls13}" \
        -v extra="$(printf '%s\n' "$@")" '
        BEGIN { n = split(extra, kv, "\n"); for (i = 1; i <= n; i++) if (kv[i] != "") { k = kv[i]; sub(/:.*/, "", k); over[k] = kv[i] } }
        /^  listen:/ { print "  profiles:"; print "    - type: " type; print "      listen: " listen; next }
        /^  aanfList:/ { for (k in over) if (!(k in done)) { print "  " over[k]; done[k] = 1 } }
        /^  [a-zA-Z]+:/ { k = $1; sub(/:$/, "", k); if (k in over) { print "  " over[k]; done[k] = 1; next } }
        { print }' >"$L/afcfg-$name.yaml"
    "$here/build/bin/af" -c "$L/afcfg-$name.yaml" >"$L/af-$name.log" 2>&1 &
    echo $!
}
# psk_get <A-KID> <K_AF> <host:port>: GET of the session resource over TLS 1.3
# with an external PSK, by OpenSSL, independent of wolfSSL
psk_get() {
    printf 'GET /ua/v1/session HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n\r\n' "$fqdn" "${3##*:}" |
        timeout 15 openssl s_client -quiet -tls1_3 -connect "$3" -servername "$fqdn" \
            -psk_identity "3GPP-AKMA;$1" -psk "$2" 2>&1
}
# wait_log <file> <fixed string> [seconds]
wait_log() {
    local i
    for ((i = 0; i < ${3:-30}; i++)); do
        grep -aqF -- "$2" "$1" 2>/dev/null && return 0
        sleep 1
    done
    return 1
}
extra_pids=()
# stop_extra stops the AFs of the NEF and CAPIF groups (the API invokers
# offboard from the CCF).
stop_extra() {
    [ "${#extra_pids[@]}" -gt 0 ] && kill -INT "${extra_pids[@]}" 2>/dev/null && sleep 2
    extra_pids=()
}

# ---------------------------------------------------------------- local checks
# stapled <host:port> <name> [client certificate] [key]: OpenSSL as client with
# the status_request (RFC 6066 cl. 8), in TLS 1.3 and 1.2, with the name in the
# SNI and without SNI: "stapled" when each handshake had a successful
# response, good, else the ones that did not.
stapled() {
    local v sni out bad="" client=()
    [ -n "${3:-}" ] && client=(-cert "$3" -key "$4")
    for v in -tls1_3 -tls1_2; do
        for sni in "-servername $2" -noservername; do
            # shellcheck disable=SC2086 # the option and its value
            out="$(timeout 10 openssl s_client -connect "$1" $sni "$v" -status "${client[@]}" </dev/null 2>&1)"
            grep -q 'OCSP Response Status: successful' <<<"$out" && grep -q 'Cert Status: good' <<<"$out" ||
                bad+=" ${v#-}/${sni%% *}"
        done
    done
    if [ -z "$bad" ]; then echo stapled; else echo "without a good response:$bad"; fi
}
# responder_profile <certificate> <CN> <CA>: the certificate of an OCSP
# responder (RFC 6960 cl. 4.2.2.2): issued by the CA, P-384 with ECDSA and
# SHA-384, the key usage critical with digitalSignature only, the EKU
# OCSPSigning only, the id-pkix-ocsp-nocheck NULL and not critical, no other
# critical extension, and no SAN, CRL distribution point or AIA; "profile ok"
# or what differs.
responder_profile() {
    local text asn bad=""
    text="$(openssl x509 -in "$1" -noout -text -nameopt multiline 2>&1)"
    asn="$(openssl x509 -in "$1" -outform DER 2>/dev/null | openssl asn1parse -inform DER 2>&1)"
    openssl verify -CAfile "$3" "$1" >/dev/null 2>&1 || bad+=" issuer"
    grep -q "commonName *= $2\$" <<<"$text" || bad+=" CN"
    grep -q 'ASN1 OID: secp384r1' <<<"$text" || bad+=" P-384"
    grep -q 'Signature Algorithm: ecdsa-with-SHA384' <<<"$text" || bad+=" ecdsa-with-SHA384"
    [ "$(grep -A1 'X509v3 Key Usage: critical' <<<"$text" | tail -1 | sed 's/^ *//; s/ *$//')" = 'Digital Signature' ] ||
        bad+=" key-usage"
    [ "$(grep -A1 'X509v3 Extended Key Usage' <<<"$text" | tail -1 | sed 's/^ *//; s/ *$//')" = 'OCSP Signing' ] ||
        bad+=" EKU"
    grep -A1 ':OCSP No Check' <<<"$asn" | grep -q 'OCTET STRING.*\[HEX DUMP\]:0500$' || bad+=" nocheck"
    grep -qE 'Subject Alternative Name|CRL Distribution|Authority Information Access' <<<"$text" && bad+=" SAN/CDP/AIA"
    [ -z "$(grep -E ': critical$' <<<"$text" | grep -v 'X509v3 Key Usage: critical')" ] || bad+=" critical"
    if [ -z "$bad" ]; then echo "profile ok"; else echo "differs:$bad"; fi
}

# aanf_peers: the lines of the AAnF with TLS peer af1.akma.example: OCSP good,
# the certificate of the AF accepted with its OCSP response.
aanf_peers() {
    ssh_b "grep -aF 'TLS peer $fqdn: OCSP good' '$(state FREE5GC_LOG)'" | grep -c 'NF="AANF"'
}

# group_OC: the OCSP responder of the revocation service from this machine,
# with OpenSSL (TS 33.310 cl. 6.1b; RFC 6960), and the OCSP stapling of the
# CCF on CAPIF-1e and CAPIF-5 (RFC 6066 cl. 8; RFC 8446 cl. 4.4.2.1); then the
# AF on K.2 and the responder of the CA of its certificate, on this machine
# (TS 33.222 cl. 5.3.1.0; TS 33.210 cl. 6.2.2 and 6.2.3).
group_OC() {
    local url out
    echo "== OC: OCSP from the AF machine"
    url="$(openssl x509 -in "$sba/af1.pem" -noout -ocsp_uri)"
    # OC01: POST, a SHA-256 CertID, without nonce.
    out="$(openssl ocsp -sha256 -no_nonce -issuer "$sba/sba-ca.pem" -cert "$sba/af1.pem" -url "$url" \
        -CAfile "$sba/sba-ca.pem" -respout "$L/oc01-af1.der" 2>&1)"
    expect OC01.good "af1 at the OCSP responder of its AIA, by POST: good (RFC 6960 cl. 2.2)" "$out" "af1\.pem: good$"
    out="$(openssl ocsp -sha256 -no_nonce -issuer "$sba/sba-ca.pem" -cert "$sba/revoked.pem" -url "$url" \
        -CAfile "$sba/sba-ca.pem" 2>&1)"
    expect OC01.revoked "the revoked certificate: revoked, with keyCompromise and the time (RFC 6960 cl. 4.2.1)" \
        "$(tr '\n' ' ' <<<"$out")" "revoked\.pem: revoked .*Reason: keyCompromise .*Revocation Time: "
    out="$(openssl ocsp -sha256 -no_nonce -issuer "$sba/other-ca-ca.pem" -cert "$sba/other-ca.pem" -url "$url" \
        -noverify 2>&1)"
    expect OC01.unknown "a certificate of another CA, with -issuer other-ca-ca.pem: unknown (RFC 6960 cl. 2.2)" \
        "$out" "other-ca\.pem: unknown$"
    # OC03: the response of OC01, checked with the CA; the responder in it.
    out="$(openssl ocsp -respin "$L/oc01-af1.der" -CAfile "$sba/sba-ca.pem" -resp_text 2>&1)"
    sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' <<<"$out" >"$L/oc03-responder.pem"
    expect OC03 "the response of OC01: verified with the CA, signed with ecdsa-with-SHA384 by sba-ocsp, P-384, the EKU OCSP Signing only, OCSP No Check and the key usage critical Digital Signature (RFC 6960 cl. 4.2.2.2)" \
        "$(grep -c 'Response verify OK' <<<"$out") $(grep -m1 -o 'Signature Algorithm: [a-zA-Z0-9-]*' <<<"$out") $(
            responder_profile "$L/oc03-responder.pem" "SBA test CA OCSP responder" "$sba/sba-ca.pem")" \
        "^1 Signature Algorithm: ecdsa-with-SHA384 profile ok$"
    # OC04: a SHA-1 CertID (openssl ocsp without -sha256), refused; two
    # certificates in one request, answered in its order.
    out="$(openssl ocsp -no_nonce -issuer "$sba/sba-ca.pem" -cert "$sba/af1.pem" -url "$url" \
        -CAfile "$sba/sba-ca.pem" 2>&1)"
    expect OC04.sha1 "a CertID in SHA-1: unauthorized (RFC 6960 cl. 2.3)" "$out" "Responder Error: unauthorized (6)"
    out="$(openssl ocsp -sha256 -no_nonce -issuer "$sba/sba-ca.pem" -cert "$sba/af1.pem" -cert "$sba/revoked.pem" \
        -url "$url" -CAfile "$sba/sba-ca.pem" 2>&1)"
    expect OC04.order "af1 and the revoked certificate in one request: good and revoked, in its order (RFC 6960 cl. 4.2.1)" \
        "$(awk '/: (good|revoked|unknown)$/ { printf "%s ", $NF }' <<<"$out")" "^good revoked $"
    # OC08: the CCF on CAPIF-1e and CAPIF-5, from outside the operator
    # network; the client certificate of the API management function on
    # CAPIF-5 (TS 33.122 cl. 6.6).
    expect OC08.capif1e "the CCF on CAPIF-1e: the OCSP response stapled, good, in TLS 1.3 and 1.2, with and without SNI (RFC 6066 cl. 8; RFC 8446 cl. 4.4.2.1)" \
        "$(stapled "$ccf" "${capif5%:*}")" "^stapled$"
    expect OC08.capif5 "the CCF on CAPIF-5: the OCSP response stapled, good, in TLS 1.3 and 1.2, with and without SNI" \
        "$(stapled "$capif5" "${capif5%:*}" "$sba/capif-mgmt.pem" "$sba/capif-mgmt.key")" "^stapled$"
    # OC12: the AF on K.2. The UE checks the same response in R2t (OC14).
    expect OC12 "the AF on K.2 (8443): the OCSP response of its certificate stapled, good, in TLS 1.3 and 1.2, with and without SNI (TS 33.210 cl. 6.2.2 and 6.2.3; RFC 6066 cl. 8)" \
        "$(stapled "$af_ip:8443" "$fqdn")" "^stapled$"
    # OC13: the responder of the CA of K.2, by POST, without nonce, and the
    # certificate of the responder in its response.
    url="$(openssl x509 -in "$k2_cert" -noout -ocsp_uri)"
    out="$(openssl ocsp -sha256 -no_nonce -issuer "$ca" -cert "$k2_cert" -url "$url" -CAfile "$ca" \
        -respout "$L/oc13-af1.der" 2>&1)"
    expect OC13.good "the certificate of the AF on K.2 at the OCSP responder of its AIA, $url: good (RFC 6960 cl. 2.2)" \
        "$out" "/$fqdn\.pem: good$"
    out="$(openssl ocsp -sha256 -no_nonce -issuer "$ca" -cert "$k2_revoked" -url "$url" -CAfile "$ca" 2>&1)"
    expect OC13.revoked "the revoked certificate with the name of the AF: revoked, with keyCompromise and the time" \
        "$(tr '\n' ' ' <<<"$out")" "/revoked-$fqdn\.pem: revoked .*Reason: keyCompromise .*Revocation Time: "
    out="$(openssl ocsp -no_nonce -issuer "$ca" -cert "$k2_cert" -url "$url" -CAfile "$ca" 2>&1)"
    expect OC13.sha1 "a CertID in SHA-1 at the responder of the CA of K.2: unauthorized (RFC 6960 cl. 2.3)" \
        "$out" "Responder Error: unauthorized (6)"
    out="$(openssl ocsp -respin "$L/oc13-af1.der" -CAfile "$ca" -resp_text 2>&1)"
    sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' <<<"$out" >"$L/oc13-responder.pem"
    expect OC13.responder "the response for the certificate of the AF: verified with the CA of K.2, signed by its responder, P-384, the EKU OCSP Signing only, OCSP No Check and the key usage critical Digital Signature (RFC 6960 cl. 4.2.2.2)" \
        "$(grep -c 'Response verify OK' <<<"$out") $(
            responder_profile "$L/oc13-responder.pem" "AKMA test CA OCSP responder" "$ca")" "^1 profile ok$"
    group_LD
}

# crl_names <certificate>: its CRL distribution points as openssl prints them,
# without the indentation: "Full Name:" for each point, then its names.
crl_names() {
    openssl x509 -in "$1" -noout -text | awk '/X509v3 CRL Distribution Points:/ { on = 1; next }
        on && NF > 0 { match($0, /^ */); if (RLENGTH < 16) on = 0 }
        on && NF > 0 { sub(/^ +/, ""); sub(/ +$/, ""); print }'
}
# crl_name <certificate> <ldap|http>: the first name of that scheme in its CRL
# distribution points.
crl_name() { crl_names "$1" | sed -n "s#^URI:\($2://.*\)#\1#p" | head -1; }
# ldap_part <ldap:// URI> <host|dn>: its host and port, or its DN, decoded
# (RFC 4516 cl. 2).
ldap_part() {
    python3 -I -c 'import sys, urllib.parse
u = urllib.parse.urlsplit(sys.argv[1])
print(u.netloc if sys.argv[2] == "host" else urllib.parse.unquote(u.path[1:]))' "$1" "$2"
}
# ldap_crl <certificate> <prefix of the outputs>: the CRL of the CA of the
# certificate by the ldap:// name of its distribution point, with ldapsearch
# in the base scope and the value in a file (-t), and by its http:// name;
# "equal <n> octets" or what differs.
ldap_crl() {
    local ldap http file
    ldap="$(crl_name "$1" ldap)"
    http="$(crl_name "$1" http)"
    [ -n "$ldap" ] && [ -n "$http" ] || { echo "no ldap:// and http:// names in $1"; return; }
    mkdir -p "$2.d"
    ldapsearch -x -LLL -o ldif_wrap=no -H "ldap://$(ldap_part "$ldap" host)" -s base -t -T "$2.d" \
        -b "$(ldap_part "$ldap" dn)" 'certificateRevocationList;binary' >"$2.ldif" 2>&1 ||
        { echo "ldapsearch: $(head -1 "$2.ldif")"; return; }
    file="$(sed -n 's#^certificateRevocationList;binary:< file://##p' "$2.ldif")"
    python3 -I -c 'import sys, urllib.request
open(sys.argv[2], "wb").write(urllib.request.urlopen(sys.argv[1], timeout=10).read())' "$http" "$2.http" \
        2>/dev/null || { echo "no CRL from $http"; return; }
    if [ -n "$file" ] && cmp -s "$file" "$2.http"; then
        echo "equal $(wc -c <"$2.http") octets"
    else
        echo "the value of $ldap differs from $http"
    fi
}

# crl_fetches <certificate>: in the log lines of stdin, how many times the CRL
# of the CA of the certificate was fetched by the ldap:// name of its
# distribution point, and how many times the ldap:// name failed.
crl_fetches() {
    local ldap cn
    ldap="$(crl_name "$1" ldap)"
    cn="$(ldap_part "$ldap" dn | sed 's/^CN=\([^,]*\),.*/\1/')"
    awk -v got="CRL of $cn fetched from ${ldap:-none}" -v lost="CRL of $cn not fetched from ldap://" '
        index($0, got) { n++ }
        index($0, lost) { m++ }
        END { print n + 0, m + 0 }'
}

# group_LD: the directory of the revocation service by LDAPv3, from this
# machine, with the clients of OpenLDAP (TS 33.310 cl. 6.1a; RFC 4511;
# RFC 4523): the CRL of each CA by the ldap:// name of a certificate of the CA;
# the entry and the root DSE; and the refusals of a directory read only and
# without TLS (TS 33.310 cl. 7.1 NOTE 1). The CRLs that the AFs and the NEF
# fetched there are in groups A and CP (LD05). LD07: the directory of the CA of
# K.2, on this machine.
group_LD() {
    local ldap server dn cn ccf_dn out
    echo "== LD: the directory of the revocation service from the AF machine"
    ssh_b "cat free5gc/cert/ccf.pem" >"$L/ccf.pem" 2>/dev/null
    expect LD01.sba "the CRL of the operator CA by the ldap:// name of af1.pem (ldapsearch -s base -t): equal, octet by octet, to the CRL of its http:// name (RFC 4523 cl. 2.2; RFC 5280 cl. 4.2.1.13)" \
        "$(ldap_crl "$sba/af1.pem" "$L/ld01-sba")" "^equal [1-9][0-9]* octets$"
    expect LD01.ccf "the CRL of the CA of the CCF by the ldap:// name of ccf.pem: equal, octet by octet, to the CRL of its http:// name" \
        "$(ldap_crl "$L/ccf.pem" "$L/ld01-ccf")" "^equal [1-9][0-9]* octets$"
    ldap="$(crl_name "$sba/af1.pem" ldap)"
    server="ldap://$(ldap_part "$ldap" host)"
    dn="$(ldap_part "$ldap" dn)"
    cn="$(sed -n 's/^CN=\([^,]*\),.*/\1/p' <<<"$dn")"
    ccf_dn="$(ldap_part "$(crl_name "$L/ccf.pem" ldap)" dn)"
    # LD02: the attributes of the entry: all the user ones, none (1.1) and
    # the names only (RFC 4511 cl. 4.5.1.6 and 4.5.1.8); the root DSE, with
    # the operational ones (RFC 4512 cl. 5.1; RFC 3673).
    out="$(ldapsearch -x -LLL -o ldif_wrap=no -H "$server" -s base -b "$dn" '*' 2>&1 | sed '1d; s/:: .*/::/' | grep . |
        tr '\n' ' ')"
    expect LD02.all "the entry of the operator CA with *: objectClass top, cRLDistributionPoint and pkiCA, cn and certificateRevocationList;binary (RFC 4523 cl. 2.2 and 5)" \
        "$out" "^objectClass: top objectClass: cRLDistributionPoint objectClass: pkiCA cn: $cn certificateRevocationList;binary:: $"
    out="$(ldapsearch -x -LLL -o ldif_wrap=no -H "$server" -s base -b "$dn" 1.1 2>&1 | grep . | tr '\n' '|')"
    expect LD02.none "the entry with 1.1: the DN only" "$out" "^dn: $dn|$"
    out="$(ldapsearch -x -LLL -o ldif_wrap=no -H "$server" -s base -A -b "$dn" 2>&1 | sed 1d | grep . | tr '\n' ' ')"
    expect LD02.types "the entry with -A: the names of its attributes, without values" \
        "$out" "^objectClass: cn: certificateRevocationList;binary: $"
    out="$(ldapsearch -x -LLL -o ldif_wrap=no -H "$server" -b '' -s base + 2>&1)"
    expect LD02.rootdse "the root DSE (-b \"\" -s base +): supportedLDAPVersion 3 and the entries of the two CAs in namingContexts" \
        "$(grep -c '^supportedLDAPVersion: 3$' <<<"$out") $(grep -cxF "namingContexts: $dn" <<<"$out") $(
            grep -cxF "namingContexts: $ccf_dn" <<<"$out") $(grep -c '^namingContexts:' <<<"$out")" "^1 1 1 2$"
    # LD03: the refusals (RFC 4511 Appendix A.2): a directory read only, with
    # the anonymous bind only (RFC 4513 cl. 5.1), without StartTLS or another
    # extended operation (RFC 4511 cl. 4.12).
    out="$(ldapsearch -x -LLL -H "$server" -s base -b 'CN=Nobody,O=AKMA test' 2>&1)"
    expect LD03.nosuch "a DN that does not exist: No such object (32)" "$out" "^No such object (32)$"
    printf 'dn: CN=Other test CA,O=AKMA test\nobjectClass: cRLDistributionPoint\ncn: Other test CA\n' >"$L/ld03-add.ldif"
    out="$(ldapadd -x -H "$server" -f "$L/ld03-add.ldif" 2>&1)"
    expect LD03.add "ldapadd of an entry: Server is unwilling to perform (53), the directory read only" \
        "$out" "^ldap_add: Server is unwilling to perform (53)$"
    out="$(ldapsearch -x -LLL -ZZ -H "$server" -s base -b "$dn" 1.1 2>&1)"
    expect LD03.starttls "ldapsearch -ZZ: StartTLS refused, Protocol error (2), without TLS (TS 33.310 cl. 7.1 NOTE 1)" \
        "$out" "^ldap_start_tls: Protocol error (2)$"
    out="$(ldapsearch -x -LLL -H "$server" -D 'cn=admin,O=AKMA test' -w secret -s base -b "$dn" 1.1 2>&1)"
    expect LD03.password "a bind with a name and a password: Invalid credentials (49) (RFC 4513 cl. 5.1.3)" \
        "$out" "^ldap_bind: Invalid credentials (49)$"
    out="$(ldapsearch -x -LLL -H "$server" -D 'cn=admin,O=AKMA test' -w '' -s base -b "$dn" 1.1 2>&1)"
    expect LD03.unauthenticated "a bind with a name and without a password: Server is unwilling to perform (53) (RFC 4513 cl. 5.1.2)" \
        "$out" "^ldap_bind: Server is unwilling to perform (53)$"
    out="$(ldapwhoami -x -H "$server" 2>&1)"
    expect LD03.whoami "ldapwhoami -x: an unknown extended operation, Protocol error (2)" "$out" "^Result: Protocol error (2)$"
    expect LD07 "the CRL of the CA of K.2 by the ldap:// name of the certificate of the AF, at $k2_ldap: equal, octet by octet, to the CRL of its http:// name (RFC 4523 cl. 2.2; RFC 5280 cl. 4.2.1.13)" \
        "$(ldap_crl "$k2_cert" "$L/ld07-k2")" "^equal [1-9][0-9]* octets$"
}

# group_K2: the servers of OC15, for the UE over the PDU session: OpenSSL on
# port 8457, one after the other, each for one connection: the revoked
# certificate with the name of the AF, with its OCSP response (RFC 6066 cl. 8)
# and without one; and the certificate of the AF with its response. They
# outlive the group: the free5GC host goes on with the UE (R2t).
group_K2() {
    local cert
    echo "== K2: the servers of OC15"
    for cert in "$k2_revoked" "$k2_cert"; do
        openssl ocsp -sha256 -no_nonce -issuer "$ca" -cert "$cert" -url "http://$k2_http/ocsp" \
            -respout "$L/oc15-$(basename "$cert" .pem).der" >/dev/null 2>&1
    done
    k2_server() { # <name of the output> <certificate> [option of s_server]...
        local name="$1" cert="$2"
        shift 2
        timeout 60 openssl s_server -accept "$af_ip:8457" -cert "$cert" -key "${cert%.pem}.key" "$@" \
            -www -naccept 1 >"$L/oc15-server-$name.out" 2>&1 </dev/null
    }
    {
        k2_server response "$k2_revoked" -status_file "$L/oc15-revoked-$fqdn.der"
        k2_server crl "$k2_revoked"
        k2_server good "$k2_cert" -status_file "$L/oc15-$fqdn.der"
    } &
}

group_A() { # system up, A_KID_1 registered
    local akid1 out k_ausf supi012 akid012 akid12 pid supi3 k_ausf3 peers
    akid1="$(state A_KID_1)"
    group_S
    echo "== A: AAnF API from the AF machine; A-KID $akid1"
    python3 -I "$here/scripts/negative/aanf_api.py" "$aanf" "$akid1" "$sba" >>"$results" 2>&1

    # AkmaKeyInfo the AAnF must refuse (AUSF role, with an access token)
    k_ausf="$(vec rid-012 k_ausf)"
    out="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi imsi-208930000000099 --k-ausf $k_ausf --rid 0000 --mcc 208 --mnc 93 --gpsi msisdn-5511999990000" 2>&1)"
    expect N17 "AkmaKeyInfo with supi and gpsi: 400 OPTIONAL_IE_INCORRECT (TS 29.535 table 5.1.6.2.2-1)" "$out" "400 (OPTIONAL_IE_INCORRECT"
    out="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi imsi-208930000000099 --k-ausf $k_ausf --rid 0000 --mcc 208 --mnc 93 --k-akma 0123" 2>&1)"
    expect N18 "kAkma outside the pattern: 400 MANDATORY_IE_INCORRECT" "$out" "400 (MANDATORY_IE_INCORRECT"

    # RID "012" and "12" are different A-KIDs (TS 23.003 cl. 2.2B)
    supi012="$(vec rid-012 supi)"
    akid012="$(vec rid-012 a_kid)"
    out="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi $supi012 --k-ausf $k_ausf --rid 012 --mcc 345 --mnc 12" 2>&1)"
    expect N19 "context with RID 012 registered with the A-KID of the oracle" "$out" "a-kid: $akid012"
    expect N20 "retrieve with RID 012: 200" "$(retrieve "$akid012")" "^200 "
    akid12="${akid012/rid012./rid12.}"
    expect N21 "retrieve with RID 12, same A-TID: 403 K_AKMA_NOT_PRESENT" "$(retrieve "$akid12")" "^403 (K_AKMA_NOT_PRESENT)"
    group_I "$akid012"

    # AF with a deliberately shifted clock (TS 33.535 cl. 4.4.0).
    # Context of the vector mnc-3-digits, whose K_AF is the one of
    # af1.akma.example and whose SUPI is not the one of the UE.
    supi3="$(vec mnc-3-digits supi)"
    k_ausf3="$(vec mnc-3-digits k_ausf)"
    out="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi $supi3 --k-ausf $k_ausf3 --rid 7 --mcc 310 --mnc 410" 2>&1)"
    expect N22a "context of the vector mnc-3-digits registered" "$out" "a-kid: $(vec mnc-3-digits a_kid)"
    # OC10: each of the two AF processes of N22 and N23 opens its own
    # connection to the AAnF, with the OCSP response of its certificate in
    # TLS 1.3 (RFC 8446 cl. 4.4.2.1). The clock offset of the AF moves only
    # the expiry of K_AF, not the time of TLS.
    peers="$(aanf_peers)"
    pid="$(af_instance plus2h "$af_ip:8081" 2h)"
    sleep 1
    out="$("$uaclient" -vector mnc-3-digits -vectors "$vectors" -connect "$af_ip:8081" 2>&1)"
    expect N22 "AF clock 2 h ahead: a valid K_AF looks expired and is refused (503 AANF_UNAVAILABLE)" "$out" "503 AANF_UNAVAILABLE"
    kill "$pid" 2>/dev/null
    pid="$(af_instance minus2h "$af_ip:8082" -2h)"
    sleep 1
    out="$("$uaclient" -vector mnc-3-digits -vectors "$vectors" -connect "$af_ip:8082" 2>&1)"
    expect N23 "AF clock 2 h behind: K_AF accepted, and it would stay in use 2 h past its expiry" "$out" "session established"
    kill "$pid" 2>/dev/null
    expect OC10.aanf "the AF at the AAnF with the OCSP response of its certificate in TLS 1.3: accepted, and the AAnF logs TLS peer $fqdn: OCSP good, once for each AF process of N22 and N23" \
        "$(($(aanf_peers) - peers))" '^\([2-9]\|[1-9][0-9][0-9]*\)$'
    # LD05: each of the two processes fetched the CRL of the operator CA at its
    # start, by the ldap:// name of the distribution point of its certificate
    # (TS 33.310 cl. 6.1a). The AF that serves the whole run starts before the
    # revocation service, and then the good OCSP responses of the AAnF dispense
    # the CRL.
    expect LD05.af "the AF processes of N22 and N23 fetched the CRL of the operator CA from the directory at their start, by the ldap:// name of af1.pem, no fall back to HTTP" \
        "$(crl_fetches "$sba/af1.pem" <"$L/af-plus2h.log") $(crl_fetches "$sba/af1.pem" <"$L/af-minus2h.log")" \
        "^[1-9][0-9]* 0 [1-9][0-9]* 0$"

    # Ua* failures at the AF
    out="$("$uaclient" -akid "$akid1" -kaf "$(printf '%063d1' 0)" 2>&1)"
    expect N24 "Ua* with a wrong K_AF: 401" "$out" "AF answered 401"
    out="$("$uaclient" -vector mnc-3-digits -vectors "$vectors" -fqdn af2.akma.example 2>&1)"
    expect N25 "Ua* with the Host of another AF: 421" "$out" "421 MISDIRECTED_REQUEST"

    group_T "$akid1" "$akid12"
    group_D "$akid1" "$akid12"
    group_O "$akid1" "$akid12"

    group_H

    out="$(ssh_b "~/akma-tools/seed remove --nrf $nrf --aanf https://$aanf --supi $supi012; ~/akma-tools/seed remove --nrf $nrf --aanf https://$aanf --supi $supi3" 2>&1)"
    expect N26 "test contexts removed" "$(grep -c '^removed' <<<"$out")" "^2$"

    if capif_files; then
        group_nef "$akid1"
        gpsi_setup
        group_cp "$akid1"
        group_M
    fi
}

# The mutual TLS of the SBI from this machine, at the two servers it reaches
# (TS 33.501 cl. 13.1.0). The free5GC host checks every port in R1s.
group_S() {
    echo "== S: TLS of the SBI from the AF machine"
    python3 -I "$here/scripts/negative/sbi_tls.py" "$entities" "$sba" af1 af aanf nef >>"$results" 2>&1
}

# group_I: the AF and the UE.
# I01: the AF chooses the AAnF by the Routing Indicator of the A-KID
# (TS 33.535 cl. 4.4.2 and 6.7): RID 012, which no AAnF of its configuration
# serves, is refused without a request, though the AAnF has the context (N19).
# I02: the default Routing Indicator "0" (TS 23.003 cl. 2.2B) goes to the
# first AAnF of the list: a context of the vector worked-example, with the K_AF
# of af1.akma.example.
# I05: with https, the AAnF by its FQDN (TS 29.510 table 6.1.6.2.2-1 NOTE 1;
# TS 33.501 cl. 13.1.0): the AF does not start with the AAnF by its address.
group_I() {
    local akid012="$1" before after out supiw akidw ip rc
    echo "== I: the AF and the UE"
    before="$(f5_count "$akid012")"
    out="$("$uaclient" -vector rid-012 -vectors "$vectors" -connect "$af_ip:8080" 2>&1)"
    after="$(f5_count "$akid012")"
    expect I01 "an A-KID of a Routing Indicator (012) that no AAnF of the AF serves: 403 AKMA_KEY_NOT_AVAILABLE, without a request to the AAnF (TS 33.535 cl. 6.7)" \
        "$(tr '\n' ' ' <<<"$out")$(grep -acF "A-KID $akid012 refused without a request for its K_AF: A-KID not served by the configuration: no AAnF for the Routing Indicator 012" "$L/af.log") requests $before $after" \
        "403 AKMA_KEY_NOT_AVAILABLE.* 1 requests \([0-9][0-9]*\) \1$"

    supiw="$(vec worked-example supi)"
    akidw="$(vec worked-example a_kid)"
    out="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi $supiw --k-ausf $(vec worked-example k_ausf) --rid 0 --mcc 208 --mnc 93" 2>&1)"
    if grep -qF "a-kid: $akidw" <<<"$out"; then
        out="$("$uaclient" -akid "$akidw" -kaf "$(kaf_of worked-example FF00000001)" -connect "$af_ip:8080" 2>&1)"
    fi
    expect I02 "the default Routing Indicator 0: the AF sends the A-KID to the first AAnF of its list (TS 33.535 cl. 6.7; TS 23.003 cl. 2.2B)" \
        "$out" "session established"
    ssh_b "~/akma-tools/seed remove --nrf $nrf --aanf https://$aanf --supi $supiw" >/dev/null 2>&1

    ip="$(getent hosts "${aanf%:*}" | awk '{ print $1; exit }')"
    af_config "$afcfg" | sed "s#uri: https://${aanf%:*}#uri: https://$ip#" >"$L/afcfg-by-ip.yaml"
    out="$(timeout 10 "$here/build/bin/af" -c "$L/afcfg-by-ip.yaml" 2>&1)"
    rc=$?
    expect I05 "with https, the AF does not start with the AAnF by its address $ip (TS 29.510 table 6.1.6.2.2-1 NOTE 1; TS 33.501 cl. 13.1.0)" \
        "$rc $(tr '\n' ' ' <<<"$out")" "^1 .*with https, the host is the FQDN of the AAnF, not \"$ip\""
}

# group_H: the identities and the keys.
# H01: contexts of the SUPI types NSI, GCI and GLI (TS 23.003 cl. 2.2A), with
# the realm of the NAI in the A-KID (cl. 2.2B) and the K_AF of the oracle;
# the K_AF is compared here and never written to the report.
# H03: the profile of the certificate of K.2 (TS 33.222 cl. 5.3.1.3; TS 33.310
# cl. 6.1.1, 6.1.3a and 6.1.4a), whose sessions R2t and T run, with its
# revocation information, and of the CRL of its CA (TS 33.222 cl. 5.3.1.0;
# TS 33.310 cl. 6.1a).
group_H() {
    local name supi kausf rid akid out got want ok=0 n=0
    for name in supi-nai supi-gci supi-gli; do
        n=$((n + 1))
        supi="$(tvec "$name" supi)" kausf="$(tvec "$name" k_ausf)" rid="$(tvec "$name" rid)" akid="$(tvec "$name" a_kid)"
        out="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi '$supi' --k-ausf $kausf --rid $rid" 2>&1)"
        grep -qF "a-kid: $akid" <<<"$out" || { echo "H01 $name: register: $(head -c 200 <<<"$out")" >>"$L/h01.log"; continue; }
        got="$("$seed_local" retrieve --cert "$sba/af1.pem" --aanf "https://$aanf" --af-id "$(tvec "$name" af_id_transport)" \
            --akid "$akid" 2>&1 | sed -n 's/^kaf: //p')"
        want="$(tvec "$name" k_af)"
        if [ -n "$got" ] && [ "$got" = "$want" ]; then ok=$((ok + 1)); else echo "H01 $name: K_AF differs" >>"$L/h01.log"; fi
        ssh_b "~/akma-tools/seed remove --nrf $nrf --aanf https://$aanf --supi '$supi'" >/dev/null 2>&1
    done
    expect H01 "contexts with SUPI nai-, gci- and gli-: the A-KID with the realm of the NAI and the K_AF of the oracle (TS 33.501 A.7.0; TS 23.003 cl. 2.2B)" \
        "$ok of $n" "^3 of 3$"
    expect H03 "profile of the certificate of K.2: UTF8String names, CA of TS 33.310 cl. 6.1.4a, TLS entity of cl. 6.1.3a with the DNS-ID, one CRL distribution point with the ldap:// and the http:// name, the OCSP responder in the AIA, no TLS feature; the CRL in version 2, signed by the CA (cl. 6.1a)" \
        "$(k2_profile)" "^profile ok$"
}

# k2_profile: "profile ok", or what differs from the profile of
# make-test-ca.sh, with the addresses of the revocation service of this machine.
k2_profile() {
    local t c crl dn bad=""
    t="$(openssl x509 -in "$k2_cert" -noout -text)"
    c="$(openssl x509 -in "$ca" -noout -text)"
    crl="$(openssl crl -in "$here/build/crl/akma-ca.crl" -inform DER -noout -text -CAfile "$ca" 2>&1)"
    dn="$(openssl x509 -in "$ca" -noout -subject -nameopt RFC2253 | sed 's/^subject= *//; s/ /%20/g')"
    openssl x509 -in "$k2_cert" -noout -subject -nameopt show_type,sep_comma_plus |
        grep -q "O=UTF8STRING:.*CN=UTF8STRING:$fqdn" || bad+=" subject"
    openssl x509 -in "$ca" -noout -subject -nameopt show_type,sep_comma_plus | grep -q "O=UTF8STRING:.*CN=UTF8STRING:" || bad+=" CA-subject"
    grep -A1 'Basic Constraints: critical' <<<"$c" | grep -q 'CA:TRUE, pathlen:0' || bad+=" CA-basicConstraints"
    grep -A1 'Key Usage: critical' <<<"$c" | grep -q 'Certificate Sign, CRL Sign' || bad+=" CA-keyUsage"
    grep -q 'Public-Key: (384 bit)' <<<"$c" || bad+=" CA-P-384"
    grep -A1 'X509v3 Key Usage: critical' <<<"$t" | grep -q 'Digital Signature' || bad+=" keyUsage"
    grep -A1 'Extended Key Usage' <<<"$t" | grep -q 'TLS Web Server Authentication' || bad+=" serverAuth"
    grep -A1 'Subject Alternative Name' <<<"$t" | grep -q "DNS:$fqdn" || bad+=" DNS-ID"
    grep -q 'Basic Constraints' <<<"$t" && bad+=" basicConstraints"
    [ "$(crl_names "$k2_cert")" = "$(printf 'Full Name:\nURI:ldap://%s/%s?certificateRevocationList;binary\nURI:http://%s/akma-ca.crl' \
        "$k2_ldap" "$dn" "$k2_http")" ] || bad+=" CRL-distribution-point"
    [ "$(openssl x509 -in "$k2_cert" -noout -ocsp_uri)" = "http://$k2_http/ocsp" ] || bad+=" AIA"
    grep -q 'TLS Feature' <<<"$t" && bad+=" TLS-feature"
    grep -q '^verify OK' <<<"$crl" || bad+=" CRL-signature"
    grep -q 'Version 2 (0x1)' <<<"$crl" || bad+=" CRL-v2"
    grep -q 'Signature Algorithm: ecdsa-with-SHA384' <<<"$crl" || bad+=" CRL-ecdsa-with-SHA384"
    grep -q 'X509v3 Authority Key Identifier' <<<"$crl" && grep -q 'X509v3 CRL Number' <<<"$crl" || bad+=" CRL-extensions"
    if [ -z "$bad" ]; then echo "profile ok"; else echo "differs:$bad"; fi
}

# capif_files: the enrolment information of this machine (TS 33.122 cl. 6.1
# step 1), from the free5GC host: the CA of the CCF and the onboarding
# credential; and the certificate of the access tokens, for H02.
capif_files() {
    mkdir -p "$capif"
    scp -q -o BatchMode=yes "$host:$R/ccf-ca.pem" "$host:$R/af1-external.jwt" "$host:$R/ccf-token.pem" "$capif/" &&
        return 0
    fail CP00 "the CA of the CCF and the onboarding credential not copied from $host"
    return 1
}

# The TLS profiles (TS 24.109 Annex K): what the AF saw of the sessions of
# the UE in R2t, and the negative cases, with the context of the vector
# mnc-3-digits (registered in group A).
group_T() {
    local akid1="$1" unknown="$2" akid3 kaf7 out pid n
    akid3="$(vec mnc-3-digits a_kid)"
    kaf7="$(kaf_of mnc-3-digits 0100000007)"
    echo "== T: TLS profiles"
    expect T01 "K.2 in TLS 1.3 from the UE: Digest with the AF_ID of the cipher suite (TS 33.220 H.3)" \
        "$(grep -aF "UE with A-KID $akid1 authenticated (AF_ID $fqdn.01000113" "$L/af.log")" "nc 00000002"
    expect T02 "K.2 in TLS 1.2 from the UE: AF_ID $fqdn.010001C02B" \
        "$(grep -aF "UE with A-KID $akid1 authenticated (AF_ID $fqdn.010001C02B" "$L/af.log")" "nc 00000001"
    expect T03 "PSK TLS 1.3 from the UE: AF_ID $fqdn.0100000007, the second connection resumed (TS 33.222 cl. 5.4.1.4)" \
        "$(grep -aF "TLS 1.3 PSK handshake with" "$L/af.log" | grep -aF "A-KID $akid1, AF_ID $fqdn.0100000007")" \
        "cipher suite 1301, resumed true"
    expect T04 "PSK TLS 1.2 from the UE: TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, AF_ID $fqdn.010001D001, resumed" \
        "$(grep -aF "TLS 1.2 PSK handshake with" "$L/af.log" | grep -aF "A-KID $akid1, AF_ID $fqdn.010001D001")" \
        "cipher suite D001, resumed true"
    out="$(psk_get "$akid3" "$kaf7" "$af_ip:8444")"
    expect T05 "PSK TLS 1.3 with OpenSSL as the UE: 200 with the A-KID" "$out" "\"aKid\":\"$akid3\""
    out="$("$uaclient" -profile psk-tls12 -connect "$af_ip" -vector mnc-3-digits -vectors "$vectors" 2>&1)"
    expect T06 "PSK TLS 1.2 with the K_AF of another AF_ID: handshake fails" "$out" "wolftls: handshake"
    out="$("$uaclient" -profile psk-tls13 -connect "$af_ip" -akid "$unknown" -kaf "$kaf7" 2>&1)"
    expect T07 "PSK TLS 1.3 with an A-KID unknown to the AAnF: handshake refused" "$out" "wolftls: handshake"
    expect T07b "the AF logs K_AKMA_NOT_PRESENT of the AAnF" \
        "$(grep -aF "No K_AKMA at the AAnF for A-KID $unknown (AF_ID $fqdn.0100000007)" "$L/af.log")" "handshake refused"
    out="$("$uaclient" -profile psk-tls13 -psk-ke-only -connect "$af_ip" -akid "$akid3" -kaf "$kaf7" 2>&1)"
    expect T08 "PSK TLS 1.3 offering psk_ke only: refused (TS 33.210 cl. 6.2.2)" "$out" "wolftls: handshake"
    out="$("$uaclient" -profile digest-tls -ca "$ca" -connect "$af_ip" -fqdn af2.akma.example -vector mnc-3-digits -vectors "$vectors" 2>&1)"
    expect T09 "K.2 with the certificate of another FQDN: the UE ends the TLS (TS 33.222 cl. 5.3.1.3)" "$out" "not af2.akma.example"

    pid="$(psk_variant af3 "$af_ip:8446" "fqdn: af3.akma.example")"
    sleep 1
    out="$("$uaclient" -profile psk-tls13 -connect "$af_ip:8446" -fqdn af3.akma.example -akid "$akid3" -kaf "$kaf7" 2>&1)"
    expect T10 "AF_ID of a profile outside the policy of the AAnF: handshake refused" "$out" "wolftls: handshake"
    expect T10b "the AAnF refused the AF_ID" "$(grep -aF "not obtained" "$L/af-af3.log")" "AAnF answered 403"
    kill "$pid" 2>/dev/null

    # K_AF of 1 h seen 10 s before its expiry by an AF clock 3590 s ahead
    # (TS 33.535 cl. 6.4.2): the AF closes the TLS session at the expiry.
    # The AAnF keeps a K_AF until its own expiry and gives the same one back,
    # also when the same K_AUSF registers the context again. Removing the
    # context (TS 33.535 cl. 6.6) and registering it again (the seed tool, as
    # an AUSF) gives the AAnF a fresh K_AF, as a new primary authentication
    # would with a new A-KID.
    fresh_context() {
        ssh_b "~/akma-tools/seed remove --nrf $nrf --aanf https://$aanf --supi $(vec mnc-3-digits supi); ~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi $(vec mnc-3-digits supi) --k-ausf $(vec mnc-3-digits k_ausf) --rid 7 --mcc 310 --mnc 410" >/dev/null 2>&1
    }
    pid="$(psk_variant refetch "$af_ip:8447" "clockOffset: 3590s" "kafExpiry: refetch")"
    fresh_context
    sleep 1
    psk_get "$akid3" "$kaf7" "$af_ip:8447" >"$L/t11-1.out"
    timeout 20 openssl s_client -quiet -tls1_3 -connect "$af_ip:8447" -servername "$fqdn" \
        -psk_identity "3GPP-AKMA;$akid3" -psk "$kaf7" </dev/null >"$L/t11-held.out" 2>&1
    expect T11 "K_AF expired: the AF closes the TLS session (close_notify)" \
        "$(wait_log "$L/af-refetch.log" "expired: TLS 1.3 session with" 5 && echo closed)" "closed"
    fresh_context
    out="$(psk_get "$akid3" "$kaf7" "$af_ip:8447")"
    expect T12 "after the expiry, policy refetch: the AF asks the AAnF again and a new handshake succeeds" \
        "$(grep -aF "requesting it again from the AAnF (policy refetch)" "$L/af-refetch.log")$out" "\"aKid\":\"$akid3\""
    expect T12b "after the expiry, policy refetch: a second K_AF from the AAnF" \
        "$(grep -acF "K_AF for A-KID $akid3 and AF_ID $fqdn.0100000007 obtained" "$L/af-refetch.log")" "^2$"
    kill "$pid" 2>/dev/null
    pid="$(psk_variant reject "$af_ip:8448" "clockOffset: 3590s" "kafExpiry: reject")"
    fresh_context
    sleep 1
    psk_get "$akid3" "$kaf7" "$af_ip:8448" >"$L/t13-1.out"
    sleep 11
    out="$(psk_get "$akid3" "$kaf7" "$af_ip:8448")"
    expect T13 "after the expiry, policy reject: the first handshake had a session, the second none" \
        "$(grep -c '"aKid"' "$L/t13-1.out")$(grep -c '"aKid"' <<<"$out")" "^10$"
    expect T13b "after the expiry, policy reject: the AF refuses the expired K_AF" \
        "$(grep -aF "K_AF for A-KID $akid3 expired" "$L/af-reject.log")" "access rejected (policy reject)"
    kill "$pid" 2>/dev/null
}

# The AF outside the operator network, through the NEF (TS 33.535 cl. 6.3),
# as API invoker of CAPIF (TS 29.522 cl. 7.2), and anonymous access
# (cl. 6.2.2). The extra AFs stay up for the Ua* of the UE (R2n) and are
# stopped in group B. The access token of the NRF for 3gpp-akma, for E05, comes
# from the seed tool on the free5GC host.
group_nef() {
    local akid1="$1" name
    echo "== A (NEF): AF outside the operator network and anonymous access"
    extra_pids+=("$(capif_variant nef "$af_ip:8083")")
    extra_pids+=("$(capif_variant nef-anon "$af_ip:8084" "anonymous: true")")
    extra_pids+=("$(af_variant anon "$afcfg" "$af_ip:8085" "anonymous: true")")
    extra_pids+=("$(PSK_BASE="$(capif_config nef-psk 8466)" psk_variant nef-psk "$af_ip:8456")")
    for name in nef nef-anon nef-psk; do
        wait_log "$L/af-$name.log" "The NEF has the authentication data of API invoker" 30
    done
    expect E00 "AFs outside the operator network onboarded at the CCF, with the NEF discovered there" \
        "$(cat "$L/af-nef.log" "$L/af-nef-anon.log" "$L/af-nef-psk.log" | grep -ac 'The NEF has the authentication data')" "^3$"
    (umask 077 && ssh_b "~/akma-tools/seed token --nrf $nrf --target NEF --scope 3gpp-akma" >"$L/.nrf-token" 2>/dev/null)
    # A context with the default Routing Indicator, "0" (TS 23.003 cl. 2.2B),
    # for G10.
    local supi0="imsi-208930000000096" akid0
    akid0="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi $supi0 --k-ausf $(vec rid-012 k_ausf) --rid 0 --mcc 208 --mnc 93" 2>&1 |
        sed -n 's/^a-kid: //p')"
    python3 -I "$here/scripts/negative/nef_api.py" "$ccf" "$capif/ccf-ca.pem" "$capif/af1-external.jwt" \
        "$nef" "$aanf" "$akid1" "$sba" "$L/.nrf-token" "$akid0" >>"$results" 2>&1
    rm -f "$L/.nrf-token"
    ssh_b "~/akma-tools/seed remove --nrf $nrf --aanf https://$aanf --supi $supi0" >/dev/null 2>&1
}

# The AF outside the operator network as API invoker of CAPIF (TS 29.522
# cl. 7.2) and a second API invoker in Python, independent of the Go code.
# The AF stays up for the Ua* of the UE (R2c) and offboards in group B.
capif_secret=""
group_cp() {
    local akid1="$1" out
    echo "== A (CAPIF): the AF as API invoker of the CCF"
    extra_pids+=("$(capif_variant capif "$af_ip:8086")")
    wait_log "$L/af-capif.log" "The NEF has the authentication data of API invoker" 30
    expect CP00 "the AF in CAPIF mode starts: onboarding, discovery, OAUTH and check-authentication" \
        "$(grep -acE 'Onboarded at the CCF|3gpp-akma discovered at|Security method OAUTH|The NEF has the authentication data' \
            "$L/af-capif.log")" "^4$"
    # OC08: the server of the notifications of the AF in CAPIF mode staples
    # the response of the certificate of the API invoker; from the free5GC
    # host, with the client certificate of the CCF (TS 33.122 cl. 6.3.1.1).
    out="$(ssh_b "cd ~/free5gc && for v in -tls1_3 -tls1_2; do for sni in '-servername $fqdn' -noservername; do
        timeout 10 openssl s_client -connect $af_ip:8096 \$sni \$v -status -cert cert/ccf.pem -key cert/ccf.key \
            </dev/null 2>&1 | grep -c -e 'OCSP Response Status: successful' -e 'Cert Status: good'; done; done" 2>&1 |
        tr '\n' ' ')"
    expect OC08.af "the notifications of the AF in CAPIF mode, from the free5GC host with ccf.pem: the response of the certificate of the API invoker stapled, good, in TLS 1.3 and 1.2, with and without SNI" \
        "$out" "^2 2 2 2 $"
    # LD05: ccf.pem came there without an OCSP response, and the AF checked it
    # with the CRL of the CA of the CCF, from the directory (TS 33.310 cl. 6.1a
    # and 6.3.1).
    expect LD05.capif "the AF in CAPIF mode fetched the CRL of the CA of the CCF from the directory, for ccf.pem without a response: by the ldap:// name of ccf.pem, no fall back to HTTP" \
        "$(crl_fetches "$L/ccf.pem" <"$L/af-capif.log")" "^[1-9][0-9]* 0$"
    # OC10: the AF at the NEF with the OCSP response of the certificate of the
    # API invoker in TLS 1.3 (RFC 8446 cl. 4.4.2.1). For the API invokers a
    # good response does not replace the CRL of the CA of the CCF, which
    # revokes at any moment (TS 33.122 cl. 6.8 steps 8 and 9): the first load
    # of that CRL by the NEF comes with the good response of the first API
    # invoker, within 2 s, and not at the first client without a response.
    local log inv
    log="$(state FREE5GC_LOG)"
    inv="$(capif_state apiInvokerId)"
    out="$(ssh_b "grep -aF 'NF=\"NEF\"' '$log'" | awk -v mine="TLS peer ${inv:-none}: OCSP good" '
        function secs(line, a) {
            if (!match(line, /time="[0-9-]+T[0-9:.]+/)) return -1
            split(substr(line, RSTART + 17, RLENGTH - 17), a, ":")
            return a[1] * 3600 + a[2] * 60 + a[3]
        }
        BEGIN { good = -1 }
        index($0, mine) { n++ }
        /TLS peer [0-9a-f-]+: OCSP good/ { good = secs($0) }
        /CRL [^ ]*(ccf-ca\.crl|CN=CAPIF%20core%20function%20test%20CA[^ ]*) loaded:/ && crl == "" {
            if (good < 0) crl = "loaded without a good response before"
            else if (secs($0) - good <= 2) crl = "loaded with the response"
            else crl = "loaded later"
        }
        END { print n + 0, (crl != "" ? crl : "not loaded") }')"
    expect OC10.nef "the AF in CAPIF mode at the NEF: accepted, the NEF logs TLS peer <API invoker>: OCSP good, and loads the CRL of the CA of the CCF with the good response of the first API invoker" \
        "$out" "^[1-9][0-9]* loaded with the response$"
    # LD05: the NEF fetched that CRL by the ldap:// name of the distribution
    # point of the certificates of the CA of the CCF (TS 33.310 cl. 6.1a).
    expect LD05.nef "the NEF fetched the CRL of the CA of the CCF from the directory: by the ldap:// name of the certificates of that CA, no fall back to HTTP" \
        "$(ssh_b "grep -aF 'NF=\"NEF\"' '$log'" | crl_fetches "$L/ccf.pem")" "^[1-9][0-9]* 0$"
    # TS 33.535 cl. 6.3 step 1: the AF takes the home network of the UE from
    # the A-KID; an A-KID of a home network without a CCF in its configuration
    # is refused without a request.
    out="$("$uaclient" -vector mnc-3-digits -vectors "$vectors" -connect "$af_ip:8086" 2>&1)"
    expect I03 "outside the operator network, an A-KID of another home network (5gc.mnc410.mcc310.3gppnetwork.org): 403 AKMA_KEY_NOT_AVAILABLE, without a request (TS 33.535 cl. 6.3 step 1)" \
        "$(tr '\n' ' ' <<<"$out")$(grep -acF "no CAPIF core function for the home network 5gc.mnc410.mcc310.3gppnetwork.org" "$L/af-capif.log")" \
        "403 AKMA_KEY_NOT_AVAILABLE.* 1$"
    capif_secret="$(capif_state onboardingSecret)"
    python3 -I "$here/scripts/negative/capif_api.py" --capif5 "$capif5" "$ccf" "$capif/ccf-ca.pem" \
        "$capif/af1-external.jwt" "$nef" "$aanf" "$akid1" "$(capif_state apiInvokerId)" "$sba" "${gpsi_args[@]}" \
        >>"$results" 2>&1
    # CP25 in the log of free5GC: the NEF and the CCF on the offboarding of
    # CP18 (TS 33.122 cl. 6.8 steps 7 to 10).
    local id
    id="$(sed -n 's/^[A-Z]* CP01 .*: [0-9]* invoker \([0-9a-f-]*\),.*/\1/p' "$results" | tail -1)"
    expect CP25.nef "the NEF, notified of the offboarding of CP18, deletes the data of the API invoker and closes its TLS connection" \
        "$(ssh_b "grep -acF -- 'API invoker $id offboarded (CCF event): data deleted, 1 TLS connections closed' '$log'")" "^1$"
    expect CP25.ccf "API_INVOKER_OFFBOARDED notified by the CCF to the NEF (nef-aef), answered 204" \
        "$(ssh_b "grep -aF -- 'API_INVOKER_OFFBOARDED notified to nef-aef' '$log'" | grep -acE ': 204([" ]|$)')" "^[1-9]"
    # CP27 and CP29 in the log of free5GC: the NEF and the CCF on the
    # revocations (TS 23.222 cl. 8.23.3 and 8.23.4).
    local limited revoked
    limited="$(sed -n 's/^PASS CP27 .*: invoker \([0-9a-f-]*\), .*/\1/p' "$results" | tail -1)"
    revoked="$(sed -n 's/^PASS CP29 .*: invoker \([0-9a-f-]*\), .*/\1/p' "$results" | tail -1)"
    expect CP27.nef "the NEF has the CCF revoke the API invoker of CP27, past the usage limit: 204" \
        "$(ssh_b "grep -aF -- 'API invoker ${limited:-none} over the usage limit' '$log'")" "revocation at the CCF 204"
    expect CP27.ccf "the CCF notifies the API invoker of CP27 of the revocation, answered 204" \
        "$(ssh_b "grep -aF -- 'API invoker ${limited:-none} notified of the revocation' '$log'")" \
        "notified of the revocation: 204"
    expect CP29.nef "the NEF, asked by the CCF, revokes the API invoker of CP29 and closes its TLS connection" \
        "$(ssh_b "grep -aF -- 'Authorization of API invoker ${revoked:-none} revoked by the CCF for' '$log'")" \
        "(UNEXPECTED_REASON): 1 TLS connections closed"
    # CP31 in the log of free5GC: the CCF stores a log of the NEF for each
    # K_AF request of the API invoker of CP01 with the token of the CCF
    # (TS 23.222 cl. 8.19.3; TS 29.222 cl. 5.8), and the NEF loses none.
    local logs=4
    [ "${#gpsi_args[@]}" -gt 0 ] && logs=8
    expect CP31 "the $logs K_AF requests of the API invoker of CP01 with the token of the CCF (CP06, CP07, CP16, CP17 and M10 to M13) logged by the NEF at the CCF, and no log lost" \
        "$(ssh_b "grep -acE -- 'Invocation log [0-9a-f-]+ of AEF nef-aef, API invoker ${id:-none}: 1 entries' '$log'; grep -acF -- 'API invocation logs lost' '$log'" | tr '\n' ' ')" \
        "^$logs 0 $"
}

# CP30: the API management function revokes by OAM, on the free5GC host, the
# authorization of the AF in CAPIF mode (TS 23.222 cl. 8.23.4); the CCF
# notifies the AF (TS 29.222 cl. 8.5.3.2), which discards its access token,
# and K_AF of an A-KID that the AF does not have is refused as when the NEF
# does not answer. CP19 then offboards the revoked AF.
revoke_capif() {
    local akid2="$1" id out
    id="$(capif_state apiInvokerId)"
    # The paths of ccfcfg.yaml are relative to the directory of free5GC.
    out="$(ssh_b "cd ~/free5gc && ./bin/ccf revoke -c config/ccfcfg.yaml --cert cert/sba/capif-mgmt.pem \
        --key cert/sba/capif-mgmt.key --invoker ${id:-none} --api 3gpp-akma" 2>&1)"
    expect CP30.oam "ccf revoke of the AF in CAPIF mode, on the free5GC host: 200, with the 200 of the NEF" \
        "$out" '"aefId":"nef-aef","status":200'
    wait_log "$L/af-capif.log" "Authorization of API invoker ${id:-none} revoked by the CCF for" 10
    expect CP30.af "the AF in CAPIF mode, notified by the CCF, discards its access token" \
        "$(grep -aF "Authorization of API invoker ${id:-none} revoked by the CCF for" "$L/af-capif.log")" \
        "(UNEXPECTED_REASON): access token discarded"
    out="$("$uaclient" -akid "$akid2" -kaf "$(printf '%063d1' 0)" -connect "$af_ip:8086" 2>&1)"
    expect CP30 "after the revocation, K_AF of A_KID_2 through the AF in CAPIF mode: 503 AANF_UNAVAILABLE" \
        "$out" "503 AANF_UNAVAILABLE"
}

# The GPSI of the UE through the NEF (TS 33.535 cl. 6.3 step 5) and from the
# AAnF (cl. 6.2.1 steps 3, 4 and 8), with test contexts whose identity data
# gpsi_setup writes in the UDR of the free5GC host (TS 29.505 table 5.4.2.7-1)
# and group_M deletes: the context of the vector worked-example, with an
# MSISDN, an External Identifier and one External Identifier for each AF_ID of
# a GPSI policy, af6.akma.example.FF00000001 of the NEF and
# af7.akma.example.FF00000001 of the AAnF; a context with an MSISDN only; and a
# context without identity data. capif_api.py checks M10 to M13 with them, and
# aanf_api.py M16 to M21.
gpsi_ext="extid-af6-ue3@akma.example"
gpsi_af7="extid-af7-ue3@akma.example"
gpsi_supim="imsi-208930000000097"
gpsi_msisdnm="msisdn-5511999990097"
gpsi_supin="imsi-208930000000093"
gpsi_args=()
gpsi_akidm=""
gpsi_akidn=""
gpsi_setup() {
    local p="~/akma-free5gc/free5gc/scripts/provision-gpsi.sh" out supiw
    supiw="$(vec worked-example supi)"
    echo "== M: the GPSI through the NEF and from the AAnF"
    out="$(ssh_b "$p $supiw --msisdn msisdn-5511999990003 --extid extid-ue3@akma.example \
            --af af6.akma.example.FF00000001=$gpsi_ext --af af7.akma.example.FF00000001=$gpsi_af7 &&
            $p $gpsi_supim --msisdn $gpsi_msisdnm && $p $gpsi_supin --delete" 2>&1)"
    out+="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi $supiw --k-ausf $(vec worked-example k_ausf) --rid 0 --mcc 208 --mnc 93" 2>&1)"
    gpsi_akidm="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi $gpsi_supim --k-ausf $(vec rid-012 k_ausf) --rid 0000 --mcc 208 --mnc 93" 2>&1 |
        sed -n 's/^a-kid: //p')"
    gpsi_akidn="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi $gpsi_supin --k-ausf $(vec rid-012 k_ausf) --rid 0000 --mcc 208 --mnc 93" 2>&1 |
        sed -n 's/^a-kid: //p')"
    expect M09 "identity data in the UDR (provision-gpsi.sh) and contexts for the GPSI checks" \
        "$(tr '\n' ' ' <<<"$out") $gpsi_akidm $gpsi_akidn" \
        "$gpsi_ext.*$gpsi_af7.*identityData: 'none'.*a-kid: $(vec worked-example a_kid).* rid0000\..* rid0000\."
    gpsi_args=("$(vec worked-example a_kid)" "$gpsi_ext" "$gpsi_akidm")
}

# group_M: M14, the AF outside the operator network with the FQDN
# af6.akma.example gives the UE its Ua* and has the GPSI in its log; M15, the
# UDM translated the SUPI of the context worked-example for M10 and M14 only:
# not for the anonymous request (M11) nor for the AF outside the policy (M12).
# The GPSI from the AAnF to an AF inside the operator network, with
# AKMA_GPSI_Support (TS 29.535 cl. 4.2.2.3.2): M16 to M21, from aanf_api.py; M22,
# the registration carries the SUPI only; M23, the feature in the profile of
# the AAnF at the NRF; M24, the AF with the FQDN af7.akma.example and
# gpsiSupport gives the UE its Ua* and has the GPSI in its log; M25, the UDM
# translated the SUPI of the context worked-example into the GPSI of the AF_ID
# af7.akma.example.FF00000001, which it gives for that af-id only, for M16 and
# M24, and for nothing else but the NEF (M10, M14).
group_M() {
    local supiw akidw out
    supiw="$(vec worked-example supi)"
    akidw="$(vec worked-example a_kid)"
    sed -E "s#^(  fqdn: ).*#\1af6.akma.example#" "$(capif_config gpsi 8097)" >"$L/capif-gpsi-af6.yaml"
    extra_pids+=("$(af_variant gpsi "$L/capif-gpsi-af6.yaml" "$af_ip:8087")")
    wait_log "$L/af-gpsi.log" "The NEF has the authentication data of API invoker" 30
    out="$("$uaclient" -akid "$akidw" -kaf "$(kaf_for worked-example af6.akma.example FF00000001)" \
        -fqdn af6.akma.example -connect "$af_ip:8087" 2>&1)"
    expect M14 "the AF af6.akma.example outside the operator network: Ua* of the UE, and the GPSI of the UE from the NEF in its log (TS 33.535 cl. 6.3 step 5)" \
        "$(tr '\n' ' ' <<<"$out") $(grep -acF "GPSI of A-KID $akidw for AF_ID af6.akma.example.FF00000001: $gpsi_ext" "$L/af-gpsi.log")" \
        "session established.* 1$"
    expect M15 "the UDM translated the SUPI for the AF of the GPSI policy only (M10, M14): not with the UE Id not needed indication nor for another AF" \
        "$(f5_count "Identifier translation of $supiw: GPSI $gpsi_ext")" "^2$"

    python3 -I "$here/scripts/negative/aanf_api.py" --gpsi "$aanf" "$sba" "$akidw" "$supiw" "$gpsi_af7" \
        "$gpsi_akidm" "$gpsi_msisdnm" "$gpsi_akidn" >>"$results" 2>&1
    out="$(ssh_b "~/akma-tools/seed register --nrf $nrf --aanf https://$aanf --supi imsi-208930000000099 --k-ausf $(vec rid-012 k_ausf) --rid 0000 --mcc 208 --mnc 93 --gpsi msisdn-5511999990000 --gpsi-only --supp-feat 1" 2>&1)"
    expect M22 "AkmaKeyInfo with AKMA_GPSI_Support and the gpsi in place of the supi: 400 MANDATORY_IE_MISSING, the registration carries the SUPI only (TS 33.535 cl. 6.1 step 4 and cl. 7.1.2)" \
        "$out" "400 (MANDATORY_IE_MISSING; /supi"
    ssh_b "~/akma-tools/seed discover --nrf $nrf --requester AF" >"$L/m23-aanf-profiles.json" 2>"$L/m23-discover.err"
    out="$(python3 -I -c 'import json, sys
print(" ".join(s.get("serviceName", "") + "=" + s.get("supportedFeatures", "")
               for p in json.load(open(sys.argv[1])) for s in p.get("nfServices", [])))' "$L/m23-aanf-profiles.json" 2>&1)"
    expect M23 "the profile of the AAnF at the NRF: naanf-akma with supportedFeatures 1, AKMA_GPSI_Support (TS 29.500 cl. 6.6.2; TS 29.510 table 6.1.6.2.3-1)" \
        "$out" "^naanf-akma=1$"

    sed -E "s#^(  fqdn: ).*#\1af7.akma.example#" "$afcfg" >"$L/afcfg-gpsi-af7.yaml"
    extra_pids+=("$(af_variant gpsi-in "$L/afcfg-gpsi-af7.yaml" "$af_ip:8088" "gpsiSupport: true")")
    wait_log "$L/af-gpsi-in.log" "listening on $af_ip:8088" 30
    out="$("$uaclient" -akid "$akidw" -kaf "$(kaf_for worked-example af7.akma.example FF00000001)" \
        -fqdn af7.akma.example -connect "$af_ip:8088" 2>&1)"
    expect M24 "the AF af7.akma.example inside the operator network, with gpsiSupport: Ua* of the UE, and the GPSI of the UE from the AAnF in its log (TS 33.535 cl. 6.2.1 step 8)" \
        "$(tr '\n' ' ' <<<"$out") $(grep -acF "with AKMA_GPSI_Support" "$L/af-gpsi-in.log") $(grep -acF "GPSI of A-KID $akidw for AF_ID af7.akma.example.FF00000001: $gpsi_af7" "$L/af-gpsi-in.log")" \
        "session established.* 1 1$"
    expect M25 "the UDM translated the SUPI into the GPSI of the AF_ID of the GPSI policy of the AAnF only with AKMA_GPSI_Support and without anonInd (M16, M24), and for nothing else but the NEF (M10, M14)" \
        "$(f5_count "Identifier translation of $supiw: GPSI $gpsi_af7") $(f5_count "Identifier translation of $supiw:")" "^2 4$"
    ssh_b "~/akma-tools/seed remove --nrf $nrf --aanf https://$aanf --supi $supiw; ~/akma-tools/seed remove --nrf $nrf --aanf https://$aanf --supi $gpsi_supim;
        ~/akma-tools/seed remove --nrf $nrf --aanf https://$aanf --supi $gpsi_supin;
        ~/akma-free5gc/free5gc/scripts/provision-gpsi.sh $supiw --delete; ~/akma-free5gc/free5gc/scripts/provision-gpsi.sh $gpsi_supim --delete" \
        >"$L/m-cleanup.out" 2>&1
}

# The DTLS profiles (TS 33.535 Annex C): what the AF saw of the associations
# of the UE in R2d, a UE independent of wolfSSL, and the refusals.
group_D() {
    local akid1="$1" unknown="$2" akid3 kaf9 out
    akid3="$(vec mnc-3-digits a_kid)"
    kaf9="$(kaf_of mnc-3-digits 0100000009)"
    echo "== D: DTLS profiles"
    expect D01 "DTLS 1.3 from the UE: AF_ID $fqdn.0100000009, the second association resumed" \
        "$(grep -aF "DTLS 1.3 PSK handshake with" "$L/af.log" | grep -aF "A-KID $akid1, AF_ID $fqdn.0100000009")" \
        "cipher suite 1301, resumed true"
    expect D02 "DTLS 1.2 from the UE: TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, AF_ID $fqdn.010001D001, resumed" \
        "$(grep -aF "DTLS 1.2 PSK handshake with" "$L/af.log" | grep -aF "A-KID $akid1, AF_ID $fqdn.010001D001")" \
        "cipher suite D001, resumed true"
    if [ -n "${OPENSSL_DTLS13:-}" ]; then
        # CoAP GET coaps://af1.akma.example/ua/v1/session (RFC 7252 cl. 3),
        # built by hand: CON, token "abcd", Uri-Host, Uri-Path.
        out="$(printf '\x44\x01\x12\x34abcd\x3d\x03af1.akma.example\x82ua\x02v1\x07session' |
            timeout 10 "$OPENSSL_DTLS13" s_client -quiet -dtls1_3 -connect "$af_ip:5684" -servername "$fqdn" \
                -psk_identity "3GPP-AKMA;$akid3" -psk "$kaf9" 2>&1 | tr -c '[:print:]' ' ')"
        expect D03 "PSK DTLS 1.3 with OpenSSL as the UE ($("$OPENSSL_DTLS13" version | cut -d' ' -f1,2)): CoAP 2.05 with the A-KID" \
            "$out" "\"aKid\":\"$akid3\""
    else
        skip D03 "PSK DTLS 1.3 with OpenSSL as the UE: no OPENSSL_DTLS13"
    fi
    out="$("$uaclient" -profile psk-dtls13 -connect "$af_ip" -akid "$unknown" -kaf "$kaf9" 2>&1)"
    expect D04 "DTLS 1.3 with an A-KID unknown to the AAnF: handshake refused" "$out" "wolftls: handshake"
    expect D04b "the AF logs K_AKMA_NOT_PRESENT of the AAnF" \
        "$(grep -aF "No K_AKMA at the AAnF for A-KID $unknown (AF_ID $fqdn.0100000009)" "$L/af.log")" "handshake refused"
    out="$("$uaclient" -profile psk-dtls13 -connect "$af_ip" -vector mnc-3-digits -vectors "$vectors" 2>&1)"
    expect D05 "DTLS 1.3 with the K_AF of another AF_ID: handshake fails" "$out" "wolftls: handshake"
}

# The OSCORE profile (TS 33.535 Annex D): what the AF saw of the requests of
# the UE in R2o, the independent check with libcoap, the negative cases, and
# the expiry of K_AF with the clock-shifted AFs of group T.
group_O() {
    local akid1="$1" unknown="$2" akid3 kaf8 out pid
    akid3="$(vec mnc-3-digits a_kid)"
    kaf8="$(kaf_of mnc-3-digits 0100000008)"
    echo "== O: OSCORE profile"
    expect O01 "OSCORE from the UE: four POST /akma, AF_ID $fqdn.0100000008, one K_AF from the AAnF" \
        "$(grep -acF "OSCORE context for A-KID $akid1, AF_ID $fqdn.0100000008" "$L/af.log")$(grep -acF "K_AF for A-KID $akid1 and AF_ID $fqdn.0100000008 obtained" "$L/af.log")" "^41$"
    expect O02 "six requests of the UE protected by OSCORE served (D.3.2 steps 5 and 6)" \
        "$(grep -acF "UE with A-KID $akid1 served over OSCORE (AF_ID $fqdn.0100000008)" "$L/af.log")" "^6$"
    expect O03 "the context renewed twice by RFC 8613 Appendix B.2 (D.3.4)" \
        "$(grep -aF "OSCORE context of A-KID $akid1, AF_ID $fqdn.0100000008 with UE-SID" "$L/af.log" |
            grep -acF "renewed (RFC 8613 Appendix B.2), ID Context")" "^2$"
    if [ -n "${LIBCOAP_CLIENT:-}" ]; then
        out="$(python3 -I "$here/scripts/oscore-check.py" --coap-client "$LIBCOAP_CLIENT" --af "$af_ip:5683" \
            --fqdn "$fqdn" --akid "$akid3" --kaf "$kaf8" --dir "$L/oscore-check" 2>&1)"
        expect O04 "OSCORE with coap-client of libcoap as the UE, context from oscore-check.py: 2.05 with the A-KID" \
            "$out" "\"aKid\":\"$akid3\""
        out="$(python3 -I "$here/scripts/oscore-check.py" --coap-client "$LIBCOAP_CLIENT" --af "$af_ip:5683" \
            --fqdn "$fqdn" --akid "$akid3" --kaf "$kaf8" --dir "$L/oscore-check" --osc-inp-alg 11 2>&1)"
        expect O05 "OSC-INP with another AEAD algorithm: 4.00 OSC_INP_NOT_SUPPORTED" "$out" "4.00.*OSC_INP_NOT_SUPPORTED"
    else
        skip O04 "OSCORE with coap-client of libcoap as the UE: no LIBCOAP_CLIENT"
        skip O05 "OSC-INP with another AEAD algorithm: no LIBCOAP_CLIENT"
    fi
    out="$("$uaclient" -profile oscore -connect "$af_ip" -akid "$unknown" -kaf "$kaf8" 2>&1)"
    expect O06 "OSCORE with an A-KID unknown to the AAnF: 4.03 AKMA_KEY_NOT_AVAILABLE" "$out" "4.03 AKMA_KEY_NOT_AVAILABLE"
    expect O06b "the AF logs K_AKMA_NOT_PRESENT of the AAnF" \
        "$(grep -aF "No K_AKMA at the AAnF for A-KID $unknown (AF_ID $fqdn.0100000008)" "$L/af.log")" "OSCORE context refused"
    out="$("$uaclient" -profile oscore -connect "$af_ip" -vector mnc-3-digits -vectors "$vectors" 2>&1)"
    expect O07 "OSCORE with the K_AF of another AF_ID: 4.00 Decryption failed (RFC 8613 cl. 8.2)" "$out" \
        '4.00 response "Decryption failed"'

    # K_AF of 1 h seen 10 s before its expiry by an AF clock 3590 s ahead
    # (TS 33.535 cl. 6.4.2), as in group T.
    pid="$(PSK_TYPE=oscore psk_variant oscore-refetch "$af_ip:5687" "clockOffset: 3590s" "kafExpiry: refetch")"
    fresh_context
    sleep 1
    "$uaclient" -profile oscore -connect "$af_ip:5687" -akid "$akid3" -kaf "$kaf8" >"$L/o-refetch-1.out" 2>&1
    expect O08 "K_AF expired: the AF removes the OSCORE context" \
        "$(grep -c "AF authenticated by the OSCORE context" "$L/o-refetch-1.out")$(wait_log "$L/af-oscore-refetch.log" "expired: OSCORE context with UE-SID" 25 && echo removed)" "^1removed$"
    fresh_context
    out="$("$uaclient" -profile oscore -connect "$af_ip:5687" -akid "$akid3" -kaf "$kaf8" 2>&1)"
    expect O09 "after the expiry, policy refetch: a new POST /akma, with a second K_AF from the AAnF" \
        "$(grep -c "AF authenticated by the OSCORE context" <<<"$out")$(grep -acF "K_AF for A-KID $akid3 and AF_ID $fqdn.0100000008 obtained" "$L/af-oscore-refetch.log")" "^12$"
    kill "$pid" 2>/dev/null
    pid="$(PSK_TYPE=oscore psk_variant oscore-reject "$af_ip:5688" "clockOffset: 3590s" "kafExpiry: reject")"
    fresh_context
    sleep 1
    "$uaclient" -profile oscore -connect "$af_ip:5688" -akid "$akid3" -kaf "$kaf8" >"$L/o-reject-1.out" 2>&1
    sleep 11
    out="$("$uaclient" -profile oscore -connect "$af_ip:5688" -akid "$akid3" -kaf "$kaf8" 2>&1)"
    expect O10 "after the expiry, policy reject: the first POST had a context, the second 4.03 KAF_EXPIRED" \
        "$(grep -c "AF authenticated by the OSCORE context" "$L/o-reject-1.out")$(tr '\n' ' ' <<<"$out")" \
        "^1.*4.03 KAF_EXPIRED"
    kill "$pid" 2>/dev/null
}

group_B() { # after the new authentication
    local akid1 akid2
    akid1="$(state A_KID_1)"
    akid2="$(state A_KID_2)"
    revoke_capif "$akid2"
    stop_extra
    expect E12 "AFs outside the operator network offboarded from the CCF (TS 33.122 cl. 6.8)" \
        "$(cat "$L/af-nef.log" "$L/af-nef-anon.log" "$L/af-nef-psk.log" | grep -ac 'Offboarded from the CCF')" "^3$"
    expect CP19 "the AF in CAPIF mode offboards when it stops (TS 33.122 cl. 6.8)" \
        "$(grep -c 'Offboarded from the CCF' "$L/af-capif.log")" "^1$"
    if grep -aqE 'eyJ[A-Za-z0-9_-]{8,}|PRIVATE KEY' "$L/af-capif.log" "$L"/af-nef*.log ||
        { [ -n "$capif_secret" ] && grep -aqF -- "$capif_secret" "$L/af-capif.log"; }; then
        fail CP20.af "no access token, onboarding credential, onboarding secret or private key in the log of the AF"
    else
        pass CP20.af "no access token, onboarding credential, onboarding secret or private key in the log of the AF"
    fi
    # CP35: the logs of the CCF, of the NEF and of the AFs in CAPIF mode,
    # with the events and the revocations of the API invokers; the secret
    # goes by the standard input, not in the command.
    if ssh_b "grep -aqE 'eyJ[A-Za-z0-9_-]{8,}|PRIVATE KEY' '$(state FREE5GC_LOG)'" ||
        { [ -n "$capif_secret" ] && ssh_b "grep -aqF -f - '$(state FREE5GC_LOG)'" <<<"$capif_secret"; } ||
        grep -aqE 'eyJ[A-Za-z0-9_-]{8,}|PRIVATE KEY' "$L/af-capif.log" "$L"/af-nef*.log "$L/af-gpsi.log" \
            2>/dev/null; then
        fail CP35 "no access token, onboarding secret or private key in the logs of the CCF, of the NEF and of the AFs in CAPIF mode"
    else
        pass CP35 "no access token, onboarding secret or private key in the logs of the CCF, of the NEF and of the AFs in CAPIF mode"
    fi
    echo "== B: A-KID after a new authentication"
    expect B1 "previous A-KID refused by the AAnF: 403 K_AKMA_NOT_PRESENT (TS 33.535 cl. 6.1 NOTE 1a)" "$(retrieve "$akid1")" "^403 (K_AKMA_NOT_PRESENT)"
    expect B2 "new A-KID: 200" "$(retrieve "$akid2")" "^200 "
}

group_C() { # after remove-context
    local akid5
    akid5="$(state A_KID_5)"
    echo "== C: retrieve after remove-context"
    expect C1 "retrieve after remove-context: 403 K_AKMA_NOT_PRESENT (TS 33.535 cl. 6.6)" "$(retrieve "$akid5")" "^403 (K_AKMA_NOT_PRESENT)"
}

worker() {
    local s i
    trap stop_extra EXIT
    for s in OC K2 A B C; do
        for ((i = 0; i < 2400; i++)); do
            ssh_b "test -f $R/sync-$s.ready" && break
            ssh_b "test -f $R/.finished" && return
            sleep 3
        done
        "group_$s"
        ssh_b "touch $R/sync-$s.done"
    done
}

# ---------------------------------------------------------------- preflight
echo "== preflight"
[ -n "$ccf" ] || { echo "ccfUri missing in $afcfg_capif" >&2; exit 1; }
for f in "$here/build/bin/af" "$uaclient" "$here/build/bin/crl" "$seed_local"; do
    [ -x "$f" ] || { echo "$f missing: run af/scripts/build-af.sh and free5gc/scripts/build-aanf.sh" >&2; exit 1; }
done
for f in "$ca" "$k2_cert" "$k2_revoked" "$here/build/cert/ca-ocsp.pem" "$here/build/cert/ca.d/openssl.cnf"; do
    [ -f "$f" ] || { echo "$f missing: run af/scripts/make-test-ca.sh" >&2; exit 1; }
done
for f in ldapsearch ldapadd ldapwhoami; do
    command -v "$f" >/dev/null || { echo "$f missing: install the clients of OpenLDAP (ldap-utils)" >&2; exit 1; }
done
ssh_b true || { echo "cannot reach $host by SSH" >&2; exit 1; }
ssh_b "command -v tcpdump >/dev/null" || { echo "tcpdump missing on $host" >&2; exit 1; }
for f in akma-free5gc/af/scripts/e2e-remote.sh akma-free5gc/af/scripts/ue-netns.sh akma-free5gc/af/build/bin/uaclient \
    akma-tools/seed UERANSIM/build/nr-akma-selftest free5gc/bin/ccf free5gc/config/ccfcfg.yaml free5gc/cert/ccf-ca.pem \
    free5gc/cert/ccf-token.pem free5gc/bin/crl free5gc/config/crlcfg.yaml free5gc/cert/sba/sba-ca.pem; do
    ssh_b "test -e $f" || { echo "$host:$f missing (see the prerequisites in $0)" >&2; exit 1; }
done
[ -n "$aanf" ] && [ -n "$af_ip" ] || { echo "the https uri of aanfList or listen missing in $afcfg" >&2; exit 1; }
name="$(ssh_b "sed -n 's/^ *fqdn: *\([^ #]*\).*/\1/p' ~/free5gc/config/aanfcfg.yaml" | head -1)"
[ "${aanf%:*}" = "$name" ] ||
    { echo "aanfList of $afcfg ($aanf) is not the AAnF of $host (sbi.fqdn ${name:-missing})" >&2; exit 1; }
[[ "$capif5" =~ ^[^:]+:[0-9]+$ ]] || { echo "the CCF of $entities or capif5 of ccfcfg.yaml missing" >&2; exit 1; }
for name in "${aanf%:*}" "${nef%:*}" "${capif5%:*}"; do
    getent hosts "$name" >/dev/null || { echo "$name not resolved here: add it to /etc/hosts" >&2; exit 1; }
done
# The certificates of this machine: the CA, the AF, the API management
# function, and the certificates of the negative tests; the public
# certificates of the two servers it reaches.
files=(sba-ca.pem aanf.pem nef.pem other-ca-ca.pem)
for name in af1 capif-mgmt seed-af revoked no-crldp other-ca; do files+=("$name.pem" "$name.key"); done
mkdir -p "$sba"
scp -q -o BatchMode=yes "${files[@]/#/$host:free5gc/cert/sba/}" "$sba/" ||
    { echo "the certificates of the SBI not copied from $host" >&2; exit 1; }
{
    echo "commit $(git -C "$repo" describe --always --dirty 2>/dev/null)"
    for nf in nrf amf smf udr pcf udm nssf ausf chf nef bsf config run; do
        ssh_b "~/akma-free5gc/free5gc/scripts/patch-nf.sh $nf status | head -1"
    done
    ssh_b "~/akma-free5gc/af/scripts/patch-ueransim.sh status | head -1"
} | tee "$L/preflight.txt"
out="$(ssh_b "~/UERANSIM/build/nr-akma-selftest ~/akma-free5gc/shared/akma/testdata/vectors.json" 2>&1)"
echo "$out" >"$L/selftest.txt"
expect S1 "self-test of the ME against the shared vectors (TS 33.535 A.2-A.4), with the NFKC of the FQDN (TS 33.220 B.2.1.2)" \
    "$out" "^8 vectors passed, 0 failed; [0-9][0-9]* FQDN checks passed, 0 failed$"

# ---------------------------------------------------------------- run
# The revocation service of the CA of K.2, with the CRL signed for this run,
# before the AF, which fetches its OCSP response at the start (TS 33.310
# cl. 6.1a and 6.1b). Its paths start at the directory af.
"$here/scripts/make-test-ca.sh" crl >"$L/k2-crl.out" 2>&1 ||
    { echo "the CRL of the CA of K.2 not signed; see $L/k2-crl.out" >&2; exit 1; }
(cd "$here" && exec ./build/bin/crl -c config/crlcfg.yaml -l "$L/crl.log") >"$L/crl.out" 2>&1 &
crlpid=$!
trap 'kill "$crlpid" 2>/dev/null' EXIT
wait_log "$L/crl.out" "Start CRL service (http, listen on $k2_http)" 5 && sleep 0.5 && kill -0 "$crlpid" 2>/dev/null ||
    { echo "the revocation service of the CA of K.2 did not start; see $L/crl.out" >&2; exit 1; }
af_config "$afcfg" "$af_ip:8080" >"$L/afcfg.yaml"
"$here/build/bin/af" -c "$L/afcfg.yaml" -l "$L/af.log" >"$L/af.out" 2>&1 &
afpid=$!
sleep 1
kill -0 "$afpid" 2>/dev/null || { echo "the AF did not start; see $L/af.out" >&2; exit 1; }
grep -q "Built with wolfSSL" "$L/af.out" || { echo "the AF has no PSK profiles: run af/scripts/build-af.sh with wolfSSL" >&2; exit 1; }
ssh_b "mkdir -p $R" && scp -q -o BatchMode=yes "$ca" "$host:$R/ca.pem"

worker >"$L/worker.out" 2>&1 &
workerpid=$!

echo "== free5GC host: type the sudo password of $host when asked"
ssh -t "$host" "AF_IP=$af_ip CA=\$HOME/$R/ca.pem bash ~/akma-free5gc/af/scripts/e2e-remote.sh \$HOME/$R $keep" | tee "$L/remote.out"
ssh_b "touch $R/.finished"
wait "$workerpid"
kill "$afpid" "$crlpid" 2>/dev/null
wait "$afpid" "$crlpid" 2>/dev/null

mkdir -p "$L/remote"
scp -q -o BatchMode=yes "$host:$R/*" "$L/remote/" 2>/dev/null
if grep -aEq '[0-9a-fA-F]{64}' "$L/af.log" "$L"/af-*.log 2>/dev/null; then
    fail L1 "no 64-hexadecimal string in the AF logs"
else
    pass L1 "no 64-hexadecimal string in the AF logs"
fi
if [ -n "$(find "$repo" -name '*sslkey*' -size +0 -newer "$L/preflight.txt" 2>/dev/null)" ] ||
    grep -aqE 'PRIVATE KEY|_TRAFFIC_SECRET|CLIENT_RANDOM|EXPORTER_SECRET' "$L/af.log" "$L"/af-*.log "$L/crl.log"; then
    fail S19.af "no file of TLS secrets and no private key or TLS secret in the AF logs"
else
    pass S19.af "no file of TLS secrets and no private key or TLS secret in the AF logs"
fi

# ---------------------------------------------------------------- report
all="$(cat "$L/remote/remote-results.txt" "$results" 2>/dev/null)"
npass="$(grep -c '^PASS' <<<"$all")"
nfail="$(grep -c '^FAIL' <<<"$all")"
nskip="$(grep -c '^SKIP' <<<"$all")"
{
    echo "# AKMA end to end — $ts"
    echo
    echo "free5GC host \`$host\`; AF machine \`$(hostname)\`; $(head -1 "$L/preflight.txt")."
    echo
    echo "**$npass passed, $nfail failed, $nskip skipped.**"
    echo
    echo "## A-KIDs"
    echo
    echo '```'
    grep '^A_KID' "$L/remote/state" 2>/dev/null
    echo '```'
    echo
    echo "## Free5GC host (R, S, OC, LD, G, I) and AF machine (OC, LD, S, N, E, CP, T, D, O, G, H, I, B, C, L)"
    echo
    echo "| | Check | Result |"
    echo "|---|---|---|"
    sed -E 's/^(PASS|FAIL|SKIP) ([^ ]+) (.*)$/| \2 | \3 | \1 |/' <<<"$all"
    echo
    echo "## Evidence"
    echo
    echo "AKMA entries of the free5GC log (\`remote/free5gc.log\`):"
    echo
    echo '```'
    grep -a 'CAT="AKMA"' "$L/remote/free5gc.log" 2>/dev/null |
        sed -E 's/^time="[0-9-]+T([0-9:.]+)[^"]*" level="([a-z]+)" msg="(.*)" CAT="AKMA" NF="([A-Z]+)"$/\1 [\2][\4] \3/'
    echo '```'
    echo
    echo "AKMA entries of the UE (\`remote/ue.log\`):"
    echo
    echo '```'
    grep -a 'AKMA' "$L/remote/ue.log" 2>/dev/null
    echo '```'
    echo
    echo "Ua* entries of the AF (\`af.log\`):"
    echo
    echo '```'
    grep -a 'CAT="UA"\|CAT="Consumer"' "$L/af.log" 2>/dev/null |
        sed -E 's/^time="[0-9-]+T([0-9:.]+)[^"]*" level="([a-z]+)" msg="(.*)" CAT="([A-Za-z]+)" NF="AF"$/\1 [\2][AF][\4] \3/'
    echo '```'
} >"$L/report.md"

echo
echo "report: $L/report.md"
echo "$npass passed, $nfail failed, $nskip skipped"
[ "$nfail" -eq 0 ]
