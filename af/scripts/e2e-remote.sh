#!/usr/bin/env bash
# End-to-end run on the free5GC host, driven by af/scripts/e2e.sh on
# the AF machine through "ssh -t". Asks for the sudo password once.
#
# Usage: e2e-remote.sh <run directory> [--keep]
#   --keep  leave free5GC, the gNB and the UE running at the end
#
# Steps:
#   R1  CRL signed again; free5GC (run.sh -crl -aanf -ccf), gNB, UE in its
#       namespace, subscriber provisioned; the onboarding credential of the
#       CAPIF core function (CCF) issued for the AF machine
#   R1s mutual TLS of the SBI: each port of the SBI and the internal server
#       of the CCF, the identity of the certificates in the access tokens and
#       in the policies, the profiles
#       of the certificates, and the seed tool against a server of OpenSSL;
#       the OCSP responder and the OCSP stapling (OC01 to OC11, with the
#       checks of the AF machine at sync point OC); the directory of the
#       revocation service and the CRLs fetched there (LD04 to LD06, with
#       LD01 to LD03 of the AF machine at sync point OC); the Retrieve Key
#       Request of the NRF, an old NEF profile that does not block a token
#       (F27) and the FQDN required with https (F24)
#   R2  registration; A-KID of the UE = AUSF = AAnF; Ua* from the UE; the
#       User-Agent and 3gpp-Sbi-NF-Peer-Info of the AF at the AAnF
#   R2k AKMA key service of the ME: K_AF only to the application of the AF_ID;
#       the FQDN in NFKC (TS 33.220 B.2.1.2)
#   R2t Ua* from the UE over the TLS profiles: K.2 in TLS 1.3 and 1.2, PSK
#       TLS 1.3 and 1.2, each resumed on a second connection; on K.2, the
#       OCSP response of the AF (OC14), and a revoked certificate of the AF
#       over the PDU session, against servers of OpenSSL on the AF machine
#       (OC15)
#       -> sync K2 (those servers)
#   R2d Ua* from the UE over the DTLS profiles, CoAP inside: DTLS 1.3 and
#       1.2, each resumed on a second association
#   R2o Ua* from the UE over OSCORE: POST /akma, requests protected with the
#       context, renewal (RFC 8613 Appendix B.2), a new POST per request
#       -> sync A (checks from the AF machine)
#   R2n Ua* from the UE to the AFs outside the operator network (NEF) and
#       with anonymous access, started in group A; the User-Agent of the AUSF
#       and of the NEF at the AAnF, the NEF without anonInd, the reuse of the
#       discovery of the AAnF
#   R2c Ua* from the UE to the AF outside the operator network as API
#       invoker of CAPIF (TS 29.522 cl. 7.2), started in group A
#   R3  new authentication: new A-KID; Ua* with it; Ua* with the previous
#       A-KID and K_AF, still valid at the AF until expiry
#       -> sync B
#   R4  the heart-beat of the AAnF; AAnF down during a primary
#       authentication: the authentication succeeds and the registration in
#       the AAnF fails (TS 33.535 cl. 6.1)
#   R5  subscriber without AKMA subscription, then restored
#   R6  remove-context
#   R6r refresh of K_AKMA by the AAnF (TS 33.535 cl. 6.4.4): the AAnF, with
#       kakmaRefresh 20s, asks the UDM for a new primary authentication on a
#       K_AF request; the AMF re-authenticates the registered UE; new A-KID
#       -> sync C
#   R7  no key, access token, credential or private key in the logs, and no
#       file of TLS secrets; logs copied; stop
#
# Results: PASS/FAIL lines in <run>/remote-results.txt; A-KIDs in <run>/state.
set -uo pipefail

run="${1:?usage: e2e-remote.sh <run directory> [--keep]}"
keep="${2:-}"
repo="$HOME/akma-free5gc"
f5="$HOME/free5gc"
uer="$HOME/UERANSIM"
netns="$repo/af/scripts/ue-netns.sh"
seed="$HOME/akma-tools/seed"
entities="$repo/free5gc/config/sba-entities.conf"
sba="$f5/cert/sba" # the certificates of the SBI
nrf="https://$(awk '$1 == "nf" && $2 == "nrf" { print $4 ":" $6 }' "$entities")"
supi="imsi-208930000000001"
fqdn="af1.akma.example"
af_ip="${AF_IP:-192.168.16.129}" # the AF machine; the extra AFs of the NEF group listen there
ca="${CA:-$repo/af/build/cert/ca.pem}" # the test CA of the certificate of the AF (digest-tls)
# Where the AAnF listens: sbi.bindingIPv4 and sbi.port of its configuration
aanf="$(sed -n 's/^ *bindingIPv4: *\([0-9.]*\).*/\1/p' "$f5/config/aanfcfg.yaml" | head -1):$(
    sed -n 's/^ *port: *\([0-9]*\).*/\1/p' "$f5/config/aanfcfg.yaml" | head -1)"
# Its name and apiRoot: sbi.fqdn of its configuration
aanf_name="$(sed -n 's/^ *fqdn: *\([^ #]*\).*/\1/p' "$f5/config/aanfcfg.yaml" | head -1)"
aanf_uri="https://$aanf_name:${aanf##*:}"
# Its NF instance ID: nfInstanceId of its configuration
aanf_nf="$(sed -n 's/^  nfInstanceId: *\([0-9a-f-]*\).*/\1/p' "$f5/config/aanfcfg.yaml" | head -1)"
# Where the service of the CRL listens
crl="$(sed -n 's/^ *bindingIPv4: *\([0-9.]*\).*/\1/p' "$f5/config/crlcfg.yaml" | head -1):$(
    sed -n 's/^ *port: *\([0-9]*\).*/\1/p' "$f5/config/crlcfg.yaml" | head -1)"
# Where its directory listens, by LDAPv3: ldapPort of its configuration
ldap="${crl%:*}:$(sed -n 's/^ *ldapPort: *\([0-9]*\).*/\1/p' "$f5/config/crlcfg.yaml" | head -1)"
# The directory of the CA of K.2, on the AF machine: ldapPort of its configuration
k2_ldap="$af_ip:$(sed -n 's/^ *ldapPort: *\([0-9]*\).*/\1/p' "$repo/af/config/crlcfg.yaml" | head -1)"
# Where the CCF listens for the API invokers: capif1e of its configuration
ccf="$(sed -n '/^  capif1e:/,/^  [a-z]/s/^ *bindingIPv4: *\([0-9.]*\).*/\1/p' "$f5/config/ccfcfg.yaml" | head -1):$(
    sed -n '/^  capif1e:/,/^  [a-z]/s/^ *port: *\([0-9]*\).*/\1/p' "$f5/config/ccfcfg.yaml" | head -1)"

mkdir -p "$run"
results="$run/remote-results.txt"
state="$run/state"
: >"$results"
: >"$state"
: >"$run/.started"

pass() { echo "PASS $1 $2" | tee -a "$results"; }
fail() { echo "FAIL $1 $2" | tee -a "$results"; }
check() { # id description command...
    local id="$1" desc="$2"
    shift 2
    if "$@"; then pass "$id" "$desc"; else fail "$id" "$desc"; fi
}
setstate() { echo "$1=$2" >>"$state"; }
step() { echo; echo "== $*"; }

# wait_for <file> <fixed string> [seconds]
wait_for() {
    local i
    for ((i = 0; i < ${3:-60}; i++)); do
        grep -aqF -- "$2" "$1" 2>/dev/null && return 0
        sleep 1
    done
    return 1
}
# count <file> <fixed string>
count() { grep -acF -- "$2" "$1" 2>/dev/null || true; }
# wait_more <file> <fixed string> <previous count> [seconds]
wait_more() {
    local i
    for ((i = 0; i < ${4:-60}; i++)); do
        [ "$(count "$1" "$2")" -gt "$3" ] && return 0
        sleep 1
    done
    return 1
}
sync_point() {
    local i
    touch "$run/sync-$1.ready"
    echo "-- waiting for the checks of the AF machine ($1)"
    for ((i = 0; i < 900; i++)); do
        [ -f "$run/sync-$1.done" ] && return 0
        sleep 1
    done
    fail "sync-$1" "the AF machine did not finish its checks in 15 min"
}

# sba_pki <crl|check>: make-sba-certs.sh on the certificates of the SBI
sba_pki() { "$repo/free5gc/scripts/make-sba-certs.sh" "$sba" "$entities" "$1" >"$run/sba-$1.out" 2>&1; }
# seed_against <certificate> <key> <name of the outputs> [OCSP response]: the
# seed tool, a client of the SBI, against a server of OpenSSL with that
# certificate, at the name of the AAnF. With an OCSP response in DER, the
# server sends it to a client that asks for it (RFC 6066 cl. 8); without, it
# logs the name of the SNI (a second context for that name, the same
# certificate).
seed_against() {
    local pid opts=(-cert2 "$1" -key2 "$2" -servername "$aanf_name")
    [ -n "${4:-}" ] && opts=(-status_file "$4")
    timeout 15 openssl s_server -accept "${aanf%:*}:8097" -cert "$1" -key "$2" "${opts[@]}" \
        -www -naccept 1 >"$run/s-server-$3.out" 2>&1 </dev/null &
    pid=$!
    sleep 1
    "$seed" retrieve --aanf "https://$aanf_name:8097" --af-id "$fqdn.FF00000001" --akid none >"$run/s-seed-$3.out" 2>&1
    wait "$pid"
}
# other_ca_certificate: a server certificate with the name of the AAnF, signed by
# the other CA of the negative tests: the client can only refuse it for the CA.
other_ca_certificate() {
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$aanf_name" >"$run/s-other-ca.ext"
    openssl req -new -key "$sba/other-ca.key" -subj "/CN=$aanf_name" 2>/dev/null |
        openssl x509 -req -CA "$sba/other-ca-ca.pem" -CAkey "$sba/other-ca-ca.key" -set_serial 1 -days 1 \
            -extfile "$run/s-other-ca.ext" -out "$run/s-other-ca.pem" 2>/dev/null
}

# ocsp_response <certificate> <output>: the OCSP response of a certificate of
# the operator CA, in DER, from the responder of its AIA (RFC 6960): a SHA-256
# CertID, without nonce.
ocsp_response() {
    openssl ocsp -sha256 -no_nonce -issuer "$sba/sba-ca.pem" -cert "$1" -url "$ocsp_url" -respout "$2" \
        >/dev/null 2>&1
}
# stapled <host:port> <name> <client certificate> <key>: OpenSSL as client with
# the status_request (RFC 6066 cl. 8), in TLS 1.3 and 1.2, with the name in the
# SNI and without SNI: a successful response, good, in each handshake.
stapled() {
    local v sni out bad=""
    for v in -tls1_3 -tls1_2; do
        for sni in "-servername $2" -noservername; do
            # shellcheck disable=SC2086 # the option and its value
            out="$(timeout 10 openssl s_client -connect "$1" $sni "$v" -status -cert "$3" -key "$4" </dev/null 2>&1)"
            grep -q 'OCSP Response Status: successful' <<<"$out" && grep -q 'Cert Status: good' <<<"$out" ||
                bad+=" ${v#-}/${sni%% *}"
        done
    done
    [ -z "$bad" ] || { echo "-- $1 without a good response:$bad"; return 1; }
}
# responder_profile <certificate> <CN> <CA>: the certificate of an OCSP
# responder (RFC 6960 cl. 4.2.2.2): issued by the CA, P-384 with ECDSA and
# SHA-384, the key usage critical with digitalSignature only, the EKU
# OCSPSigning only, the id-pkix-ocsp-nocheck NULL and not critical, no other
# critical extension, and no SAN, CRL distribution point or AIA.
responder_profile() {
    local text asn
    text="$(openssl x509 -in "$1" -noout -text -nameopt multiline)" || return 1
    asn="$(openssl x509 -in "$1" -outform DER | openssl asn1parse -inform DER)"
    openssl verify -CAfile "$3" "$1" >/dev/null 2>&1 &&
        grep -q "commonName *= $2\$" <<<"$text" &&
        grep -q 'ASN1 OID: secp384r1' <<<"$text" &&
        grep -q 'Signature Algorithm: ecdsa-with-SHA384' <<<"$text" &&
        [ "$(grep -A1 'X509v3 Key Usage: critical' <<<"$text" | tail -1 | sed 's/^ *//; s/ *$//')" = 'Digital Signature' ] &&
        [ "$(grep -A1 'X509v3 Extended Key Usage' <<<"$text" | tail -1 | sed 's/^ *//; s/ *$//')" = 'OCSP Signing' ] &&
        grep -A1 ':OCSP No Check' <<<"$asn" | grep -q 'OCTET STRING.*\[HEX DUMP\]:0500$' &&
        ! grep -qE 'Subject Alternative Name|CRL Distribution|Authority Information Access' <<<"$text" &&
        [ -z "$(grep -E ': critical$' <<<"$text" | grep -v 'X509v3 Key Usage: critical')" ]
}

ue_akid() { grep -ao 'AKMA key material derived, A-KID\[[^]]*\]' "$run/ue.log" | tail -1 | sed 's/.*A-KID\[//; s/\]$//'; }
ua() { sudo "$netns" ua "$@"; }
deregister() { sudo "$netns" cli "$supi" -e "deregister normal" >/dev/null; }

# A new primary authentication: deregistration, then the automatic initial
# registration of UERANSIM, a new A-KID and a new PDU session.
reauthenticate() {
    local derived tun
    derived="$(count "$run/ue.log" "AKMA key material derived")"
    tun="$(count "$run/ue.log" "TUN interface[uesimtun0")"
    deregister
    wait_more "$run/ue.log" "AKMA key material derived" "$derived" 60 &&
        wait_more "$run/ue.log" "TUN interface[uesimtun0" "$tun" 30
}

stop_ue() {
    local pids
    pids="$(sudo ip netns pids ueransim-ue 2>/dev/null)"
    [ -n "$pids" ] && sudo kill $pids 2>/dev/null
    sleep 1
}

start_ue() {
    local try
    for try in 1 2 3; do
        sudo "$netns" ue >>"$run/ue.log" 2>&1 </dev/null &
        if wait_for "$run/ue.log" "TUN interface[uesimtun0" 30; then return 0; fi
        # UERANSIM sometimes stays in LIMITED-SERVICE on the first start ("no SI").
        echo "-- UE without PDU session (attempt $try); restarting it"
        stop_ue
    done
    return 1
}

# ---------------------------------------------------------------- sudo once
sudo -v || exit 1
(while true; do sudo -n -v 2>/dev/null; sleep 50; done) &
keepalive=$!
trap 'kill $keepalive 2>/dev/null' EXIT
# No job control (set -m): with it, Ctrl-C and the end of the SSH session
# reach only the command running at the time, and the script would go on
# alone, up to stopping free5GC under the next run.

# ---------------------------------------------------------------- R1
step "R1 setup"
cd "$f5" || exit 1
sudo ./force_kill.sh >/dev/null 2>&1
sudo "$repo/free5gc/scripts/n6-nat.sh" apply
sudo "$netns" down >/dev/null 2>&1
sudo "$netns" up
check R1.gnb-link "gNB radio link on the veth (linkIp: 10.100.0.1)" \
    grep -Eq '^linkIp: *10\.100\.0\.1( |$)' "$uer/config/free5gc-gnb.yaml"
"$repo/free5gc/scripts/provision-akma-subscriber.sh" "$supi" 0000 >"$run/provision.out" 2>&1
check R1.subscriber "AKMA subscription of $supi provisioned (akmaAllowed, routingId 0000)" \
    grep -q "routingId: '0000'" "$run/provision.out"
check R1.crl-signed "CRL of the operator signed for this run (TS 33.310 cl. 6.1a)" sba_pki crl

# Only the NFs of this run at the NRF. A test bench that stops without
# deregistering leaves its profiles in MongoDB; with nrf/0006 they no longer
# block a token (F27, checked in G05), but a clean NRF keeps the run alone.
no_old_profiles() {
    [ "$(mongosh --quiet mongodb://127.0.0.1:27017/free5gc \
        --eval 'db.NfProfile.deleteMany({}); db.NfProfile.countDocuments({})')" = 0 ]
}
check R1.profiles "no NF profile of an earlier run at the NRF" no_old_profiles

# free5GC in a process group of its own, which the stop at the end signals;
# in the same terminal, for the sudo of run.sh.
set -m
./run.sh -crl -aanf -ccf >"$run/run.out" 2>&1 </dev/null &
runpid=$!
set +m
wait_for "$run/run.out" "log path:" 20
f5log="$f5/$(sed -n 's/^log path: \.\///p' "$run/run.out" | head -1)free5gc.log"
setstate FREE5GC_LOG "$f5log"
check R1.crl "service of the CRL up on $crl (TS 33.310 cl. 7.1)" \
    wait_for "$f5log" "msg=\"Start CRL service (http, listen on $crl)\" CAT=\"Main\" NF=\"CRL\"" 10
check R1.ldap "its directory up on $ldap, by LDAPv3 (TS 33.310 cl. 6.1a)" \
    wait_for "$f5log" "msg=\"LDAP directory (ldap, listen on $ldap)" 10
check R1.free5gc "free5GC up with the AAnF registered at the NRF" \
    wait_for "$f5log" "msg=\"Start SBI server (listen on $aanf)\" CAT=\"SBI\" NF=\"AANF\"" 90
check R1.ccf "CCF up, CAPIF-1e over HTTPS on $ccf" \
    wait_for "$f5log" "msg=\"Start CAPIF-1e server (https, listen on $ccf)\" CAT=\"SBI\" NF=\"CCF\"" 30
check R1.nef-published "the NEF published 3gpp-akma at the CCF (TS 29.222 cl. 5.3.2.2)" \
    wait_for "$f5log" "3gpp-akma published at the CCF as" 30
# After the publication, the NEF subscribes to the offboarding and to the
# revocation of its API invokers (TS 29.222 cl. 5.4.2.2; TS 33.122 cl. 6.8
# step 8), with Enhanced_event_report, which names them (TS 29.222
# table 8.3.6-1).
check CP21.nef "the NEF subscribed at the CCF to API_INVOKER_OFFBOARDED and API_INVOKER_AUTHORIZATION_REVOKED" \
    wait_for "$f5log" "Subscribed at the CCF to API_INVOKER_OFFBOARDED, API_INVOKER_AUTHORIZATION_REVOKED as" 30
check CP21.ccf "the CCF created the subscription of nef-aef to the two events, with Enhanced_event_report (features 4)" \
    wait_for "$f5log" "of nef-aef created: API_INVOKER_OFFBOARDED, API_INVOKER_AUTHORIZATION_REVOKED, features 4" 10
# The enrolment information of the AF machine (TS 33.122 cl. 6.1 step 1): the
# CA of the CCF and an onboarding credential valid for the run.
cp "$f5/cert/ccf-ca.pem" "$run/ccf-ca.pem"
# The certificate of the access tokens, for the check of their x5t#S256 (H02).
cp "$f5/cert/ccf-token.pem" "$run/ccf-token.pem"
"$f5/bin/ccf" credential -c "$f5/config/ccfcfg.yaml" --profile af1-external --validity 2h \
    >"$run/af1-external.jwt" 2>"$run/ccf-credential.out"
check R1.credential "onboarding credential of the profile af1-external issued" test -s "$run/af1-external.jwt"

"$uer/build/nr-gnb" -c "$uer/config/free5gc-gnb.yaml" >"$run/gnb.log" 2>&1 </dev/null &
check R1.gnb "gNB NG Setup" wait_for "$run/gnb.log" "NG Setup procedure is successful" 30
: >"$run/ue.log"
check R1.ue "UE registered with a PDU session, in its namespace" start_ue

# ---------------------------------------------------------------- R1s
# The mutual TLS of the SBI (TS 33.501 cl. 13.1.0), with tools independent of
# the Go code of the repository: the Python of sbi_tls.py at each port of the
# SBI and of sbi_token.py at the NRF, at the AAnF and at the CCF, and OpenSSL as
# the server of the seed tool. BSF: not started in this laboratory.
step "R1s TLS of the SBI"
python3 -I "$repo/af/scripts/negative/sbi_tls.py" "$entities" "$sba" seed-af free5gc \
    nrf amf smf udr pcf udm nssf ausf chf nef aanf ccf-internal | tee -a "$results"
python3 -I "$repo/af/scripts/negative/sbi_token.py" "$entities" "$sba" | tee -a "$results"
check S05 "every certificate matches its profile (TS 33.310 cl. 6.1.3c.3, 6.1.4a, 6.1.3a)" sba_pki check

# The directory of the revocation service, by LDAPv3 (TS 33.310 cl. 6.1a;
# RFC 4523), in the certificates and in the logs; the AF machine queries it
# with the clients of OpenLDAP at sync point OC (LD01 to LD03).
# LD04: one CRL distribution point, with the ldap:// name of the entry of the
# CA and then the http:// name, each a different mechanism to obtain the same
# CRL (RFC 5280 cl. 4.2.1.13; RFC 4516).
crl_point() { # <certificate> <CA> <name of the CRL at the service>
    local names dn
    names="$(openssl x509 -in "$1" -noout -text | awk '/X509v3 CRL Distribution Points:/ { on = 1; next }
        on && NF > 0 { match($0, /^ */); if (RLENGTH < 16) on = 0 }
        on && NF > 0 { sub(/^ +/, ""); sub(/ +$/, ""); print }')"
    dn="$(openssl x509 -in "$2" -noout -subject -nameopt RFC2253 | sed 's/^subject= *//; s/ /%20/g')"
    [ "$names" = "$(printf 'Full Name:\nURI:ldap://%s/%s?certificateRevocationList;binary\nURI:http://%s/%s' \
        "$ldap" "$dn" "$crl" "$3")" ] || { echo "-- $1: $(tr '\n' ' ' <<<"$names")"; return 1; }
}
check LD04.nf "the certificate of the NRF: one CRL distribution point, with the ldap:// name of the entry of the operator CA and then the http:// name" \
    crl_point "$sba/nrf.pem" "$sba/sba-ca.pem" sba-ca.crl
check LD04.ccf "the certificate of CAPIF-1e, ccf.pem: one CRL distribution point, with the ldap:// name of the entry of the CA of the CCF and then the http:// name" \
    crl_point "$f5/cert/ccf.pem" "$f5/cert/ccf-ca.pem" ccf-ca.crl
# LD05: each NF of this run, the AAnF and the CCF fetched the CRL of the
# operator CA by the ldap:// name at their start, without falling back to
# HTTP. The NEF fetches the one of the CA of the CCF with the first API
# invoker (group CP of the AF machine).
sba_cn="$(openssl x509 -in "$sba/sba-ca.pem" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p')"
fetched_by_ldap() {
    local nf missing=""
    for nf in $(awk '$1 == "nf" && $2 != "bsf" { print $3 }' "$entities") CCF; do
        grep -aF "CRL of $sba_cn fetched from ldap://$ldap/" "$f5log" | grep -qF "NF=\"$nf\"" || missing+=" $nf"
    done
    [ -z "$missing" ] || echo "-- without the CRL from the directory:$missing"
    [ -z "$missing" ] && ! grep -aqF "CRL of $sba_cn not fetched from ldap://" "$f5log"
}
check LD05 "every NF of the run, the NEF, the AAnF and the CCF fetched the CRL of the operator CA from the directory at their start: CRL of $sba_cn fetched from the ldap:// name, no fall back to HTTP" \
    fetched_by_ldap

# The OCSP responder of the revocation service and the OCSP stapling (TS 33.310
# cl. 6.1b; RFC 6960; RFC 6066 cl. 8; RFC 8446 cl. 4.4.2.1), with OpenSSL and
# curl, independent of the Go code. First the checks of the AF machine, from
# outside: OC01, OC03, OC04, and OC08 on CAPIF-1e and CAPIF-5.
ocsp_url="$(openssl x509 -in "$sba/af1.pem" -noout -ocsp_uri)"
sync_point OC
# OC02: a GET with the request in base64 and percent-encoding (RFC 6960
# Appendix A.1), for certificates of two CAs.
ocsp_get() {
    local reqs=(-sha256 -no_nonce -issuer "$sba/sba-ca.pem" -cert "$sba/af1.pem" -cert "$sba/revoked.pem"
        -issuer "$sba/other-ca-ca.pem" -cert "$sba/other-ca.pem") path
    openssl ocsp "${reqs[@]}" -reqout "$run/oc02.req" >/dev/null 2>&1 || return 1
    path="$(base64 -w0 "$run/oc02.req" | python3 -I -c 'import sys, urllib.parse
print(urllib.parse.quote(sys.stdin.read(), safe=""))')"
    curl -sS --max-time 10 -D "$run/oc02.headers" -o "$run/oc02.der" "$ocsp_url/$path" || return 1
    openssl ocsp "${reqs[@]}" -respin "$run/oc02.der" -noverify >"$run/oc02.out" 2>&1
    grep -qi '^content-type: application/ocsp-response' "$run/oc02.headers" &&
        [ "$(awk '/: (good|revoked|unknown)$/ { printf "%s ", $NF }' "$run/oc02.out")" = "good revoked unknown " ] &&
        grep -q 'Reason: keyCompromise' "$run/oc02.out"
}
check OC02 "GET of the OCSP responder by curl, the request in base64 with percent-encoding: good, revoked (keyCompromise) and unknown; application/ocsp-response (RFC 6960 Appendix A.1)" \
    ocsp_get
# OC05: the AIA and the TLS feature of the certificates of the two CAs.
check OC05.sba "the certificates of the operator CA: the OCSP responder in the AIA of the TLS entities but the token signer and no-crldp, the TLS feature status_request only in the roles nf and ccf, the responder sba-ocsp (TS 33.310 cl. 6.1b; RFC 7633)" \
    sba_pki check
ccf_certificates() {
    [ "$(openssl x509 -in "$f5/cert/ccf.pem" -noout -ocsp_uri)" = "$ocsp_url" ] &&
        ! openssl x509 -in "$f5/cert/ccf.pem" -noout -text | grep -q 'TLS Feature' &&
        ! openssl x509 -in "$f5/cert/ccf-token.pem" -noout -text | grep -q 'Authority Information Access' &&
        responder_profile "$f5/cert/ccf-ocsp.pem" "CAPIF core function test CA OCSP responder" "$f5/cert/ccf-ca.pem"
}
check OC05.ccf "the certificates of the CA of the CCF: ccf.pem with the OCSP responder in its AIA and without the TLS feature, ccf-token.pem without AIA, the responder ccf-ocsp (RFC 6960 cl. 4.2.2.2)" \
    ccf_certificates
# OC07, OC08: the response stapled by each server of this host. The names of
# the loop are its own: fqdn is the one of the AF.
while read -r nf nf_fqdn nf_addr; do
    check "OC07.$nf" "$nf_fqdn: the OCSP response stapled, good, in TLS 1.3 and 1.2, with and without SNI (RFC 6066 cl. 8; RFC 8446 cl. 4.4.2.1)" \
        stapled "$nf_addr" "$nf_fqdn" "$sba/seed-af.pem" "$sba/seed-af.key"
done < <(awk '$1 == "nf" && $2 != "bsf" && $2 != "aanf" { print $2, $4, $5 ":" $6 }' "$entities")
check OC08.aanf "the AAnF: the OCSP response stapled, good, in TLS 1.3 and 1.2, with and without SNI" \
    stapled "$aanf" "$aanf_name" "$sba/seed-af.pem" "$sba/seed-af.key"
check OC08.nef "the NEF on CAPIF-2e: the OCSP response stapled, good, in TLS 1.3 and 1.2, with and without SNI" \
    stapled "$(awk '$1 == "nf" && $2 == "nef" { print $5 ":" $6 }' "$entities")" \
    "$(awk '$1 == "nf" && $2 == "nef" { print $4 }' "$entities")" "$sba/seed-af.pem" "$sba/seed-af.key"
check OC08.capif34 "the CCF on CAPIF-3/4: the OCSP response stapled, good, in TLS 1.3 and 1.2, with and without SNI" \
    stapled "$(awk '$1 == "ccf" { print $5 ":" $6; exit }' "$entities")" \
    "$(awk '$1 == "ccf" { print $4; exit }' "$entities")" "$sba/seed-af.pem" "$sba/seed-af.key"
# OC09: the seed tool, client of the SBI, against OpenSSL with the response of
# -status_file (RFC 6960 cl. 3.2; RFC 7633 cl. 4.3.3).
ocsp_response "$sba/revoked-aanf.pem" "$run/oc09-revoked.der"
ocsp_response "$sba/aanf.pem" "$run/oc09-good.der"
seed_against "$sba/revoked-aanf.pem" "$sba/revoked-aanf.key" oc09-revoked "$run/oc09-revoked.der"
check OC09.response "the seed refuses a server whose stapled response is revoked" \
    grep -q 'revoked by OCSP response (at .*, reason keyCompromise)' "$run/s-seed-oc09-revoked.out"
seed_against "$sba/revoked-aanf.pem" "$sba/revoked-aanf.key" oc09-crl
check OC09.crl "the seed refuses the same server without a response, by the CRL (TS 33.310 cl. 6.3.1)" \
    grep -Eq 'certificate [0-9a-f]+ revoked$' "$run/s-seed-oc09-crl.out"
seed_against "$sba/aanf.pem" "$sba/aanf.key" oc09-feature
check OC09.feature "the seed refuses aanf.pem, with the TLS feature status_request, without a response (RFC 7633 cl. 4.3.3)" \
    grep -q 'no good OCSP response from a server with the TLS feature status_request' "$run/s-seed-oc09-feature.out"
seed_against "$sba/aanf.pem" "$sba/aanf.key" oc09-good "$run/oc09-good.der"
check OC09.good "the seed accepts aanf.pem with a good response: the TLS goes on (control)" \
    bash -c 'grep -qF "TLS peer $2: OCSP good" "$1" && ! grep -qE "tls: |x509: |revoked by OCSP|revoked$|status_request" "$1"' _ \
    "$run/s-seed-oc09-good.out" "$aanf_name"
# OC10: the response of the client, in TLS 1.3 (RFC 8446 cl. 4.4.2.1): the seed
# with the revoked certificate fetches its response and sends it.
refusals="$(count "$f5log" "revoked by OCSP response")"
"$seed" retrieve --cert "$sba/revoked.pem" --aanf "$aanf_uri" --af-id "$fqdn.FF00000001" --akid none \
    >"$run/oc10-seed.out" 2>&1
aanf_refused() {
    wait_more "$f5log" "revoked by OCSP response" "$refusals" 10 &&
        grep -aF "revoked by OCSP response" "$f5log" | tail -1 | grep -qF 'NF="AANF"' &&
        ! grep -q 'AAnF answered' "$run/oc10-seed.out"
}
check OC10.revoked "the AAnF refuses the client certificate revoked by the response the client sends in TLS 1.3" \
    aanf_refused
# OC11: the revocation service stopped: the servers keep their responses and
# the CRL they fetched (TS 33.310 cl. 6.1b and 6.3.1); then it starts again.
pkill -INT -x crl
for ((i = 0; i < 15; i++)); do pgrep -x crl >/dev/null || break; sleep 1; done
check OC11.stopped "revocation service stopped" bash -c '! pgrep -x crl >/dev/null'
check OC11.nrf "without the service, the NRF still staples its response: good" \
    stapled "$(awk '$1 == "nf" && $2 == "nrf" { print $5 ":" $6 }' "$entities")" \
    "$(awk '$1 == "nf" && $2 == "nrf" { print $4 }' "$entities")" "$sba/seed-af.pem" "$sba/seed-af.key"
"$seed" retrieve --aanf "$aanf_uri" --af-id "$fqdn.FF00000001" --akid none >"$run/oc11-seed.out" 2>&1
check OC11.seed "without the service, the seed at the AAnF: accepted, by the response the AAnF had and by the CRL it had fetched" \
    bash -c 'grep -q "AAnF answered" "$1" && grep -qF "TLS peer $2: OCSP good" "$1"' _ "$run/oc11-seed.out" "$aanf_name"
started="$(count "$f5log" "msg=\"Start CRL service (http, listen on $crl)\"")"
./bin/crl -c ./config/crlcfg.yaml -l "$f5log" >>"$run/crl-restart.out" 2>&1 </dev/null &
crl_back() {
    wait_more "$f5log" "msg=\"Start CRL service (http, listen on $crl)\"" "$started" 15 &&
        openssl ocsp -sha256 -no_nonce -issuer "$sba/sba-ca.pem" -cert "$sba/af1.pem" -url "$ocsp_url" -noverify \
            2>/dev/null | grep -q ': good$'
}
check OC11.back "the revocation service started again answers: af1 good" crl_back
# LD06: the reader goes to the http:// name when the directory fails, and
# refuses without a CRL (TS 33.310 cl. 6.3.1): the seed, with revoked-aanf
# without a response, with the revocation service started again without the
# directory (ldapPort 0), then stopped; then the service back, with it.
crl_stop() {
    local i
    pkill -INT -x crl
    for ((i = 0; i < 15; i++)); do pgrep -x crl >/dev/null || break; sleep 1; done
    ! pgrep -x crl >/dev/null
}
crl_start() { # <configuration>
    local started
    started="$(count "$f5log" "msg=\"Start CRL service (http, listen on $crl)\"")"
    ./bin/crl -c "$1" -l "$f5log" >>"$run/crl-restart.out" 2>&1 </dev/null &
    wait_more "$f5log" "msg=\"Start CRL service (http, listen on $crl)\"" "$started" 15
}
sed 's/^\( *ldapPort:\).*/\1 0/' ./config/crlcfg.yaml >"$run/crlcfg-no-ldap.yaml"
crl_without_ldap() {
    grep -q '^ *ldapPort: 0$' "$run/crlcfg-no-ldap.yaml" && crl_stop && crl_start "$run/crlcfg-no-ldap.yaml" &&
        [ "$(count "$f5log" "msg=\"LDAP directory (ldap, listen on $ldap)")" -eq "$1" ]
}
check LD06.no-ldap "the revocation service started again without its directory (ldapPort 0)" \
    crl_without_ldap "$(count "$f5log" "msg=\"LDAP directory (ldap, listen on $ldap)")"
seed_against "$sba/revoked-aanf.pem" "$sba/revoked-aanf.key" ld06-http
check LD06.http "without the directory, the seed refuses revoked-aanf without a response, by the CRL fetched from the http:// name after the ldap:// one failed" \
    bash -c 'grep -qF "CRL of $2 not fetched from ldap://" "$1" && grep -qF "CRL of $2 fetched from http://" "$1" &&
        grep -Eq "certificate [0-9a-f]+ revoked$" "$1"' _ "$run/s-seed-ld06-http.out" "$sba_cn"
crl_stop
seed_against "$sba/revoked-aanf.pem" "$sba/revoked-aanf.key" ld06-none
check LD06.none "without the revocation service, the seed refuses revoked-aanf without a response: no CRL by either name" \
    grep -Eq "refused: CRL of $sba_cn not available: ldap://[^ ]+: .*; http://" "$run/s-seed-ld06-none.out"
started="$(count "$f5log" "msg=\"LDAP directory (ldap, listen on $ldap)")"
crl_start ./config/crlcfg.yaml
seed_against "$sba/revoked-aanf.pem" "$sba/revoked-aanf.key" ld06-back
check LD06.back "the revocation service back, with its directory: the seed fetches the CRL from the ldap:// name and refuses revoked-aanf" \
    bash -c '[ "$(grep -acF "msg=\"LDAP directory (ldap, listen on $4)" "$3")" -gt "$5" ] &&
        grep -qF "CRL of $2 fetched from ldap://$4/" "$1" && grep -Eq "certificate [0-9a-f]+ revoked$" "$1"' _ \
    "$run/s-seed-ld06-back.out" "$sba_cn" "$f5log" "$ldap" "$started"
seed_against "$sba/udm.pem" "$sba/udm.key" udm
check S08.name "the client refuses the certificate of the UDM at the name of the AAnF (TS 33.310 cl. 6.1.3c.3)" \
    grep -q "certificate is valid for" "$run/s-seed-udm.out"
other_ca_certificate
seed_against "$run/s-other-ca.pem" "$sba/other-ca.key" other-ca
check S08.ca "the client refuses a server certificate of another CA, with the right name (TS 33.310 cl. 6.1.3c.3)" \
    grep -q "unknown authority" "$run/s-seed-other-ca.out"
seed_against "$sba/aanf.pem" "$sba/aanf.key" aanf
# The seed then refuses this server, with the TLS feature status_request and
# without an OCSP response (OC09.feature); the name was in its ClientHello.
check S09 "the client sends the name of the server in the SNI (RFC 6066 cl. 3)" \
    grep -aqF "Hostname in TLS extension: \"$aanf_name\"" "$run/s-server-aanf.out"

# F27: an old NEF profile without 3gpp-akma, put first in
# MongoDB, where the NRF looked at it alone, no longer blocks the token for
# 3gpp-akma (TS 33.501 cl. 13.4.1.1.2 step 2).
stale_nef_profile() {
    local stale=0d6b5a4c-3f2e-4d1c-8b0a-9f8e7d6c5b4a db=mongodb://127.0.0.1:27017/free5gc rc
    mongosh --quiet "$db" --eval "const nef = db.NfProfile.findOne({nfType: 'NEF'});
        db.NfProfile.deleteOne({_id: nef._id});
        db.NfProfile.insertOne({nfInstanceId: '$stale', nfType: 'NEF', nfStatus: 'REGISTERED', nfServices: []});
        db.NfProfile.insertOne(nef);" >"$run/g05.out" 2>&1 || return 1
    [ "$(mongosh --quiet "$db" --eval "db.NfProfile.find({nfType: 'NEF'}).limit(1).next().nfInstanceId")" = "$stale" ] ||
        return 1
    "$seed" token --nrf "$nrf" --target NEF --scope 3gpp-akma >/dev/null 2>>"$run/g05.out"
    rc=$?
    mongosh --quiet "$db" --eval "db.NfProfile.deleteOne({nfInstanceId: '$stale'})" >/dev/null 2>&1
    return $rc
}
check G05 "an old NEF profile without 3gpp-akma, first in MongoDB, does not block the token (F27)" stale_nef_profile

# F24: with https, no NF starts without its FQDN (TS 29.510
# table 6.1.6.2.2-1 NOTE 1). The configuration without the fqdn lines.
# The NF has to end by itself, before the timeout (exit status 124), with the
# message: the NFs of free5GC log a start error and exit with status 0.
without_fqdn() { # binary configuration message
    local cfg="$run/no-fqdn-$(basename "$2")" rc
    sed '/^ *fqdn: /d' "$2" >"$cfg"
    timeout 15 "$1" -c "$cfg" >"$cfg.out" 2>&1
    rc=$?
    [ "$rc" -ne 124 ] && grep -aqF "$3" "$cfg.out"
}
check G06.aanf "the AAnF does not start with https and without sbi.fqdn" \
    without_fqdn "$f5/bin/aanf" "$f5/config/aanfcfg.yaml" "sbi.fqdn is required with https"
check G06.nrf "the NRF does not start with https and without sbi.fqdn" \
    without_fqdn "$f5/bin/nrf" "$f5/config/nrfcfg.yaml" "sbi.fqdn is required with https"
check G06.ccf "the CCF does not start with TLS on CAPIF-3/4 and without internal.fqdn" \
    without_fqdn "$f5/bin/ccf" "$f5/config/ccfcfg.yaml" "fqdn is required with TLS"

# ---------------------------------------------------------------- R1m
# The identifier translation of the UDM (TS 29.503 cl. 5.2.2.2.10), with the
# identity data of the UDR (TS 29.505 table 5.4.2.7-1) of test SUPIs, written
# here and deleted after: the data of udm_sdm.py.
step "R1m identifier translation of the UDM"
gpsi_data() {
    local p="$repo/free5gc/scripts/provision-gpsi.sh" db=mongodb://127.0.0.1:27017/free5gc
    "$p" imsi-208930000000098 --msisdn msisdn-5511999990098 --extid extid-ue98@akma.example \
        --af af6.akma.example.FF00000001=extid-af6-ue98@akma.example \
        --allowed-af af6.akma.example.FF00000001 --allowed-af af1.akma.example.FF00000001 >"$run/m-data.out" 2>&1 &&
        "$p" imsi-208930000000094 --delete >>"$run/m-data.out" 2>&1 &&
        # The blank MSISDN that the web console stores, which the script refuses.
        mongosh --quiet "$db" --eval "db.getCollection('subscriptionData.identityData').updateOne(
            {ueId: 'imsi-208930000000095'}, {\$set: {ueId: 'imsi-208930000000095', gpsi: 'msisdn-'}}, {upsert: true})" \
            >>"$run/m-data.out" 2>&1
}
check R1m.data "identity data of the test SUPIs written in the UDR (provision-gpsi.sh)" gpsi_data
python3 -I "$repo/af/scripts/negative/udm_sdm.py" "$entities" "$sba" | tee -a "$results"
for s in imsi-208930000000098 imsi-208930000000095; do
    "$repo/free5gc/scripts/provision-gpsi.sh" "$s" --delete >>"$run/m-data.out" 2>&1
done

# ---------------------------------------------------------------- R2
step "R2 registration and Ua* from the UE"
check R2.registration "Initial Registration is successful" wait_for "$run/ue.log" "Initial Registration is successful" 5
akid1="$(ue_akid)"
setstate A_KID_1 "$akid1"
wait_for "$f5log" "AKMA context of $supi registered, A-KID $akid1" 15
check R2.akid-ausf "A-KID of the UE = A-KID derived by the AUSF" \
    grep -aqF "K_AKMA and A-KID derived for $supi: A-KID $akid1" "$f5log"
check R2.akid-aanf "A-KID of the UE = A-KID registered at the AAnF" \
    grep -aqF "AKMA context of $supi registered, A-KID $akid1" "$f5log"
ua -n 3 >"$run/ua-1.out" 2>&1
check R2.ua "Ua* from the UE, through the user plane, with the K_AF of the ME (3 requests)" \
    grep -q "session established (nc 00000003)" "$run/ua-1.out"
# The request of the AF to the AAnF: the User-Agent of TS 29.500
# table 5.2.2.2-1 and 3gpp-Sbi-NF-Peer-Info (cl. 5.2.3.2.21), with srcinst,
# the NF instance of the User-Agent, and dstinst, the AAnF of its aanfList.
check I04 "the AF to the AAnF: User-Agent AF-<NF Instance ID> and 3gpp-Sbi-NF-Peer-Info with srcinst and dstinst (TS 29.500)" \
    grep -aqE "POST /naanf-akma/v1/retrieve-applicationkey, User-Agent AF-([0-9a-f-]{36}), 3gpp-Sbi-NF-Peer-Info srcinst=\\1; dstinst=$aanf_nf" "$f5log"

# ---------------------------------------------------------------- R2k
# The AKMA key service of the ME (TS 33.535 cl. 4.4.3): uaclient got its K_AF
# from it in R2.ua; another AF_ID, another user and nr-cli are refused, and a
# configuration that gives one AF_ID to two applications does not start.
step "R2k AKMA key service of the ME"
check R2k.given "the ME gave uaclient the K_AF of its AF_ID" \
    grep -aqF "K_AF for AF_ID[af1.akma.example.FF00000001] given to application [uaclient]" "$run/ue.log"
# The user of uaclient asks for the K_AF of an AF_ID outside its list. The
# client itself asks the ME only after the AF has chosen AKMA, and the AF
# refuses another FQDN first.
python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(b"KAF af2.akma.example FF00000001\n")
print(s.makefile().readline().strip())' "/run/ueransim/akma-$supi.sock" >"$run/ua-k-afid.out" 2>&1
check R2k.af-id "an AF_ID outside the list of uaclient is refused (cl. 4.4.3)" \
    bash -c 'grep -qx "ERR NOT_AUTHORIZED" "$1" &&
        grep -aqF "Application [uaclient] not authorized for AF_ID[af2.akma.example.FF00000001]" "$2"' _ \
    "$run/ua-k-afid.out" "$run/ue.log"
sudo -u nobody python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(b"KAF af1.akma.example FF00000001\n")
print(s.makefile().readline().strip())' "/run/ueransim/akma-$supi.sock" >"$run/ua-k-uid.out" 2>&1
check R2k.uid "another user gets no K_AF (cl. 4.4.3)" grep -qx "ERR NOT_AUTHORIZED" "$run/ua-k-uid.out"
sudo "$netns" cli "$supi" -e "akma-kaf af1.akma.example" >"$run/ua-k-cli.out" 2>&1
check R2k.nr-cli "akma-kaf of nr-cli is disabled" grep -q "akma-kaf is disabled" "$run/ua-k-cli.out"
awk '{print} /^akmaKeyService:/ {svc=1} svc && /^  applications:/ {print "    - name: other\n      uid: 0\n      afIds:\n        - af1.akma.example.FF00000001"; svc=0}' \
    "$uer/config/free5gc-ue.yaml" >"$run/ue-duplicate.yaml"
timeout 5 "$uer/build/nr-ue" -c "$run/ue-duplicate.yaml" >"$run/ua-k-dup.out" 2>&1
check R2k.duplicate "a configuration that gives one AF_ID to two applications is refused" \
    grep -q "is given to more than one application" "$run/ua-k-dup.out"
# NFKC in the ME (TS 33.220 B.2.1.2): the user of uaclient asks for the K_AF of
# af1.akma.example in fullwidth letters. The ME puts the FQDN in NFKC: the
# AF_ID is af1.akma.example.FF00000001 of the policy, and the K_AF the one the
# AAnF gives af1 for it. The K_AF stays in memory, out of the files of the run.
nfkc_kaf() {
    local line akid kaf got
    line="$(python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall("KAF \uff41\uff46\uff11.akma.example FF00000001\n".encode())
print(s.makefile().readline().strip())' "/run/ueransim/akma-$supi.sock" 2>&1)"
    akid="$(sed -n "s/^OK a-kid=\([^ ]*\) af-id=$fqdn\.FF00000001 k-af=[0-9a-f]\{64\}\$/\1/p" <<<"$line")"
    kaf="$(sed -n 's/^OK .* k-af=\([0-9a-f]\{64\}\)$/\1/p' <<<"$line")"
    echo "${line%% k-af=*}" >"$run/ua-k-nfkc.out"
    [ -n "$akid" ] && [ -n "$kaf" ] || return 1
    got="$("$seed" retrieve --aanf "$aanf_uri" --af-id "$fqdn.FF00000001" --akid "$akid" 2>&1 | sed -n 's/^kaf: //p')"
    [ -n "$got" ] && [ "${got,,}" = "${kaf,,}" ]
}
check I06 "NFKC in the ME: the K_AF of af1.akma.example in fullwidth letters is the one of the AAnF for $fqdn.FF00000001 (TS 33.220 B.2.1.2)" \
    nfkc_kaf
# The same AF_ID in fullwidth letters for another application: one AF_ID after
# NFKC, refused as R2k.duplicate.
fullwidth="$(printf '\xef\xbd\x81\xef\xbd\x86\xef\xbc\x91')"
awk -v fw="$fullwidth" '{print} /^akmaKeyService:/ {svc=1} svc && /^  applications:/ {print "    - name: other\n      uid: 0\n      afIds:\n        - " fw ".akma.example.FF00000001"; svc=0}' \
    "$uer/config/free5gc-ue.yaml" >"$run/ue-duplicate-nfkc.yaml"
timeout 5 "$uer/build/nr-ue" -c "$run/ue-duplicate-nfkc.yaml" >"$run/ua-k-dup-nfkc.out" 2>&1
check I07 "an AF_ID equal to another after NFKC, for another application, is refused (TS 33.535 cl. 4.4.3; TS 33.220 B.2.1.2)" \
    grep -q "AF_ID $fqdn.FF00000001 is given to more than one application" "$run/ua-k-dup-nfkc.out"

# ---------------------------------------------------------------- R2t
# The TLS profiles of TS 24.109 Annex K, with the K_AF of the ME for the AF_ID
# of each profile and cipher suite (TS 33.220 H.3). -reconnect: the second
# request goes on a new connection that resumes the TLS session.
step "R2t Ua* over the TLS profiles"
ua -profile digest-tls -ca "$ca" -connect "$af_ip" -reconnect -n 2 >"$run/ua-t-k2.out" 2>&1
check R2t.k2-tls13 "K.2: Digest inside TLS 1.3, the AF authenticated by its certificate (TS 24.109 K.2)" \
    grep -q "session established (nc 00000002).*AF_ID $fqdn.01000113.*TLS 1.3" "$run/ua-t-k2.out"
check R2t.k2-resumed "K.2: the second connection resumed the TLS session (TS 33.222 cl. 5.3.1.5)" \
    grep -q "(nc 00000002).*resumed true" "$run/ua-t-k2.out"
ua -profile digest-tls -tls12 -ca "$ca" -connect "$af_ip" -n 1 >"$run/ua-t-k2-12.out" 2>&1
check R2t.k2-tls12 "K.2 inside TLS 1.2: AF_ID of TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" \
    grep -q "session established (nc 00000001).*AF_ID $fqdn.010001C02B.*TLS 1.2" "$run/ua-t-k2-12.out"
ua -profile psk-tls13 -connect "$af_ip" -reconnect -n 2 >"$run/ua-t-psk13.out" 2>&1
check R2t.psk13 "PSK TLS 1.3 with K_AF, AF_ID $fqdn.0100000007 (TS 24.109 K.3.3), two connections" \
    test "$(grep -c "AF authenticated by the TLS handshake with K_AF.*AF_ID $fqdn.0100000007; TLS 1.3, cipher suite 1301" "$run/ua-t-psk13.out")" -eq 2
ua -profile psk-tls12 -connect "$af_ip" -reconnect -n 2 >"$run/ua-t-psk12.out" 2>&1
check R2t.psk12 "PSK TLS 1.2 with K_AF, TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, AF_ID $fqdn.010001D001 (K.3.2)" \
    grep -q "AF authenticated by the TLS handshake with K_AF.*AF_ID $fqdn.010001D001; TLS 1.2, cipher suite D001, resumed false" "$run/ua-t-psk12.out"
check R2t.psk12-resumed "PSK TLS 1.2: the second connection resumed the session (TS 33.222 cl. 5.4.1.4)" \
    grep -q "AF_ID $fqdn.010001D001; TLS 1.2, cipher suite D001, resumed true" "$run/ua-t-psk12.out"
check R2t.me "the ME gave uaclient the K_AF of each AF_ID of the TLS profiles" \
    bash -c 'for id in 01000113 010001C02B 0100000007 010001D001; do grep -aqF "K_AF for AF_ID[$2.$id" "$1" || exit 1; done' _ "$run/ue.log" "$fqdn"
ua -profile psk-tls13 -psk-ke-only -connect "$af_ip" -n 1 >"$run/ua-t-psk-ke.out" 2>&1
check R2t.psk-ke "a ClientHello with psk_ke only is refused (TS 33.210 cl. 6.2.2)" \
    grep -q "wolftls: handshake" "$run/ua-t-psk-ke.out"
# OC14: the UE checked the OCSP response of the AF in each connection of the two
# K.2 sessions above, also in the resumed one, where the response is the one of
# the session (TS 33.310 cl. 6.1b), and did not need the CRL. The line of the
# response comes before the one of its session; on the first connection, the line
# of the ME is between them.
k2_responses() { # <output of uaclient> <connections> <the last session line>
    awk -v n="$2" -v last="$3" '
        /^OCSP response of the AF: good, next update [0-9TZ:-]+$/ { good++; before = 1; next }
        /^OCSP response of the AF|^CRL / { other = 1 }
        /^session established/ { ok = (before && $0 ~ last); before = 0 }
        END { exit !(ok && good == n && !other) }' "$1"
}
check OC14.tls13 "the UE on K.2 in TLS 1.3: the OCSP response of the AF good in each of the three connections, also in the resumed one, and no CRL fetched" \
    k2_responses "$run/ua-t-k2.out" 3 "nc 00000002.*TLS 1.3.*resumed true"
check OC14.tls12 "the UE on K.2 in TLS 1.2: the OCSP response of the AF good, and no CRL fetched" \
    k2_responses "$run/ua-t-k2-12.out" 1 "nc 00000001.*TLS 1.2"
# OC15: the servers of OpenSSL that the AF machine starts at sync point K2 on
# port 8457, in this order: the revoked certificate with the name of the AF, with
# its response; the same without a response; the certificate of the AF with its
# response. Each serves one connection, and the next one starts after it: the UE
# tries again while there is none.
k2_connect() { # <name of the output>
    local i
    for ((i = 0; i < 30; i++)); do
        ua -profile digest-tls -ca "$ca" -connect "$af_ip:8457" -n 1 >"$run/oc15-$1.out" 2>&1
        grep -qE 'connection refused|connection reset by peer' "$run/oc15-$1.out" || return 0
        sleep 0.5
    done
}
sync_point K2
k2_connect response
check OC15.response "the UE refuses the certificate of the AF revoked by the stapled response (TS 33.310 cl. 6.1b; RFC 6960 cl. 2.2)" \
    grep -q 'revoked by OCSP response (at .*, reason keyCompromise)' "$run/oc15-response.out"
# The connections of the UE to the directory, on the interface of the PDU session.
sudo timeout 30 ip netns exec ueransim-ue tcpdump -i uesimtun0 -nn -l -c 1 \
    "tcp[tcpflags] & tcp-syn != 0 and dst host $af_ip and dst port ${k2_ldap##*:}" \
    >"$run/oc15-tunnel.out" 2>&1 </dev/null &
tunnel=$!
wait_for "$run/oc15-tunnel.out" "listening on uesimtun0" 10
k2_connect crl
check OC15.crl "without a response, the UE refuses it by the CRL of the directory of the CA of K.2 (TS 33.310 cl. 6.1a and 6.3.1)" \
    bash -c 'grep -qF "fetched from ldap://$2/" "$1" && grep -Eq "certificate [0-9a-f]+ revoked$" "$1" &&
        ! grep -q "^OCSP response" "$1"' _ "$run/oc15-crl.out" "$k2_ldap"
wait "$tunnel"
ue_ip="$(sed -n 's/^AF .* from \([0-9.]*\), profile .*/\1/p' "$run/oc15-crl.out")"
check OC15.tunnel "that CRL came over the PDU session: the connection of ${ue_ip:-the UE} to the directory on uesimtun0" \
    grep -qF " > $af_ip.${k2_ldap##*:}: Flags [S]" <(grep -F " IP ${ue_ip:-none}." "$run/oc15-tunnel.out")
k2_connect good
check OC15.good "the UE accepts the certificate of the AF with a good response from the same server: the TLS goes on (control)" \
    bash -c 'grep -qF "OCSP response of the AF: good" "$1" && grep -qF "AF answered 200" "$1"' _ "$run/oc15-good.out"

# ---------------------------------------------------------------- R2d
# The DTLS profiles (TS 33.535 Annex C): a CoAP GET over UDP through the user
# plane, with the K_AF of 01 00 00 00 09 (DTLS 1.3) or of the cipher suite
# (DTLS 1.2).
step "R2d Ua* over the DTLS profiles"
ua -profile psk-dtls13 -connect "$af_ip" -reconnect -n 2 >"$run/ua-d-13.out" 2>&1
check R2d.dtls13 "DTLS 1.3 with K_AF, CoAP, AF_ID $fqdn.0100000009 (TS 33.535 Annex C), two associations" \
    test "$(grep -c "AF authenticated by the DTLS handshake with K_AF.*AF_ID $fqdn.0100000009; DTLS 1.3, cipher suite 1301" "$run/ua-d-13.out")" -eq 2
ua -profile psk-dtls12 -connect "$af_ip" -reconnect -n 2 >"$run/ua-d-12.out" 2>&1
check R2d.dtls12 "DTLS 1.2 with K_AF, TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, AF_ID $fqdn.010001D001" \
    grep -q "AF_ID $fqdn.010001D001; DTLS 1.2, cipher suite D001, resumed false" "$run/ua-d-12.out"
check R2d.dtls12-resumed "DTLS 1.2: the second association resumed the session" \
    grep -q "AF_ID $fqdn.010001D001; DTLS 1.2, cipher suite D001, resumed true" "$run/ua-d-12.out"
check R2d.me "the ME gave uaclient the K_AF of the AF_ID of DTLS 1.3" \
    grep -aqF "K_AF for AF_ID[$fqdn.0100000009] given to application [uaclient]" "$run/ue.log"
ua -profile psk-dtls13 -psk-ke-only -connect "$af_ip" -n 1 >"$run/ua-d-psk-ke.out" 2>&1
check R2d.psk-ke "DTLS 1.3: a ClientHello with psk_ke only is refused (TS 33.210 cl. 6.2.2)" \
    grep -q "wolftls: handshake" "$run/ua-d-psk-ke.out"

# ---------------------------------------------------------------- R2o
# The OSCORE profile (TS 33.535 Annex D): POST /akma in CBOR over UDP through
# the user plane, then requests protected with the context from the K_AF of
# 01 00 00 00 08.
step "R2o Ua* over OSCORE"
ua -profile oscore -connect "$af_ip" -n 2 >"$run/ua-o.out" 2>&1
check R2o.oscore "OSCORE with a context from K_AF, AF_ID $fqdn.0100000008 (TS 33.535 Annex D), two requests in one context" \
    test "$(grep -c "AF authenticated by the OSCORE context from K_AF.*AF_ID $fqdn.0100000008" "$run/ua-o.out")" -eq 2
ua -profile oscore -connect "$af_ip" -rekey -n 2 >"$run/ua-o-rekey.out" 2>&1
check R2o.rekey "the context renewed before each request by RFC 8613 Appendix B.2 (D.3.4)" \
    test "$(grep -c "AF_ID $fqdn.0100000008; context renewed, ID Context [0-9a-f]\{32\}" "$run/ua-o-rekey.out")" -eq 2
ua -profile oscore -connect "$af_ip" -reconnect -n 2 >"$run/ua-o-reconnect.out" 2>&1
check R2o.reconnect "a new POST /akma for each request, with new N1 and N2 (D.3.4)" \
    test "$(grep -c "AF authenticated by the OSCORE context from K_AF.*AF_ID $fqdn.0100000008" "$run/ua-o-reconnect.out")" -eq 2
check R2o.me "the ME gave uaclient the K_AF of the AF_ID of OSCORE" \
    grep -aqF "K_AF for AF_ID[$fqdn.0100000008] given to application [uaclient]" "$run/ue.log"
sync_point A

# ---------------------------------------------------------------- R2n
# The AF machine has started, in group A, an AF outside the operator network
# (8083), the same AF with anonymous access (8084), an anonymous AF inside
# the operator network (8085) and an AF outside the operator network with the
# PSK TLS 1.3 profile (8456).
step "R2n AF outside the operator network (NEF) and anonymous access"
ua -connect "$af_ip:8083" -n 1 >"$run/ua-nef.out" 2>&1
check R2n.ua-nef "Ua* with the AF outside the operator network, K_AF through the NEF (TS 33.535 cl. 6.3)" \
    grep -q "session established (nc 00000001)" "$run/ua-nef.out"
ua -connect "$af_ip:8084" -n 1 >"$run/ua-nef-anon.out" 2>&1
check R2n.ua-nef-anon "Ua* with the AF outside the operator network, anonymous access (cl. 6.2.2)" \
    grep -q "session established (nc 00000001)" "$run/ua-nef-anon.out"
ua -connect "$af_ip:8085" -n 1 >"$run/ua-anon.out" 2>&1
check R2n.ua-anon "Ua* with an anonymous AF inside the operator network (cl. 6.2.2)" \
    grep -q "session established (nc 00000001)" "$run/ua-anon.out"
check R2n.aanf-via-nef "the AAnF provides K_AF through the NEF (cl. 6.3 step 4)" \
    bash -c 'grep -aF "for A-KID $1, expires" "$2" | grep -qF "through the NEF at"' _ "$akid1" "$f5log"
check R2n.nef-relayed "the NEF relays K_AF to the AF" \
    grep -aqF "K_AF for A-KID $akid1 relayed to AF_ID $fqdn." "$f5log"
ua -profile psk-tls13 -connect "$af_ip:8456" -n 1 >"$run/ua-nef-psk.out" 2>&1
check R2n.ua-nef-psk "PSK TLS 1.3 with the AF outside the operator network, K_AF through the NEF" \
    grep -q "AF authenticated by the TLS handshake with K_AF.*AF_ID $fqdn.0100000007" "$run/ua-nef-psk.out"
check R2n.nef-psk-relayed "the NEF relays the K_AF of the AF_ID of the PSK profile" \
    grep -aqF "K_AF for A-KID $akid1 relayed to AF_ID $fqdn.0100000007" "$f5log"
check R2n.nef-no-supi "no SUPI in the AKMA lines of the NEF (cl. 6.3 step 5)" \
    bash -c '! grep -a "CAT=\"AKMA\" NF=\"NEF\"" "$1" | grep -q "imsi-"' _ "$f5log"
# The NEF asks with Naanf_AKMA_ApplicationKey_Get, without
# anonInd, even for the anonymous AF (TS 33.535 cl. 6.3 step 3): the AAnF
# gives it the SUPI, which the NEF keeps (R2n.nef-no-supi).
check G09 "the NEF never asks the AAnF with anonInd: every K_AF through the NEF with the SUPI" \
    bash -c 'grep -aF "through the NEF at" "$1" | grep -q . && ! grep -aF "through the NEF at" "$1" |
        grep -qF "without the SUPI"' _ "$f5log"
# The NF type of the consumers, in the User-Agent, and
# 3gpp-Sbi-NF-Peer-Info (TS 29.500 table 5.2.2.2-1 and cl. 5.2.3.2.21).
check G08.ausf "the AUSF tells its NF type to the AAnF: User-Agent AUSF-<NF instance>" \
    grep -aqE "register-anchorkey, User-Agent AUSF-[0-9a-f-]{36}, 3gpp-Sbi-NF-Peer-Info srcinst=" "$f5log"
check G08.nef "the NEF tells its NF type to the AAnF: User-Agent NEF-<NF instance>" \
    grep -aqE "retrieve-applicationkey, User-Agent NEF-[0-9a-f-]{36}, 3gpp-Sbi-NF-Peer-Info srcinst=" "$f5log"
# The NEF reuses the AAnF found at the NRF during the
# validity period of the result (TS 29.510 cl. 5.3.2.2.1).
check G11 "the NEF reuses the result of the discovery of the AAnF" \
    bash -c 'grep -a "NF=\"NEF\"" "$1" | grep -qF "(search result reused)"' _ "$f5log"

# ---------------------------------------------------------------- R2c
# The AF machine has started, in group A, an AF outside the operator network
# as API invoker of CAPIF (8086).
step "R2c AF outside the operator network as API invoker of CAPIF"
ua -connect "$af_ip:8086" -n 1 >"$run/ua-capif.out" 2>&1
check R2c.ua-capif "Ua* with the AF as API invoker, K_AF through the NEF with the token of the CCF (TS 29.522 cl. 7.2)" \
    grep -q "session established (nc 00000001)" "$run/ua-capif.out"
check R2c.nef-capif "the NEF accepted the access token of the CCF for AF_ID $fqdn.FF00000001" \
    grep -aqF "accepted for AF_ID $fqdn.FF00000001" "$f5log"

# ---------------------------------------------------------------- R3
step "R3 new primary authentication"
kaffile="$(umask 077 && mktemp "$run/.kaf.XXXXXX")"
# The application keeps the K_AF it got before the new authentication: the
# test asks the AKMA key service of the ME for it, as the user of uaclient,
# and keeps it in a file only that user reads.
python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(("KAF " + sys.argv[2] + " FF00000001\n").encode())
answer = s.makefile().readline().split()
print(dict(f.split("=", 1) for f in answer[1:]).get("k-af", "") if answer[:1] == ["OK"] else "")' \
    "/run/ueransim/akma-$supi.sock" "$fqdn" >"$kaffile"
check R3.reauth "deregistration and new registration with a new authentication" reauthenticate
akid2="$(ue_akid)"
setstate A_KID_2 "$akid2"
check R3.new-akid "the new authentication gives a new A-KID" test "$akid2" != "$akid1"
wait_for "$f5log" "A-KID $akid2 (previous context replaced)" 15
check R3.replaced "the AAnF replaces the context (TS 33.535 cl. 6.1 NOTE 1a)" \
    grep -aqF "AKMA context of $supi registered, A-KID $akid2 (previous context replaced)" "$f5log"
ua -n 1 >"$run/ua-2.out" 2>&1
check R3.ua-new "Ua* with the new A-KID" grep -q "session established (nc 00000001)" "$run/ua-2.out"
ua -akid "$akid1" -kaf-file "$kaffile" >"$run/ua-2-old.out" 2>&1
rm -f "$kaffile"
check R3.ua-old "Ua* with the previous A-KID and K_AF: still accepted by the AF until expiry (cl. 6.4.2, 5.2)" \
    grep -q "session established" "$run/ua-2-old.out"
sync_point B

# ---------------------------------------------------------------- R4
step "R4 AAnF down during a primary authentication"
# F29: the heart-beat of the AAnF (TS 29.510 cl. 5.2.2.3.2), sent
# at the interval of its registration, 60 s, before it is stopped.
check G07 "the AAnF sends its heart-beat to the NRF" wait_for "$f5log" "Heart-beat sent to the NRF" 70
failed_before="$(count "$f5log" "Naanf_AKMA_AnchorKey_Register for $supi failed")"
pkill -INT -x aanf
for ((i = 0; i < 15; i++)); do pgrep -x aanf >/dev/null || break; sleep 1; done
check R4.aanf-stopped "AAnF stopped" bash -c '! pgrep -x aanf >/dev/null'
check R4.registration "registration and PDU session without the AAnF" reauthenticate
akid3="$(ue_akid)"
setstate A_KID_3 "$akid3"
check R4.ausf-error "the AUSF logs the failed AnchorKey_Register and the authentication goes on" \
    wait_more "$f5log" "Naanf_AKMA_AnchorKey_Register for $supi failed" "$failed_before" 15
ua -n 1 >"$run/ua-3.out" 2>&1
check R4.ua "Ua*: the AF cannot obtain K_AF (503 AANF_UNAVAILABLE)" grep -q "503 AANF_UNAVAILABLE" "$run/ua-3.out"
./bin/aanf -c ./config/aanfcfg.yaml -l "$f5log" >"$run/aanf-restart.out" 2>&1 </dev/null &
check R4.aanf-restarted "AAnF started again" \
    bash -c 'for i in $(seq 20); do ss -ltn | grep -qF "$1" && exit 0; sleep 1; done; exit 1' _ "$aanf"

# ---------------------------------------------------------------- R5
step "R5 subscriber without AKMA subscription"
"$repo/free5gc/scripts/provision-akma-subscriber.sh" "$supi" --revoke >"$run/revoke.out" 2>&1
indications="$(count "$f5log" "AKMA indication sent to the AUSF for $supi")"
check R5.reauth "registration of the subscriber without AKMA subscription" reauthenticate
akid4="$(ue_akid)"
setstate A_KID_4 "$akid4"
check R5.no-indication "the UDM sends no AKMA indication" \
    test "$(count "$f5log" "AKMA indication sent to the AUSF for $supi")" -eq "$indications"
check R5.no-context "the AAnF has no context for the A-KID the UE derived" \
    bash -c "! grep -aqF 'A-KID $akid4' '$f5log'"
ua -n 1 >"$run/ua-4.out" 2>&1
check R5.ua "Ua*: 403 AKMA_KEY_NOT_AVAILABLE" grep -q "403 AKMA_KEY_NOT_AVAILABLE" "$run/ua-4.out"
"$repo/free5gc/scripts/provision-akma-subscriber.sh" "$supi" 0000 >/dev/null 2>&1
check R5.restored "subscription restored and a new authentication" reauthenticate
akid5="$(ue_akid)"
setstate A_KID_5 "$akid5"
wait_for "$f5log" "AKMA context of $supi registered, A-KID $akid5" 15
ua -n 1 >"$run/ua-5.out" 2>&1
check R5.ua-restored "Ua* again with the restored subscription" grep -q "session established" "$run/ua-5.out"

# ---------------------------------------------------------------- R6
step "R6 remove-context"
"$seed" remove --nrf "$nrf" --aanf "$aanf_uri" --supi "$supi" >"$run/remove-1.out" 2>&1
check R6.removed "Naanf_AKMA_ContextRemove: removed (204)" grep -q "^removed" "$run/remove-1.out"
"$seed" remove --nrf "$nrf" --aanf "$aanf_uri" --supi "$supi" >"$run/remove-2.out" 2>&1
check R6.not-found "remove-context again: 404 AKMA_CONTEXT_NOT_FOUND" \
    grep -q "404 (AKMA_CONTEXT_NOT_FOUND)" "$run/remove-2.out"

# ---------------------------------------------------------------- R6r
# The local authentication policy of the AAnF (TS 33.535 cl. 6.4.4): a copy
# of its configuration with kakmaRefresh 20s; the installed one is untouched
# and runs again at the end of the step.
step "R6r refresh of K_AKMA by the AAnF"
restart_aanf() { # configuration
    pkill -INT -x aanf
    for ((i = 0; i < 15; i++)); do pgrep -x aanf >/dev/null || break; sleep 1; done
    ./bin/aanf -c "$1" -l "$f5log" >>"$run/aanf-restart.out" 2>&1 </dev/null &
    for ((i = 0; i < 20; i++)); do ss -ltn | grep -qF "$aanf" && return 0; sleep 1; done
    return 1
}
sed 's/^\( *kakmaRefresh:\).*/\1 20s/' ./config/aanfcfg.yaml >"$run/aanfcfg-refresh.yaml"
restart_aanf "$run/aanfcfg-refresh.yaml"
check R6r.policy "AAnF started with kakmaRefresh 20s" \
    wait_for "$f5log" "older than 20s (TS 33.535 cl. 6.4.4)" 20
check R6r.registration "new registration: a K_AKMA registered at the AAnF" reauthenticate
akid6="$(ue_akid)"
setstate A_KID_6 "$akid6"
wait_for "$f5log" "AKMA context of $supi registered, A-KID $akid6" 15
requested="refresh requested from the UDM (TS 33.535 cl. 6.4.4)"
ua -n 1 >"$run/ua-6.out" 2>&1
check R6r.young "K_AF of a K_AKMA younger than 20s: no refresh" \
    bash -c 'grep -q "session established" "$1" && ! grep -aF "K_AKMA of $3 registered" "$2" | grep -qF "$4"' _ \
    "$run/ua-6.out" "$f5log" "$supi" "$requested"
sleep 21
derived="$(count "$run/ue.log" "AKMA key material derived")"
tun="$(count "$run/ue.log" "TUN interface[uesimtun0")"
# Another AF_ID: the AF keeps the K_AF of the first one until it expires
# (TS 33.535 cl. 6.4.2) and would not ask the AAnF again.
ua -profile psk-tls13 -connect "$af_ip" -n 1 >"$run/ua-7.out" 2>&1
check R6r.ua "K_AF of a K_AKMA older than 20s, for another AF_ID: provided to the AF" \
    grep -q "AF authenticated by the TLS handshake with K_AF.*AF_ID $fqdn.0100000007" "$run/ua-7.out"
check R6r.aanf "the AAnF asks the UDM for the refresh (Nudm_UECM_AuthTrigger)" \
    wait_for "$f5log" "Refresh of K_AKMA of $supi accepted by the UDM" 15
check R6r.udm "the UDM notifies the AMF (Nudm_UECM_Re-AuthenticationNotification, TS 33.501 cl. 6.1.5)" \
    bash -c 'grep -aF "AuthTrigger for $2 from AANF at" "$1" | grep -qF "re-authentication notified to the AMF"' _ \
    "$f5log" "$supi"
check R6r.amf "the AMF starts the primary authentication of the registered UE" \
    grep -aqF "Re-authentication of $supi requested by the UDM: started" "$f5log"
check R6r.smc "the AMF takes the new KAMF into use with a NAS SMC (TS 33.501 cl. 6.9.4.2)" \
    wait_for "$f5log" "Re-authentication of $supi requested by the UDM: completed" 15
check R6r.ue "the UE derives a new A-KID at the NAS SMC" \
    wait_more "$run/ue.log" "AKMA key material derived" "$derived" 15
akid7="$(ue_akid)"
setstate A_KID_7 "$akid7"
check R6r.new-akid "the new A-KID differs from the previous one" test "$akid7" != "$akid6"
check R6r.akid-ausf "A-KID of the UE = A-KID derived by the AUSF" \
    wait_for "$f5log" "K_AKMA and A-KID derived for $supi: A-KID $akid7" 15
check R6r.akid-aanf "the AAnF replaces the context with the new A-KID (TS 33.535 cl. 6.1 NOTE 1a)" \
    wait_for "$f5log" "AKMA context of $supi registered, A-KID $akid7 (previous context replaced)" 15
check R6r.pdu "the PDU session goes on: no new TUN interface" \
    test "$(count "$run/ue.log" "TUN interface[uesimtun0")" -eq "$tun"
ua -n 1 >"$run/ua-8.out" 2>&1
check R6r.ua-new "Ua* through the same PDU session, with the new A-KID" \
    bash -c 'grep -q "session established" "$1" && grep -aqF "for A-KID $3, expires" "$2"' _ \
    "$run/ua-8.out" "$f5log" "$akid7"
check R6r.once "one refresh: none for the new K_AKMA" \
    test "$(grep -aF "K_AKMA of $supi registered" "$f5log" | grep -cF "$requested")" -eq 1
"$seed" trigger-auth --nrf "$nrf" --supi "$supi" >"$run/trigger-1.out" 2>&1
check R6r.udm-interval "another AuthTrigger within 60 s: 403 REAUTHENTICATION_NOT_ALLOWED" \
    grep -q "UDM answered 403 (REAUTHENTICATION_NOT_ALLOWED" "$run/trigger-1.out"
"$seed" trigger-auth --nrf "$nrf" --supi "$supi" --method GET >"$run/trigger-2.out" 2>&1
check R6r.udm-get "trigger-auth with GET: 405, Allow: POST (TS 29.503 table 6.2.3.13.4.1-1)" \
    bash -c 'grep -q "^405 " "$1" && grep -qx "allow: POST" "$1"' _ "$run/trigger-2.out"
"$seed" trigger-auth --nrf "$nrf" --supi "$supi" --body '{}' >"$run/trigger-3.out" 2>&1
check R6r.udm-no-supi "trigger-auth without supi: 400 MANDATORY_IE_MISSING" \
    grep -q '^400 .*"cause":"MANDATORY_IE_MISSING"' "$run/trigger-3.out"
"$seed" trigger-auth --nrf "$nrf" --supi imsi-208930000000099 >"$run/trigger-4.out" 2>&1
check R6r.udm-unknown "trigger-auth for an unknown SUPI: 404 USER_NOT_FOUND" \
    grep -q "UDM answered 404 (USER_NOT_FOUND" "$run/trigger-4.out"
check R6r.restored "AAnF back to the installed configuration" restart_aanf ./config/aanfcfg.yaml
sync_point C

# ---------------------------------------------------------------- R7
step "R7 logs"
cp "$f5log" "$run/free5gc.log"
for f in free5gc.log ue.log gnb.log; do
    check "R7.no-key-$f" "no 64-hexadecimal string in $f" bash -c "! grep -aEq '[0-9a-fA-F]{64}' '$run/$f'"
done
check CP20.free5gc "no access token, onboarding credential or private key in the log of free5GC (CCF, NEF)" \
    bash -c '! grep -aqE "eyJ[A-Za-z0-9_-]{8,}" "$1" && ! grep -aqF "PRIVATE KEY" "$1"' _ "$run/free5gc.log"
check S19.free5gc "no private key or TLS secret in the logs of free5GC, the gNB and the UE" \
    bash -c '! grep -aqE "PRIVATE KEY|_TRAFFIC_SECRET|CLIENT_RANDOM|EXPORTER_SECRET" "$@"' _ \
    "$run/free5gc.log" "$run/gnb.log" "$run/ue.log"
check S19.key-log "no file of TLS secrets written in this run (F22)" \
    bash -c '[ -z "$(find "$1" -name "*sslkey*" -size +0 -newer "$2" 2>/dev/null)" ]' _ "$f5" "$run/.started"

if [ "$keep" != --keep ]; then
    step "stop"
    stop_ue
    pkill -INT -x nr-gnb
    sudo kill -INT -- "-$runpid" 2>/dev/null
    for ((i = 0; i < 30; i++)); do kill -0 "$runpid" 2>/dev/null || break; sleep 1; done
    pkill -INT -x aanf
    pkill -INT -x ccf
    pkill -INT -x crl
    sleep 2
    sudo ./force_kill.sh >/dev/null 2>&1
    echo "free5GC, gNB and UE stopped; the UE namespace and the N6 rules are kept"
fi

echo
echo "remote: $(grep -c ^PASS "$results") passed, $(grep -c ^FAIL "$results") failed"
! grep -q ^FAIL "$results"
