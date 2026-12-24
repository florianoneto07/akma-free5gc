#!/usr/bin/env bash
# Make a test CA and the certificate of the AF for the digest-tls profile
# (TS 24.109 K.2: the AF is authenticated by its certificate), with the
# revocation information of the CA: its CRL and its OCSP responder.
#
# Usage: af/scripts/make-test-ca.sh [FQDN]         the CA, the certificates and the CRL
#        af/scripts/make-test-ca.sh crl            sign the CRL again, with nextUpdate one week ahead
#        af/scripts/make-test-ca.sh revoke <name>  revoke af/build/cert/<name>.pem and sign the CRL again
#   FQDN  of the AF, af1.akma.example when absent
#
#   Output in af/build/cert:
#     ca.pem, ca.key              the CA, kept when it exists and its key is
#                                 ECDSA P-384; its database is ca.d
#     <FQDN>.pem, <FQDN>.key      the certificate of the AF, made again
#     revoked-<FQDN>.pem, .key    the same profile and the same name, revoked
#                                 (keyCompromise), for the tests; made again
#     ca-ocsp.pem, ca-ocsp.key    the OCSP responder of the CA, kept while it
#                                 is valid for 30 days or more
#   and af/build/crl/akma-ca.crl, the CRL, written to a new file that then
#   replaces the old one. The revocation service of af/config/crlcfg.yaml
#   (af/build/bin/crl -c config/crlcfg.yaml, from the directory af) serves the
#   CRL and answers the OCSP requests; the addresses in the certificates are
#   the ones of that configuration.
#
#   TS 33.222 cl. 5.3.1.3: "The AP/AS certificate profile shall comply with the
#   requirements for TLS certificates in clause 6.1 of TS 33.310":
#   - the names in UTF8String, O and CN (TS 33.310 cl. 6.1.1);
#   - the CA in the TLS client/server CA profile of TS 33.310 cl. 6.1.4a:
#     ECDSA P-384, at least as strong as the keys it certifies (cl. 6.1.1),
#     basicConstraints and keyUsage critical, path length 0;
#   - the AF in the TLS entity profile of cl. 6.1.3a: ECDSA P-256, keyUsage
#     digitalSignature, serverAuth, and the FQDN in subjectAltName, which the
#     UE checks (TS 33.222 cl. 5.3.1.3; RFC 2818 cl. 3.1).
#   TS 33.222 cl. 5.3.1.0: "Support of certificate revocation and of the
#   related fields in certificates is optional. If supported, the certificate
#   and CRL profiles in clause 6.1 and 6.1a of TS 33.310 [20] should be
#   followed":
#   - one CRL distribution point with two names, ldap:// and http://, each a
#     different mechanism to obtain the same CRL (RFC 5280 cl. 4.2.1.13), and
#     the OCSP responder in the authority information access; no TLS feature,
#     which cl. 6.1.3a does not list;
#   - the CRL in version 2, in DER (cl. 6.1a);
#   - the OCSP responder delegated by the CA: ECDSA P-384, only
#     id-kp-OCSPSigning, with id-pkix-ocsp-nocheck (cl. 6.1b; RFC 6960
#     cl. 4.2.2.2).
#
#   Test only: the private keys are not encrypted. The UE needs ca.pem
#   (uaclient -ca).
set -euo pipefail

usage() { echo "usage: $0 [FQDN] | crl | revoke <name>" >&2; exit 2; }
here="$(cd "$(dirname "$0")/.." && pwd)"
dir="$here/build/cert"
crl_dir="$here/build/crl"
db="$dir/ca.d"
cfg="$here/config/crlcfg.yaml"
org="AKMA test"
command -v openssl >/dev/null || { echo "openssl not found in PATH" >&2; exit 1; }
umask 077

# setting <key>: a value of the configuration of the revocation service.
setting() { sed -n "s/^ *$1: *\([^ #]*\).*/\1/p" "$cfg" | head -1; }
address="$(setting bindingIPv4)"
port="$(setting port)"
ldap_port="$(setting ldapPort)"
[ -n "$address" ] && [ -n "$port" ] || { echo "$cfg needs bindingIPv4 and port" >&2; exit 1; }

# is_ec_key <file> <curve>: the file holds an EC private key on the curve
# (OpenSSL name).
is_ec_key() {
    [ -f "$1" ] && openssl pkey -in "$1" -noout -text 2>/dev/null | grep -q "ASN1 OID: $2"
}

# quiet <command>...: the command, whose messages appear only when it fails.
quiet() {
    local out
    out="$("$@" 2>&1)" || { echo "$out" >&2; return 1; }
}

# The CA certificate gets only the extensions of this configuration, as in
# free5gc/scripts/make-capif-certs.sh.
ca_config() {
    printf '%s\n' '[req]' 'distinguished_name = dn' 'x509_extensions = ca' 'string_mask = utf8only' '[dn]' \
        '[ca]' 'basicConstraints = critical,CA:TRUE,pathlen:0' 'keyUsage = critical,keyCertSign,cRLSign' \
        'subjectKeyIdentifier = hash'
}

# database_config: the configuration of "openssl ca", as in
# free5gc/scripts/make-sba-certs.sh.
database_config() {
    printf '%s\n' \
        '[ca]' 'default_ca = this' \
        '[this]' \
        "dir = $db" \
        'database = $dir/index.txt' 'new_certs_dir = $dir/newcerts' 'serial = $dir/serial' 'crlnumber = $dir/crlnumber' \
        "certificate = $dir/ca.pem" "private_key = $dir/ca.key" \
        'default_md = sha384' 'default_days = 365' 'default_crl_days = 7' \
        'policy = names' 'preserve = yes' 'email_in_dn = no' 'unique_subject = no' 'utf8 = yes' 'string_mask = utf8only' \
        'copy_extensions = none' 'crl_extensions = crl_ext' \
        '[names]' 'organizationName = supplied' 'commonName = supplied' \
        '[crl_ext]' 'authorityKeyIdentifier = keyid:always'
}

# prepare_ca: the CA and its database, when missing. A new CA starts a new
# database: the old one is of the certificates of the old CA.
prepare_ca() {
    mkdir -p "$dir"
    if [ ! -f "$dir/ca.pem" ] || ! is_ec_key "$dir/ca.key" secp384r1; then
        rm -rf "${dir:?}/ca.d"
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$dir/ca.key"
        openssl req -x509 -new -key "$dir/ca.key" -sha384 -days 1825 -utf8 -config <(ca_config) \
            -subj "/O=$org/CN=AKMA test CA" -out "$dir/ca.pem"
        echo "made the test CA $dir/ca.pem"
    fi
    mkdir -p "$db/newcerts"
    [ -f "$db/index.txt" ] || : >"$db/index.txt"
    [ -f "$db/index.txt.attr" ] || echo 'unique_subject = no' >"$db/index.txt.attr"
    [ -f "$db/crlnumber" ] || echo 01 >"$db/crlnumber"
    database_config >"$db/openssl.cnf"
}

# issue <name> <CN> <curve> <extension line>...: a new key and its certificate,
# in the database of the CA. The extensions are the ones of the lines, with the
# key usage and the key identifiers.
issue() {
    local name="$1" cn="$2" curve="$3"
    shift 3
    openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$curve" -out "$dir/$name.key"
    openssl req -new -key "$dir/$name.key" -utf8 -subj "/O=$org/CN=$cn" -out "$dir/$name.csr" \
        -config <(printf '%s\n' '[req]' 'distinguished_name = dn' 'string_mask = utf8only' '[dn]')
    # 16 random octets, positive
    openssl rand -hex 16 | sed 's/^./4/' >"$db/serial"
    printf '%s\n' '[ext]' 'keyUsage = critical,digitalSignature' 'subjectKeyIdentifier = hash' \
        'authorityKeyIdentifier = keyid:always' "$@" >"$db/extensions.cnf"
    quiet openssl ca -batch -notext -config "$db/openssl.cnf" -in "$dir/$name.csr" -out "$dir/$name.pem" \
        -extfile "$db/extensions.cnf" -extensions ext
    rm -f "${dir:?}/${name:?}.csr"
    quiet openssl verify -CAfile "$dir/ca.pem" "$dir/$name.pem"
    chmod 644 "$dir/$name.pem"
}

# issue_af <name> <FQDN>: a certificate of the AF, in the profile above. The
# DN of the ldap:// name is the one of the CA (RFC 4516; RFC 2253), the entry
# of the CA in the directory.
issue_af() {
    local dn i names=()
    dn="$(openssl x509 -in "$dir/ca.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject= *//; s/ /%20/g')"
    [ "${ldap_port:-0}" = 0 ] || names+=("ldap://$address:$ldap_port/$dn?certificateRevocationList;binary")
    names+=("http://$address:$port/akma-ca.crl")
    # The section form, one point with the names in order: the DN in the
    # ldap:// name has commas.
    issue "$1" "$2" P-256 'extendedKeyUsage = serverAuth' "subjectAltName = DNS:$2" \
        'crlDistributionPoints = crl_point' "authorityInfoAccess = OCSP;URI:http://$address:$port/ocsp" \
        '[crl_point]' 'fullname = @crl_names' '[crl_names]' \
        "$(for i in "${!names[@]}"; do echo "URI.$((i + 1)) = ${names[$i]}"; done)"
}

# sign_crl: the CRL, in a new file that then replaces the old one: the
# revocation service never reads half a file.
sign_crl() {
    mkdir -p "$crl_dir"
    quiet openssl ca -config "$db/openssl.cnf" -gencrl -out "$db/crl.pem"
    openssl crl -in "$db/crl.pem" -outform DER -out "$crl_dir/akma-ca.crl.new"
    chmod 644 "$crl_dir/akma-ca.crl.new"
    mv -f "$crl_dir/akma-ca.crl.new" "$crl_dir/akma-ca.crl"
    echo "signed $crl_dir/akma-ca.crl"
}

revoke() { # <name>
    quiet openssl ca -config "$db/openssl.cnf" -revoke "$dir/$1.pem" -crl_reason keyCompromise
    echo "revoked $dir/$1.pem"
}

make_all() { # <FQDN>
    local fqdn="$1"
    prepare_ca
    if ! is_ec_key "$dir/ca-ocsp.key" secp384r1 ||
        ! openssl x509 -in "$dir/ca-ocsp.pem" -noout -checkend 2592000 >/dev/null 2>&1 ||
        ! openssl verify -CAfile "$dir/ca.pem" "$dir/ca-ocsp.pem" >/dev/null 2>&1; then
        # The level of the key of the CA (TS 33.310 cl. 6.1b).
        issue ca-ocsp "AKMA test CA OCSP responder" P-384 'extendedKeyUsage = OCSPSigning' 'noCheck = ignored'
        echo "made $dir/ca-ocsp.pem, the OCSP responder of the CA"
    fi
    issue_af "$fqdn" "$fqdn"
    issue_af "revoked-$fqdn" "$fqdn"
    revoke "revoked-$fqdn"
    sign_crl
    chmod 644 "$dir/ca.pem"
    echo "made $dir/$fqdn.pem for $fqdn, signed by $dir/ca.pem"
}

# need_database: the other actions are on a CA that this script made.
need_database() { [ -f "$db/openssl.cnf" ] || { echo "no $db: run $0 first" >&2; exit 1; }; }

case "${1:-}" in
crl)
    [ $# -eq 1 ] || usage
    need_database
    sign_crl
    ;;
revoke)
    [ $# -eq 2 ] || usage
    need_database
    [ -f "$dir/$2.pem" ] || { echo "no $dir/$2.pem" >&2; exit 1; }
    revoke "$2"
    sign_crl
    ;;
-*) usage ;;
*)
    [ $# -le 1 ] || usage
    make_all "${1:-af1.akma.example}"
    ;;
esac
