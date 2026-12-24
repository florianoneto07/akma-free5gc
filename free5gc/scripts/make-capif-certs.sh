#!/usr/bin/env bash
# Make the keys and certificates of the CAPIF core function (CCF).
#
# Usage: free5gc/scripts/make-capif-certs.sh <directory> <CAPIF-1e IPv4>
#   directory      where the files go, usually the cert/ directory of free5GC
#   CAPIF-1e IPv4  address of the CCF for the API invokers; it goes in the
#                  subjectAltName of the server certificate
#
#   ccf-ca.pem, ccf-ca.key    CA of the CCF, ECDSA P-384: it signs the server
#                             certificate and the client certificates of the
#                             API invokers (TS 33.122 cl. 6.1 step 4); TLS
#                             client/server CA profile of TS 33.310 cl. 6.1.4a
#   ccf.pem, ccf.key          certificate of CAPIF-1e, ECDSA P-256: the server
#                             of CAPIF-1e and the client of the notifications
#                             to the API invokers; TLS entity profile of
#                             TS 33.310 cl. 6.1.3a
#   ccf-ocsp.pem, .key        the OCSP responder of the CA of the CCF, ECDSA
#                             P-384, for the service of revocation: delegated
#                             by the CA (RFC 6960 cl. 4.2.2.2; TS 33.310
#                             cl. 6.1b), with id-pkix-ocsp-nocheck
#   ccf-token.key             ECDSA P-256, signs the access tokens (ES256,
#                             TS 33.210 cl. 6.3.3.1)
#   ccf-token.pub.pem         its public key
#   ccf-token.pem             its certificate, from the CA of the CCF (TS 33.310
#                             table 6.1.3c.3-2; RFC 9509), for the API
#                             exposing functions
#   ccf-credential.key        ECDSA P-256, signs the onboarding credentials
#
#   The subjects are O=AKMA test, CN=<name>, in UTF8String (TS 33.310
#   cl. 6.1.1). The certificate of CAPIF-1e has one CRL distribution point of
#   the CA of the CCF, with two names at the service of revocation of the
#   address given, in this order: its directory by LDAPv3, on port 8389, and
#   HTTP, on port 8030 (TS 33.310 cl. 6.1a; RFC 5280 cl. 4.2.1.13); and the OCSP
#   responder of the CA in the authority information access (TS 33.310 table
#   6.1.3c.3-1). The CCF itself signs that CRL.
#
#   Files that exist are kept when their key is of the type above, except the
#   certificate of CAPIF-1e, made again for the address given, the one of the
#   key of the access tokens, made again with the same key, and the one of the
#   OCSP responder, made again when it expires in less than 30 days. Test only:
#   the private keys are not encrypted.
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 <directory> <CAPIF-1e IPv4>" >&2; exit 2; }
dir="$1"
ip="$2"
command -v openssl >/dev/null || { echo "openssl not found in PATH" >&2; exit 1; }
[[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not an IPv4 address: $ip" >&2; exit 2; }
mkdir -p "$dir"
umask 077
org="AKMA test"

# crl_point: the CRL distribution point, in the section form of OpenSSL, for
# the end of an extension file: the DN in the ldap:// name has commas.
crl_point() {
    printf '%s\n' '[crl_point]' 'fullname = @crl_names' '[crl_names]' \
        "URI.1 = ldap://$ip:8389/CN=CAPIF%20core%20function%20test%20CA,O=${org// /%20}?certificateRevocationList;binary" \
        "URI.2 = http://$ip:8030/ccf-ca.crl"
}

# is_ec_key <file> <curve>: the file holds an EC private key on the curve
# (OpenSSL name).
is_ec_key() {
    [ -f "$1" ] && openssl pkey -in "$1" -noout -text 2>/dev/null | grep -q "ASN1 OID: $2"
}

# The CA certificate gets only the extensions of this configuration: with the
# default configuration, OpenSSL 1.1.1 would add these to the ones of its
# v3_ca section, and a certificate with an extension twice is invalid
# (RFC 5280 cl. 4.2).
ca_config() {
    printf '%s\n' '[req]' 'distinguished_name = dn' 'x509_extensions = ca' 'string_mask = utf8only' '[dn]' \
        '[ca]' 'basicConstraints = critical,CA:TRUE,pathlen:0' 'keyUsage = critical,keyCertSign,cRLSign' \
        'subjectKeyIdentifier = hash'
}

if [ ! -f "$dir/ccf-ca.pem" ] || ! is_ec_key "$dir/ccf-ca.key" secp384r1; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$dir/ccf-ca.key"
    openssl req -x509 -new -key "$dir/ccf-ca.key" -sha384 -days 1825 -utf8 -config <(ca_config) \
        -subj "/O=$org/CN=CAPIF core function test CA" -out "$dir/ccf-ca.pem"
    echo "made the CA of the CCF $dir/ccf-ca.pem"
fi

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/ccf.key"
openssl req -new -key "$dir/ccf.key" -utf8 -subj "/O=$org/CN=ccf" -out "$dir/ccf.csr"
openssl x509 -req -in "$dir/ccf.csr" -CA "$dir/ccf-ca.pem" -CAkey "$dir/ccf-ca.key" -CAcreateserial -sha384 \
    -days 365 -out "$dir/ccf.pem" -extfile <(printf '%s\n' \
        "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=serverAuth,clientAuth" \
        "crlDistributionPoints=crl_point" \
        "authorityInfoAccess=OCSP;URI:http://$ip:8030/ocsp" \
        "subjectAltName=IP:$ip"; crl_point) 2>/dev/null
rm -f "$dir/ccf.csr"
echo "made the certificate of CAPIF-1e $dir/ccf.pem for $ip"

# The OCSP responder of the CA: only id-kp-OCSPSigning, and
# id-pkix-ocsp-nocheck, non-critical, with NULL (RFC 6960 cl. 4.2.2.2.1); no
# subjectAltName, distribution point or authority information access. Its key
# has the level of the key of the CA (TS 33.310 cl. 6.1b).
if [ ! -f "$dir/ccf-ocsp.pem" ] || ! is_ec_key "$dir/ccf-ocsp.key" secp384r1 \
    || ! openssl x509 -in "$dir/ccf-ocsp.pem" -noout -checkend 2592000 >/dev/null 2>&1; then
    is_ec_key "$dir/ccf-ocsp.key" secp384r1 \
        || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$dir/ccf-ocsp.key"
    openssl req -new -key "$dir/ccf-ocsp.key" -utf8 -subj "/O=$org/CN=CAPIF core function test CA OCSP responder" \
        -out "$dir/ccf-ocsp.csr"
    openssl x509 -req -in "$dir/ccf-ocsp.csr" -CA "$dir/ccf-ca.pem" -CAkey "$dir/ccf-ca.key" -CAcreateserial -sha384 \
        -days 365 -out "$dir/ccf-ocsp.pem" -extfile <(printf '%s\n' \
            "keyUsage=critical,digitalSignature" \
            "extendedKeyUsage=OCSPSigning" \
            "noCheck=ignored" \
            "subjectKeyIdentifier=hash" \
            "authorityKeyIdentifier=keyid:always") 2>/dev/null
    rm -f "$dir/ccf-ocsp.csr"
    echo "made the OCSP responder of the CA of the CCF $dir/ccf-ocsp.pem"
fi

for key in ccf-token ccf-credential; do
    if ! is_ec_key "$dir/$key.key" prime256v1; then
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/$key.key"
        echo "made $dir/$key.key"
    fi
done
openssl pkey -in "$dir/ccf-token.key" -pubout -out "$dir/ccf-token.pub.pem"

# The certificate of the key of the access tokens, from the CA of the CCF, in
# the profile of TS 33.310 table 6.1.3c.3-2 without nfTypes and without the URI
# of an NF instance ID, which are of the NFs: keyUsage digitalSignature,
# id-kp-oauthAccessTokenSigning (RFC 9509; OpenSSL 1.1.1 only knows its OID)
# and the CRL distribution point of the CA, with its two names. The NEF checks
# the "x5t#S256" of the tokens with it (TS 33.210 cl. 6.3.3.4).
openssl req -new -key "$dir/ccf-token.key" -utf8 -subj "/O=$org/CN=CCF access token signing" -out "$dir/ccf-token.csr"
openssl x509 -req -in "$dir/ccf-token.csr" -CA "$dir/ccf-ca.pem" -CAkey "$dir/ccf-ca.key" -CAcreateserial -sha384 \
    -days 365 -out "$dir/ccf-token.pem" -extfile <(printf '%s\n' \
        "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=1.3.6.1.5.5.7.3.39" \
        "crlDistributionPoints=crl_point" \
        "subjectKeyIdentifier=hash" \
        "authorityKeyIdentifier=keyid"; crl_point) 2>/dev/null
rm -f "$dir/ccf-token.csr"
echo "made the certificate of the access tokens $dir/ccf-token.pem"
chmod 644 "$dir/ccf-ca.pem" "$dir/ccf.pem" "$dir/ccf-token.pub.pem" "$dir/ccf-token.pem" "$dir/ccf-ocsp.pem"
