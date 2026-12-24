# Mutual TLS on the SBI

TS 33.501 cl. 13.1.0: *"All network functions shall support mutually authenticated TLS and HTTPS"*, with the certificates of TS 33.310. free5GC v4.2.3 can serve the SBI over `https`, but its client checks no server certificate and presents none (F21), its NFs write the secrets of the TLS sessions to a file (F22), its profiles have no FQDN (F24) and its certificates are outside the profile of TS 33.310 (F25). This repository puts every NF, the AAnF, the CCF and the AF on mutual TLS, by name, with a test PKI of the operator, OCSP stapling and CRLs. Installation: [install.md](install.md), part 13.

## 1. Names and addresses

Home network domain (TS 23.003 cl. 28.2): `5gc.mnc093.mcc208.3gppnetwork.org`, with the MNC in three digits.

| Entity | FQDN | Address and port |
|---|---|---|
| NRF | `nrf.5gc.mnc093.mcc208.3gppnetwork.org` | 127.0.0.10:8000 |
| AMF | `amf1.amf.5gc.mnc093.mcc208.3gppnetwork.org`, also the AMF Name | 127.0.0.18:8000 |
| NSSF | `nssf.5gc.mnc093.mcc208.3gppnetwork.org` | 127.0.0.31:8000 |
| SMF, UDR, PCF, UDM, AUSF, CHF | `<type>.5gc.mnc093.mcc208.3gppnetwork.org` | 127.0.0.2, .4, .7, .3, .9, .113, port 8000 |
| BSF | `bsf.5gc.mnc093.mcc208.3gppnetwork.org` | 127.0.0.15:8000, only with `run.sh -bsf` |
| NEF | `nef.5gc.mnc093.mcc208.3gppnetwork.org` | 192.168.16.130:8000 |
| AAnF | `aanf.5gc.mnc093.mcc208.3gppnetwork.org` | 192.168.16.130:8010 |
| CCF, CAPIF-3/4 | `ccf.5gc.mnc093.mcc208.3gppnetwork.org` | 127.0.0.1:8020 |
| CCF, CAPIF-5 | the one of CAPIF-3/4 | 192.168.16.130:8021 |
| CCF, CAPIF-1e | by address | 192.168.16.130:8020 |
| AF | `af1.akma.example` | client only |
| Revocation service | by address | `http://192.168.16.130:8030` and `ldap://192.168.16.130:8389` |

`free5gc/config/sba-entities.conf` lists them, with the NF type and the NF instance ID of each one, and `/etc/hosts` resolves them. The free5GC host has all thirteen names; the AF host only those of the AAnF, of the NEF and, for CAPIF-5, of the CCF.

**FQDN required with `https`.** TS 29.510 table 6.1.6.2.2-1 NOTE 1: *"If the NF supports the NF services with "https" URI scheme (i.e use of TLS is mandatory), then the FQDN shall be provided in the NF Profile or the NF Service profile ... and it shall be used to construct the target URI"*. With `sbi.scheme: https`, every NF, the AAnF and the internal server of the CCF (`internal.fqdn`) refuse to start without the FQDN, with the message `sbi.fqdn is required with https (TS 29.510 table 6.1.6.2.2-1 NOTE 1)`. With `http`, nothing changes: the free5GC test bench stays on `http`, by address.

**URIs.** The profile carries the `fqdn`, and each service its `ipEndPoints` and `apiPrefix`. The own URIs of each NF (profile, callbacks, `Location`) go by name. Consumers build `https://<FQDN>:<port>` with one helper, `openapi.GetNFServiceUri` (TS 29.510 table 6.1.6.2.3-1 NOTE 1 and table 6.1.6.2.5-1 NOTES 2 to 4). The `apiPrefix` still carries the whole URI, now with the name, as free5GC does: the SMF and the PCF use it directly (F24).

A client sends the SNI and checks the DNS-ID when the URI has a name; with an address, it checks the IP address of the certificate and sends no SNI (RFC 6066 cl. 3).

## 2. The test PKI

`free5gc/scripts/make-sba-certs.sh <directory> <entities> [all|crl|revoke <name>|check]` makes everything with OpenSSL in `cert/sba/` of free5GC, and the CRL in `cert/crl/`. A certificate that exists is kept while it fits its profile. The key of the CA stays on the free5GC host, without a password: this is a test PKI.

**CA of the operator.** `sba-ca.pem`: ECDSA P-384, SHA-384, five years; `C=FR, O=5gc.mnc093.mcc208.3gppnetwork.org, CN=SBA test CA`; the CA profile of TS 33.310 cl. 6.1.4a. It is P-384 because *"The security level of the public key used to sign the certificate shall be at least the same as the public keys in the certificate"* (cl. 6.1.1).

**Certificates of the NFs** (TS 33.310 table 6.1.3c.3-1), ECDSA P-256 (cl. 6.1.3c.2: *"ECDSA is recommended"*):

| Field or extension | Value |
|---|---|
| version, serial | v3; 16 random octets, positive |
| signature | `ecdsa-with-SHA384` |
| Subject | `C=FR, O=5gc.mnc093.mcc208.3gppnetwork.org, CN=<FQDN>`; for the AF, `CN=af1.akma.example` |
| validity | one year (*"3 years or less"*) |
| `keyUsage` | critical; `digitalSignature` |
| `extendedKeyUsage` | `clientAuth` and `serverAuth`; the AF, `clientAuth` only |
| `authorityKeyIdentifier`, `subjectKeyIdentifier` | method (1) of RFC 5280 cl. 4.2.1.2 |
| `cRLDistributionPoints` | one point with two names, in this order: `ldap://192.168.16.130:8389/CN=SBA%20test%20CA,O=5gc.mnc093.mcc208.3gppnetwork.org,C=FR?certificateRevocationList;binary` and `http://192.168.16.130:8030/sba-ca.crl` |
| `authorityInfoAccess` | the OCSP responder, `http://192.168.16.130:8030/ocsp` |
| TLS feature (RFC 7633) | `status_request`, only on servers |
| `subjectAltName` | **critical**; `URI:urn:uuid:<nfInstanceId>`; `DNS:<FQDN>`; `IP:<address>`; on servers also `URI:https://<FQDN>:<port>`, the `apiRoot` |
| `nfTypes` | the NF type, as an `IA5String` (RFC 9310) |

The NF instance ID of each certificate is the fixed `nfInstanceId` of its configuration.

**Token signing certificate of the NRF** (table 6.1.3c.3-2). `nrf-token.pem`: ECDSA P-256 for `ES256`; `extendedKeyUsage` `id-kp-oauthAccessTokenSigning` (RFC 9509); `subjectAltName` with only `URI:urn:uuid:<nfInstanceId of the NRF>`, the `iss` of the tokens; no OCSP responder and no TLS feature, since it is not a TLS certificate; the other extensions as in table 6.1.3c.3-1.

**Internal server of the CCF.** `ccf-internal.pem`: the server profile of TS 33.310 cl. 6.1.3a (TS 33.122 cl. 6.6), with the name and the address of CAPIF-3/4; no `nfTypes`, since the CCF is not an NF type of TS 29.510. CAPIF-5 uses it too, and the CCF presents it as the client of its notifications to the NEF.

**API management function.** `capif-mgmt.pem`, the client certificate of CAPIF-5: the same profile, with an NF instance ID, by which the CCF knows it ([capif.md](capif.md)).

**OCSP responder.** `sba-ocsp.pem`, delegated by the CA (RFC 6960 cl. 4.2.2.2): ECDSA P-384, as strong as the key of the CA (TS 33.310 cl. 6.1b), one year, `extendedKeyUsage` `id-kp-OCSPSigning`, and `id-pkix-ocsp-nocheck`.

**Test certificates.** `seed-ausf` and `seed-af`, for the `seed` tool in the roles of the AUSF and of an AF; `af2`, an AF outside the policy of `af1`; `revoked`, revoked in the CRL; `revoked-aanf`, with the name of the AAnF, revoked, and without the TLS feature; `no-crldp`, without a distribution point; `other-ca`, from another CA.

**Check.** `make-sba-certs.sh … check` reads each certificate and refuses, with the reason, anything outside its profile: version, serial, Subject, validity, signature, `keyUsage`, `extendedKeyUsage`, key identifiers, distribution point, OCSP responder, TLS feature, `subjectAltName`, `nfTypes`, or another critical extension. The answer is `every certificate fits its profile`.

## 3. Revocation

TS 33.310 cl. 6.1a: *"CRL retrieval with LDAPv3 [...] shall be supported as the primary method"*. OCSP *"should be supported for certificate revocation verification"* (cl. 6.1.1), and so should OCSP stapling (TS 33.210 cl. 6.2.2 and 6.2.3). This repository does the three, and HTTP next to LDAPv3.

### 3.1 CRLs

- `sba-ca.crl`, the CRL of the CA of the operator: v2, signed with SHA-384, `nextUpdate` one week after `thisUpdate` (TS 33.310 cl. 6.1a). `make-sba-certs.sh … crl` signs it again; `e2e.sh` does it at each run.
- `ccf-ca.crl`, the CRL of the CA of the CCF, signed by the CCF at start, at each offboarding and before `nextUpdate`.

### 3.2 Revocation service

`free5gc/crl/`, started by `run.sh -crl` before the NFs, without TLS: TS 33.310 cl. 7.1 says the repository *"shall be accessible without relying on a secure connection"*.

| URI | What it serves |
|---|---|
| `http://192.168.16.130:8030/<ca>.crl` | the CRL, with `GET` and `HEAD`, as `application/pkix-crl` |
| `http://192.168.16.130:8030/ocsp` | an OCSP responder (RFC 6960), with `POST` and with `GET` |
| `ldap://192.168.16.130:8389` | a read-only LDAPv3 directory. The entry of each CA has the subject of the CA as its DN, the class `cRLDistributionPoint` and the CRL in `certificateRevocationList;binary` (RFC 4523) |

**Configuration** (`config/crlcfg.yaml`): `bindingIPv4`, `port`, `ldapPort` (0 turns the directory off), `directory`, with the CRLs, and `cas`, the CAs of the responder and of the directory, each with `name`, `certificate`, `responder` and `responderKey`. The CRL of a CA is `<directory>/<name>.crl`. The service does not start when a file of `cas` is missing or a responder is not of its CA. It reads a CRL again when the file changes, and keeps the one before when the new one is not valid.

**Responder.** The state comes from the CRL: `good`, or `revoked` with the time and the reason; for a CA that is not in `cas`, `unknown`. Each response is signed on request, in ECDSA with SHA-384, and lasts one hour, never past the `nextUpdate` of the CRL. Without a valid CRL, the answer is `tryLater`. A request may have several certificates, with their identifiers in SHA-256 or SHA-384; SHA-1 gets `unauthorized` (item BB of [3gpp-recommendations.md](3gpp-recommendations.md)). OpenSSL asks in SHA-1 by default: use `-sha256`. A nonce is ignored.

The same program serves the CA of K.2 on the AF host ([ua-profiles.md](ua-profiles.md)).

### 3.3 Stapling

Each process asks the responder of its own certificate for the OCSP response at start, 2 s at most, and again at half of its validity, or every minute while it fails. Every server staples it, in TLS 1.3 and 1.2, and every client in TLS 1.3. Without a response, the process goes on without stapling, with a warning in the log.

### 3.4 Check of the peer

At each end of every connection, client and server, after the chain and the validity (package `sbitls` of `openapi/0005` and `0012` to `0014`):

1. the certificate has to have a distribution point with an `ldap://` or `http://` name; otherwise it is refused;
2. a stapled response has to be about this certificate, signed by its CA or by a responder the CA delegated, and within its validity, with 5 minutes of tolerance. `good` accepts the peer and `revoked` refuses it; `unknown`, or a response that is not valid, leaves the decision to the CRL;
3. a server with the TLS feature `status_request` and without a valid `good` response is refused, whatever the CRL says (RFC 7633 cl. 4.3.3);
4. the CRL comes from memory. When it is not there, or after `nextUpdate`, it comes from the names of the distribution point in their order, the directory and then HTTP, with 2 s and 1 MiB at most for each one, without redirection;
5. the CRL has to be v2, signed by the CA that issued the certificate, with the same issuer and `thisUpdate ≤ now < nextUpdate`;
6. without a valid CRL, the connection is refused: the check fails closed;
7. a serial number in the list is refused.

For an API invoker, the NEF looks at the CRL even after a `good` response, with a CRL of at most `invokerCrlMaxAge`, 5 s in the example: the response lasts one hour, and an invoker that left has to be refused at once (TS 33.122 cl. 6.8).

Go's `crypto/tls` carries the stapled responses but checks neither them nor the CRL: this code is part of the repository, with its own tests, against `golang.org/x/crypto/ocsp`, OpenSSL and the OpenLDAP tools.

## 4. TLS profile

TS 33.210 cl. 6.2: TLS 1.3 and 1.2, and in TLS 1.2 only ECDHE with AEAD, with the suites that RFC 9113 cl. 9.2.2 requires. HTTP/2 is negotiated with ALPN. OCSP stapling as in section 3.3. `util/0001` removes the key log of free5GC: no NF, AAnF or CCF writes the secrets of the TLS sessions to a file (F22).

## 5. Access tokens of the NRF

**The request and the certificate.** The NRF reads the certificate of the TLS session (`nrf/0005`):

| Operation | Check | Refusal |
|---|---|---|
| `POST /oauth2/token` | `nfInstanceId` equal to the URI of the certificate; `nfType` in its `nfTypes`; `requesterPlmn`, when present, equal to the PLMN of the `O` of the certificate | `400 invalid_client`, with `Cache-Control: no-store` (TS 29.510 cl. 5.4.2.2.1) |
| `PUT`, `PATCH`, `DELETE /nnrf-nfm/v1/nf-instances/{nfInstanceID}` | `{nfInstanceID}` equal to the URI; on `PUT`, the `nfType` of the profile in `nfTypes` | `403` with `ProblemDetails` |
| `GET /nnrf-disc/v1/nf-instances` | `requester-nf-type` in `nfTypes`; `requester-nf-instance-id`, when present, equal to the URI | `403` with `ProblemDetails` |

The NRF no longer makes certificates for the NFs (F25).

**The JWS profile** (TS 33.210 cl. 6.3.3). Header `{"alg":"ES256","kid":"<RFC 7638 thumbprint>","typ":"JWT","x5t#S256":"<SHA-256 of nrf-token.pem>"}`. `iss` is the NF instance ID of the NRF, the one of the URI of its signing certificate (F26).

**Scopes per NF type** (TS 29.510 table 6.1.6.2.3-1 NOTE 11; F4). The AAnF registers in its `naanf-akma` service:

```json
"allowedOperationsPerNfType": {
  "AUSF": ["naanf-akma", "naanf-akma:anchorkey"],
  "NEF":  ["naanf-akma", "naanf-akma:applicationkeyget", "naanf-akma:applicationkeyget:supi-access"],
  "AF":   ["naanf-akma", "naanf-akma:applicationkeyget", "naanf-akma:applicationkeyget:supi-access"]
}
```

The NRF only grants a scope in the list of the type of the consumer; a type outside the list gets none, and a scope asked outside the list gets `400 invalid_scope`. It checks the scope on the profile of `targetNfInstanceId` when given, and otherwise on the registered profiles of the target type: an old profile no longer blocks a token (`nrf/0006`, F27).

**Retrieve Key** (TS 29.510 cl. 5.4.2.3 and 6.3.4.3; F28). `POST /oauth2/retrieve-key` with `RetrieveKeyReq` (`issuer`, `headerParameters` with `kid` or `x5t#S256`) answers `200` with `multipart/related; type="application/json"`: a JSON part `RetrieveKeyRsp` and the signing certificate in DER, `application/pkix-cert`. An unknown key gives `400 KEY_IDENTIFICATION_FAIL`; another issuer, `404 UNKNOWN_ISSUER`. The NFs still read the certificate from `nrfCertPem`, which TS 33.501 cl. 13.4.1.0 also allows.

**The checks of every producer** (`openapi/0006`; TS 33.501 cl. 13.4.1.1.2 step 2; F5, F12), in order:

1. `Authorization: Bearer <jwt>`; without it, `401` with `WWW-Authenticate: Bearer realm="<URI of the API>"`;
2. `ES256` only (`RS512` and `none` are refused), `kid` and `x5t#S256` of the signing certificate, which has to come from the CA of the operator, with `id-kp-oauthAccessTokenSigning`, and not be revoked; otherwise `401`, `error="invalid_token"`;
3. `iss`, `sub`, `aud`, `scope` and `exp` present; otherwise `401` with `ACCESS_TOKEN_CLAIM_MISSING`;
4. `exp` in the future, without tolerance: the hosts use NTP;
5. `iss` equal to the URI of the signing certificate, `aud` equal to the NF instance ID or the type of the producer, `sub` equal to the URI of the client certificate of the session; otherwise `403` with `ACCESS_TOKEN_CLAIM_MISMATCH`;
6. the service name in `scope`; otherwise `403`, `error="insufficient_scope"`.

The answers follow TS 29.500 cl. 6.7.3, with `ProblemDetails` in `application/problem+json`, in every NF.

## 6. Policies by certificate

The AAnF knows its consumers by the certificate, without source addresses:

```yaml
    authorizedAfs: # TS 33.535 cl. 6.2.1 step 2
      - afId: af1.akma.example.0100011301
        nfInstanceIds:
          - 2170454b-4cfa-406a-a77c-2137042b54b4
    authorizedNefs: # TS 33.535 cl. 6.3
      - nfInstanceIds:
          - 8e73ad07-906c-4952-93ac-cd32bbb076ed
        afIds:
          - af1.akma.example.0100011301
```

On `retrieve-applicationkey`: the identity is the URI of the client certificate, and the type its `nfTypes`. With a token, the checks of section 5 apply, `sub` included; a NEF of `authorizedNefs` may ask for the `afIds` of its entry. Without a token, the identity has to be in the `nfInstanceIds` of the `afId` and the type has to be `AF`. Otherwise `403` without `cause`. Without `naanf-akma:applicationkeyget:supi-access`, the answer has no `supi`. Details in [aanf.md](aanf.md).

On CAPIF-2e the NEF binds the token of the CCF to the client certificate of the AF ([nef-akma-api.md](nef-akma-api.md), section 4), and on CAPIF-3/4 the CCF knows the NEF by the NF instance ID of its certificate ([capif.md](capif.md)).

## 7. Logs

- From the revocation service:
  - at start, `CRL of <ca> loaded: <n> revoked, next update <time>`, `OCSP responder at /ocsp for sba-ca, ccf-ca`, `LDAP directory (ldap, listen on 192.168.16.130:8389) for sba-ca, ccf-ca` and `Start CRL service (http, listen on 192.168.16.130:8030)`;
  - for each request, `OCSP request from <address> by <GET or POST>: <ca> serial <n> <state>` and `LDAP search from <address>: base "<dn>", scope <scope>, <n> entries`.
- From each end of a connection:
  - `OCSP response for <subject> (serial <n>): <state>, next update <time>`, for its own certificate;
  - `TLS peer <subject>: OCSP <state>`, for the response of the peer;
  - `CRL of <issuer> fetched from <URI>`, and a warning for each name that failed.
- From the NFs, the URIs with names, such as `AAnF for Routing Indicator 0000: https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010 (discovered at the NRF)`.
- A peer with a revoked certificate is refused in the handshake, and the other end logs the reason: `certificate <n> revoked by OCSP response (…)`, `certificate <n> revoked`, from the CRL, or `no good OCSP response from a server with the TLS feature status_request`.
- No log shows a private key, a token or a TLS secret.

## 8. Limitations

- The web console of free5GC does not talk to the NRF over mutual TLS.
- The free5GC test bench stays on `http`.
- `apiPrefix` carries the whole URI, against TS 29.501 cl. 4.4.1 (F24).
- The directory has only the entries of its CAs, without TLS or users, and the readers follow no LDAP referral.
- `make-capif-certs.sh` writes ports 8389 and 8030 in the certificates of the CCF. To change them, change that script, `sba-entities.conf`, `ccfcfg.yaml` and `crlcfg.yaml` together.
- No automatic enrolment of certificates (TS 33.310 cl. 10.2 and 10.3): they come from the script, and the key of the CA stays on the free5GC host.
- The CHF has other TLS servers that are not SBI (CGF and ABMF), with the certificates of free5GC: they stay as they are.
- The metrics servers of the NFs stay on `http`.
- No NDS/IP, SEPP, N32, SCP or indirect communication.
