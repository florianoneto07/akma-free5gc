# Changelog

## V4 — 2026-12-24

Tested on free5GC v4.2.3 and UERANSIM v3.2.6 (commit `85a0fbf`): `af/scripts/e2e.sh` with 469 checks, none failed, none skipped, with OpenSSL 4.1 and libcoap as the independent clients, also on a clean install that followed only [docs/install.md](docs/install.md). Upgrading from V3: [docs/install.md](docs/install.md#14-upgrading-from-v3).

### Added

- **OCSP and OCSP stapling** (TS 33.210 cl. 6.2.2 and 6.2.3; TS 33.310 cl. 6.1b):
  - the service of `free5gc/crl/` is also an OCSP responder, for the CA of the operator and the CA of the CCF, each with a delegated responder;
  - `openapi/0012`: each server staples the OCSP response of its certificate, and so does each client in TLS 1.3; the response of the peer is checked before the CRL;
  - the certificates carry the address of the responder; the ones of the NFs, of the AAnF and of the internal server of the CCF also carry the TLS feature `status_request` (RFC 7633), and such a server without a good response is refused.
- **CRL by LDAPv3**, the primary method of TS 33.310 cl. 6.1a: a read-only directory in the same service, its reader in `openapi/0013`, and the `ldap://` and `http://` names in the distribution point of the certificates.
- **Revocation on K.2** (TS 33.222 cl. 5.3.1.0): `af/scripts/make-test-ca.sh` gives the CA of K.2 a CRL and an OCSP responder, and the same service runs on the AF host (`af/config/crlcfg.yaml`). The AF staples; `uaclient` checks the response or, without one, the CRL, which it gets from the address of the UE (`openapi/0014`). Without either, it refuses the AF before it sends the A-KID.
- **CAPIF** ([docs/capif.md](docs/capif.md)):
  - the events API of the CCF (TS 29.222 cl. 5.4), and CAPIF-5 for the API management function; the NEF subscribes to the API invokers that leave, and refuses them at once (`openapi/0011`, `nef/0010`, `config/0010`);
  - the revocation of the authorization of an API invoker (TS 23.222 cl. 8.23), past the usage limit of the NEF or with `ccf revoke`; the AF receives the notification of the CCF (`nef/0011`, `config/0011`);
  - the invocation logs and their auditing (TS 23.222 cl. 8.19 and 8.22; `nef/0012`, `config/0012`);
  - `x5t#S256` in the tokens of the CCF, checked by the NEF with the certificate of their key (`openapi/0009`, `nef/0008`, `config/0008`).
- **GPSI in place of the SUPI**, by local policy (TS 33.535 cl. 6.2.1 and 6.3):
  - the UDM translates a SUPI into a GPSI of the UE, the External Identifier of one AF included (F10, F33; `openapi/0010`, `udr/0003`, `udm/0005`);
  - the NEF gives it to an AF outside the operator network (`nef/0009`, `config/0009`), and the AAnF to an AF inside that supports `AKMA_GPSI_Support` (TS 29.535 table 5.1.8-1);
  - `free5gc/scripts/provision-gpsi.sh` stores the identifiers of a subscriber.
- **SUPI of the four types** (IMSI, NSI, GCI and GLI) in `shared/akma`, in the AUSF (`ausf/0006`), in the AAnF and in `seed`, with test vectors.
- **NFKC in the ME** (TS 33.220 cl. B.2.1.2): UERANSIM patch `0006`, with utf8proc, which `af/scripts/patch-ueransim.sh` downloads and checks.
- **Selection by the AF:** the AAnF by the Routing Indicator of the A-KID (`aanfList`), and the CCF by its home network (`domain` of each entry of `capif`).
- **End-to-end script:** 469 checks instead of 333: OCSP, stapling and LDAPv3, the revocation on K.2 from the UE, the GPSI, the identities, and the events, the revocation, the logs and the auditing of CAPIF.
- **Recommendations:** F32 to F34 in [docs/free5gc-fixes.md](docs/free5gc-fixes.md), nine more items in [docs/3gpp-recommendations.md](docs/3gpp-recommendations.md) (AQ to AT and AX to BB), UE-5 and UE-6 in [docs/ueransim-recommendations.md](docs/ueransim-recommendations.md). All checked again on 23 December 2026 in the latest versions.

### Changed

- `af/config/afcfg.yaml`: `aanfList` replaces `aanfUri`. `af/config/afcfg-capif.yaml`: `capif` is a list. The AF refuses the old forms.
- The CA of K.2 has a P-384 key, and its certificates follow the profiles of TS 33.310 cl. 6.1. `uaclient` refuses a certificate without a CRL distribution point.
- When an API invoker leaves the CCF, its access tokens stop working at once, not when they expire.
- `free5gc/scripts/build-aanf.sh` and `build-ccf.sh` prepare `openapi` again when it is older than V4.

## V3 — 2026-11-12

Tested on free5GC v4.2.3 and UERANSIM v3.2.6 (commit `85a0fbf`): `af/scripts/e2e.sh` with 333 checks, none failed, none skipped, with OpenSSL 4.1 and libcoap as the independent clients. Not yet followed on a clean install. Upgrading from V2: [docs/install.md of V3](https://github.com/florianoneto07/akma-free5gc/blob/v3.0.0/docs/install.md#14-upgrading-from-v2).

### Added

- **Mutual TLS on the SBI** ([docs/sbi-tls.md](docs/sbi-tls.md); TS 33.501 cl. 13.1; TS 33.310):
  - a test PKI of the operator (`free5gc/scripts/make-sba-certs.sh`, `free5gc/config/sba-entities.conf`): a CA, one certificate per NF in the profile of TS 33.310 table 6.1.3c.3-1, with the NF instance ID, the FQDN and the NF type, the certificate that signs the access tokens of the NRF (table 6.1.3c.3-2), test certificates and a check of every profile;
  - a CRL service (`free5gc/crl/`, `run.sh -crl`); the CRL is checked at both ends of every connection, and a connection without a valid CRL is refused;
  - `openapi/0005`: the package `sbitls`, with the TLS profile of TS 33.210 cl. 6.2, the CA and the CRL; the SBI client checks the server and presents the certificate of the NF (F21), and builds the URIs by name (F24);
  - `util/0001`: no TLS secrets written to a key log (F22);
  - one `*-sbi-tls` patch per NF, with `sbi.fqdn` and `sbi.tls.ca`, and the configuration over `https` by name (`config/0004`);
  - the AAnF, `seed` and the AF as TLS clients and servers.
- **Identity in the access tokens and in the policies:**
  - `nrf/0005` and `openapi/0006`: tokens in `ES256` with `kid`, `x5t#S256` and `iss` (F23, F26); the NRF checks each request against the certificate of the TLS session (F25); scopes per operation and NF type with `allowedOperationsPerNfType` (F4); every producer checks `iss`, `aud`, `sub`, `exp` and the scope, with the answers of TS 29.500 cl. 6.7.3 (F5, F12);
  - the AAnF knows the AF and the NEF by the NF instance ID of their certificates, without source addresses, and checks the scopes of each operation of Naanf_AKMA;
  - `nrf/0006`: the scope is checked on the registered profiles of the target type, or on the profile of the requested instance (F27), and `Nnrf_AccessToken_RetrieveKey` (F28, with `openapi/0008`).
- **CAPIF** ([docs/capif.md](docs/capif.md); TS 29.522 cl. 7; TS 29.222; TS 33.122):
  - the CCF (`free5gc/ccf/`): onboarding and offboarding of API invokers, publication and discovery of APIs, security method `OAUTH`, access tokens in `ES256`, information on the invokers for the NEF, the CRL of its CA;
  - `openapi/0004` and `0007`: the CAPIF models and clients;
  - `nef/0002` and `nef/0005`: the NEF as API publishing and exposing function, `check-authentication`, the token of the CCF bound to the client certificate of the AF, `allowNrfTokens: false`;
  - the AF outside the operator network as API invoker (`af/config/afcfg-capif.yaml`);
  - `run.sh -ccf`; `free5gc/scripts/build-ccf.sh` and `make-capif-certs.sh`.
- **AAnF:** the heart-beat to the NRF (`heartBeatTimer`, TS 29.510 cl. 5.2.2.3.2; F29); `Server` and `3gpp-Sbi-NF-Peer-Info` in its answers, and an `SBI` log line with the `User-Agent` of each request (TS 29.500; F31).
- **AUSF and NEF** (`ausf/0004`, `nef/0006`): any AAnF for the default Routing Indicator (TS 33.535 cl. 6.7); the result of the search reused during its validity period (TS 29.510 cl. 5.3.2.2.1); `User-Agent` and `3gpp-Sbi-NF-Peer-Info` towards the AAnF. The NEF asks the AAnF with `Naanf_AKMA_ApplicationKey_Get`, also for an anonymous AF (TS 33.535 cl. 6.3 step 3).
- **FQDN required with `https`** in every NF, the AAnF and the internal server of the CCF (TS 29.510 table 6.1.6.2.2-1 NOTE 1): one `*-fqdn-required` patch per NF and `config/0007`.
- **End-to-end script:** 333 checks instead of 161: every port of the SBI with Python clients (`af/scripts/negative/sbi_tls.py`, `sbi_token.py`), the profiles of the certificates, the CRL, the identity in the tokens and in the policies, CAPIF with a second invoker in Python (`af/scripts/negative/capif_api.py`), `retrieve-key`, the heart-beat and the headers of TS 29.500.
- **Recommendations:** [docs/free5gc-fixes.md](docs/free5gc-fixes.md) grows from F1–F20 to F1–F31, and [docs/3gpp-recommendations.md](docs/3gpp-recommendations.md) from A–Z to A–AP.

### Changed

- Every example configuration runs the SBI over `https`, by name; the names resolve through `/etc/hosts`.
- `akma.authorizedAfs` and `akma.authorizedNefs` of the AAnF name the NF instance IDs of the certificates (`nfInstanceIds`) in place of source addresses.
- `af/config/afcfg-external.yaml` and the SSH tunnel to the NRF are gone: the AF outside the operator network gets its token from the CCF.
- `free5gc/scripts/deploy.sh` also installs the CRL service.

## V2 — 2026-10-29

Tested on free5GC v4.2.3 and UERANSIM v3.2.6 (commit `85a0fbf`): `af/scripts/e2e.sh` with 161 checks, none failed, also on a clean install that followed only [docs/install.md](https://github.com/florianoneto07/akma-free5gc/blob/v2.0.0/docs/install.md). Upgrading from V1: [docs/install.md of V2](https://github.com/florianoneto07/akma-free5gc/blob/v2.0.0/docs/install.md#12-upgrading-from-v1).

### Added

- **Ua\* profiles of the specifications**, in the test AF and the Ua\* client ([docs/ua-profiles.md](docs/ua-profiles.md)):
  - HTTP Digest inside TLS 1.3 and 1.2 (TS 24.109 K.2), the AF authenticated by its certificate;
  - TLS 1.3 and TLS 1.2 with K_AF as pre-shared key (K.3), through a cgo binding to wolfSSL (`af/wolftls`, GPL-3.0), with session resumption;
  - DTLS 1.3 and 1.2 with K_AF (TS 33.535 Annex C), with CoAP inside (`af/coap`);
  - OSCORE (TS 33.535 Annex D): `POST /akma` in CBOR and CoAP protected with a context from K_AF, with the renewal of RFC 8613 Appendix B.2 (`af/oscore`, `af/cbor`, `af/akmaoscore`);
  - one AF_ID per profile and cipher suite (TS 33.220 H.3) in the policies of the AAnF, the NEF and the UE.
- **Key service of the ME** (UERANSIM patch `0005`): each application gets only the K_AF of its own AF_IDs (TS 33.535 cl. 4.4.3); `akma-kaf` of `nr-cli` is off by default.
- **Refresh of K_AKMA by the AAnF** (TS 33.535 cl. 6.4.4; TS 33.501 cl. 6.1.5):
  - AAnF: `akma.kakmaRefresh`, off by default; `Nudm_UECM_AuthTrigger` to the UDM it discovers at the NRF;
  - `openapi/0003`: the models and clients of the primary authentication triggered by the home network;
  - `udm/0002`: `trigger-auth` (POST) and the notification to the AMF;
  - `amf/0001` (new): the re-authentication of a registered UE, followed by the NAS SMC;
  - `seed trigger-auth`.
- **End-to-end script:** 161 checks instead of 83: every Ua\* profile from the UE, OpenSSL 4.1 as an independent DTLS 1.3 client and libcoap as an independent OSCORE client (both optional), the expiry of K_AF in TLS sessions, the key service of the ME, the refresh of K_AKMA.
- **Recommendations:** [docs/3gpp-recommendations.md](docs/3gpp-recommendations.md) (new) and [docs/ueransim-recommendations.md](docs/ueransim-recommendations.md) (new); [docs/free5gc-fixes.md](docs/free5gc-fixes.md) grows from F1–F15 to F1–F20, with a table by free5GC repository. All checked again on 28 October 2026 in the latest versions: 3GPP Release 19 and 20, free5GC v4.3.0, UERANSIM v3.3.0.

### Changed

- The simplified Ua\* of V1 (HTTP Digest without TLS) is now the test profile `digest-http`, off by default.
- `af/scripts/build-af.sh` builds with wolfSSL when `af/scripts/build-wolfssl.sh` has run; `af/scripts/make-test-ca.sh` makes the certificate of K.2.
- `free5gc/scripts/build-aanf.sh` prepares `openapi` again when a patch is missing.

## V1 — 2026-10-20

First public version, tested on free5GC v4.2.3 and UERANSIM v3.2.6 (commit `85a0fbf`): `af/scripts/e2e.sh` with 83 checks, none failed, also on a clean install that followed only [docs/install.md](https://github.com/florianoneto07/akma-free5gc/blob/v1.0.0/docs/install.md).

- The AAnF (Naanf_AKMA, TS 29.535) and the `seed` test tool.
- Patches for free5GC: NRF (`aanfInfoList`, discovery of the AAnF by Routing Indicator, `aud` of the access token), UDM (AKMA indication and Routing Indicator), AUSF (K_AKMA, A-KID and registration at the AAnF), NEF (`3gpp-akma`), `openapi` (Naanf_AKMA), configuration, `run.sh` and the test bench.
- Patches for UERANSIM: K_AKMA, A-KID and K_AF in the ME; `nr-akma-selftest`.
- A test AF and a Ua\* client with a simplified Ua\* (HTTP Digest keyed with K_AF), directly and through the NEF; anonymous user access; AKMA context removal.
- The KDF in Go (`shared/akma`) and in Python (`reference/kdf`), with test vectors.
- [docs/free5gc-fixes.md](docs/free5gc-fixes.md) with F1 to F15.
