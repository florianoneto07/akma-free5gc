# CAPIF: the CCF, the NEF and the AF

TS 29.522 cl. 7.2 and TS 33.122 cl. 6.5.2.3: with CAPIF, the AF outside the operator network gets the access token of the NEF API from the CAPIF Core Function (CCF). free5GC has no CCF and its `openapi` has no CAPIF model. This repository adds:

- the CCF, a new NF in `free5gc/ccf/`, with the layout of the free5GC NFs;
- the CAPIF models and clients, in `openapi/0004`, `0007` and `0011`;
- the NEF as API publishing function (APF) and API exposing function (AEF) of `3gpp-akma`, in `nef/0002`, `0005`, `0008` and `0010` to `0012`;
- the AF as API invoker.

Only the path of AKMA is there: onboarding, publication, discovery and tokens, the events, the revocation of an invoker, and the logs of its requests. Installation: [install.md](install.md), part 12.

## 1. Interfaces

```
              AF host                                        free5GC host
  AF ──(CAPIF-1e) HTTPS ─────────────────────────────▶ CCF 192.168.16.130:8020
  AF :8090 ◀──(revocation) HTTPS, mutual TLS ───────── CCF
  AF ──(CAPIF-2e) HTTPS, mutual TLS ─────────────────▶ NEF nef.5gc…:8000
                                                      NEF ──(CAPIF-3/4) HTTPS, mutual TLS ──▶ CCF ccf.5gc…:8020 (127.0.0.1)
                                                      NEF ◀──(events, revocation) HTTPS, mutual TLS ── CCF
  API management function ──(CAPIF-5) HTTPS, mutual TLS ──▶ CCF ccf.5gc…:8021 (192.168.16.130)
```

| Path | Address | Security |
|---|---|---|
| AF → CCF (CAPIF-1e) | `https://192.168.16.130:8020` | TLS 1.3 and 1.2; server only at onboarding (TS 33.122 cl. 6.1 step 2), mutual afterwards, with the certificate the CCF issued |
| NEF → CCF (CAPIF-3/4) | `https://ccf.5gc.mnc093.mcc208.3gppnetwork.org:8020`, on 127.0.0.1 | mutual TLS with the CA of the operator; the CCF knows the NEF by the NF instance ID of its certificate |
| AF → NEF (CAPIF-2e) | `https://nef.5gc.mnc093.mcc208.3gppnetwork.org:8000`, discovered at the CCF | mutual TLS: the AF presents the certificate of the CCF and checks the one of the NEF against the CA of the operator; the token and the certificate have to be of the same invoker |
| API management function → CCF (CAPIF-5) | `https://ccf.5gc.mnc093.mcc208.3gppnetwork.org:8021`, on 192.168.16.130 | mutual TLS with the CA of the operator; the CCF knows the function by the NF instance ID of its certificate |
| CCF → NEF (events and revocation) | `https://nef.5gc.mnc093.mcc208.3gppnetwork.org:8000` | mutual TLS; the NEF accepts only the name of the CCF, in a certificate of the operator |
| CCF → AF (revocation) | the `notificationDestination` of the AF, `https://192.168.16.129:8090/capif/notify` | mutual TLS, both with certificates of the CA of the CCF; the AF accepts only the one of the host of its `ccfUri` |

The two servers of the CCF on port 8020 listen on different addresses. The external one only serves the APIs of the invoker; the internal one only those of the provider; CAPIF-5, the events, the auditing and the revocation asked by the operator. An API asked on the wrong server gets 404.

## 2. Keys and certificates

`free5gc/scripts/make-capif-certs.sh <directory> <address>` makes them in the `cert/` folder of free5GC, with OpenSSL. Test only: the private keys are not encrypted.

| Files | What | Used by |
|---|---|---|
| `ccf-ca.pem`, `ccf-ca.key` | CA of the CCF, ECDSA P-384, SHA-384; the CA profile of TS 33.310 cl. 6.1.4a | the CCF signs its server certificate and the certificates of the invokers with it (TS 33.122 cl. 6.1 step 4); the AF gets it in the onboarding information |
| `ccf.pem`, `ccf.key` | certificate of CAPIF-1e, ECDSA P-256, with the address in `subjectAltName`, the CRL distribution point and the OCSP responder; profile of TS 33.310 cl. 6.1.3a | the server of CAPIF-1e and the client of the notifications to the invokers |
| `ccf-ocsp.pem`, `ccf-ocsp.key` | the OCSP responder that the CA delegates (RFC 6960 cl. 4.2.2.2), ECDSA P-384 | the revocation service |
| `ccf-token.key`, `ccf-token.pem`, `ccf-token.pub.pem` | ECDSA P-256 for the `ES256` of the tokens, and its certificate, with `id-kp-oauthAccessTokenSigning` (TS 33.310 table 6.1.3c.3-2) | the CCF signs; the NEF checks with the certificate |
| `ccf-credential.key` | ECDSA P-256 for the `ES256` of the onboarding credentials | the CCF only |

The internal server and CAPIF-5 use `cert/sba/ccf-internal.pem`, and the API management function `cert/sba/capif-mgmt.pem`, both from the CA of the operator ([sbi-tls.md](sbi-tls.md)). The revocation service serves the CRL and the OCSP responses of the CA of the CCF too.

The AF makes its own key pair (ECDSA P-256) and sends only the public key. The CCF accepts ECDSA P-256 or P-384, or RSA of 2048 to 4096 bits with a public exponent of at least 65537 (TS 33.310 cl. 6.1.1). The certificate it issues has `O=<O of the CA>, CN=<API invoker ID>`, `keyUsage` `digitalSignature`, `extendedKeyUsage` `clientAuth` and `serverAuth`, the host of its `notificationDestination` in `subjectAltName`, since the invoker serves the notifications of the CCF with it, the CRL distribution point that TS 33.310 cl. 6.1.3a requires, by LDAPv3 and HTTP, the OCSP responder, and a configurable validity, one year by default. TS 29.222 gives no format to `apiInvokerPublicKey` and `apiInvokerCertificate`: they go in PEM.

## 3. Configuration of the CCF

`free5gc/config/ccfcfg.yaml`, installed in the `config/` folder of free5GC:

| Field | Content |
|---|---|
| `ccfName` | issuer of the onboarding credentials |
| `capif1e` | `bindingIPv4`, `port`, `certificate`, `key`: the server of the invokers. The address also builds the `Location` headers, so it cannot be `0.0.0.0` |
| `internal` | `bindingIPv4`, `port`, `fqdn`, `certificate`, `key`, `ca`: the server of the provider. With TLS, `fqdn` is required |
| `capif5` | `bindingIPv4`, `port`: the server of the API management function, with the name and the certificate of `internal` |
| `ca` | `certificate`, `key`, `invokerCertLifetime`; `crlLdapUri`, `crlUri` and `ocspUri`, which go in the certificates of the invokers; `crlFile`, which the CCF signs and the revocation service serves |
| `token` | `key`; `certificate`, whose `x5t#S256` goes in the tokens; `lifetime` (10 minutes in the example) |
| `credentialKey` | the key of the onboarding credentials |
| `providers` | the API provider domain functions, fixed by configuration: `name`, `nfInstanceId` (the one of the client certificate of the NEF), `apfId`, `aefIds`, and `apiManagement`, with the `id` of its API management function on CAPIF-5 and the `nfInstanceId` of its certificate |
| `notifications` | `timeout` of each attempt and `retries` |
| `logs` | `retention` and `maxEntries` of the invocation logs |
| `invokerProfiles` | the AFs that may onboard: `name`, `apis`, and `afIds`, the AF_IDs the NEF accepts from invokers of the profile |

The CCF does not register at the NRF.

## 4. Operations of the CCF

| Operation | Method and path | Server |
|---|---|---|
| `Onboard_API_Invoker` | `POST /api-invoker-management/v1/onboardedInvokers`, with `Authorization: Bearer <onboarding credential>` | CAPIF-1e, server-only TLS |
| `Offboard_API_Invoker` | `DELETE /api-invoker-management/v1/onboardedInvokers/{onboardingId}` | CAPIF-1e, mutual TLS |
| `Discover_Service_API` | `GET /service-apis/v1/allServiceAPIs?api-invoker-id=<id>` | CAPIF-1e, mutual TLS |
| `Obtain_Security_Method` | `PUT /capif-security/v1/trustedInvokers/{apiInvokerId}` | CAPIF-1e, mutual TLS |
| `Obtain_Authorization` | `POST /capif-security/v1/securities/{securityId}/token`, `application/x-www-form-urlencoded` | CAPIF-1e, mutual TLS |
| `Publish_Service_API`, `Get_Service_API`, `Unpublish_Service_API` | `POST`, `GET`, `DELETE /published-apis/v1/{apfId}/service-apis[/{serviceApiId}]` | internal, mutual TLS |
| `Obtain_API_Invoker_Info` | `GET /capif-security/v1/trustedInvokers/{apiInvokerId}?authenticationInfo=true&authorizationInfo=true` | internal, mutual TLS |
| `Revoke_Authorization` | `POST /capif-security/v1/trustedInvokers/{apiInvokerId}/delete`, or `DELETE` of the resource | internal, mutual TLS |
| `Subscribe_Event`, `Update_Event_Subscription`, `Unsubscribe_Event` | `POST`, `PUT` and `PATCH`, `DELETE /capif-events/v1/{subscriberId}/subscriptions[/{subscriptionId}]` | the three, mutual TLS |
| `Log_API_Invocation` | `POST /api-invocation-logs/v1/{aefId}/logs` | internal, mutual TLS |
| `Query_API_Invocation_Log` | `GET /logs/v1/apiInvocationLogs` | CAPIF-5, mutual TLS |
| revocation by the operator, an operation of this repository | `POST /ccf-oam/v1/revocations`, sent by `ccf revoke` | CAPIF-5, mutual TLS |

**Onboarding** (TS 29.222 cl. 5.5.2.2.2; TS 33.122 cl. 6.1). The credential is a JWT in `ES256`, with `kid`, issued by `ccf credential --profile <name> --validity <duration>`. The CCF checks the signature, `iss`, `aud` (`api-invoker-management`), `exp` and that `sub` is a profile of its configuration. Each onboarding creates a new invoker, with an API invoker ID (UUID v4), a client certificate and an `onboardingSecret` of 32 random octets. The answer is `201` with `Location`, the certificate, the secret and the published APIs of the profile.

**Offboarding** (TS 33.122 cl. 6.8). The CCF deletes the invoker, revokes its certificate in the CRL of its CA, answers `204`, ends the TLS session and notifies the subscribers of `API_INVOKER_OFFBOARDED`. The NEF is one of them, and refuses its tokens from then on (section 5).

**Discovery.** The published APIs of the profile of the invoker that pass the filters; filters of features the CCF does not support give `400`.

**Security method.** The CCF picks, for each AEF, the first method of the preference of the invoker that the AEF published and that the policy accepts: `OAUTH` only.

**Token** (TS 29.222 cl. 5.6.2.3.2; TS 33.122 Annex C). `grant_type=client_credentials`, `client_id` and `client_secret` (the `onboardingSecret`), or `Authorization: Basic`, and `scope` in the form `3gpp#<aefId>:<apiName>`. The answer has `Cache-Control: no-store` and `AccessTokenRsp`. The token is a JWS in `ES256` with `kid` and `x5t#S256` (TS 33.210 cl. 6.3.3), with the claims `iss` and `client_id`, both with the API invoker ID, `scope` and `exp`, an instant. Errors go in `AccessTokenErr`: `invalid_client`, `unsupported_grant_type`, `invalid_request`, `unauthorized_client`, `invalid_scope`.

**Invoker information.** For the AEF that asks, the security context of the invoker, with `authenticationInfo`, the CA of the CCF in PEM, and `authorizationInfo`, the JSON text `{"akmaAfIds":[...]}` with the AF_IDs of the profile.

**Events** (TS 29.222 cl. 5.4 and 8.3). The `{subscriberId}` is the API invoker ID on CAPIF-1e, an `aefId` on the internal server and the `id` of the API management function on CAPIF-5, checked against the client certificate; each one only sees what is its own.

| Event | AEF | API management function | Invoker |
|---|---|---|---|
| `SERVICE_API_AVAILABLE`, `SERVICE_API_UNAVAILABLE` | yes | yes | the APIs of its profile |
| `API_INVOKER_ONBOARDED`, `API_INVOKER_OFFBOARDED`, `API_INVOKER_AUTHORIZATION_REVOKED` | yes | yes | `403` |
| `SERVICE_API_INVOCATION_SUCCESS`, `SERVICE_API_INVOCATION_FAILURE` | yes | yes | `403` |

Any other event gets `400`. With the feature `Enhanced_event_report`, the notification says which invokers, APIs or invocations it is about, and the subscription may have `eventFilters` and `eventReq`: `ONE_TIME`, `PERIODIC` with `repPeriod`, `maxReportNbr`, `monDur` and `immRep`. Each subscription has its own queue, in order; a notification has three attempts and is then dropped, with a warning.

**Revocation of the authorization** (TS 23.222 cl. 8.23). Two ways:

- **the AEF asks for it**, with the APIs and a `cause`. The CCF answers `204`;
- **the operator asks for it**, as the API management function: `ccf revoke -c <ccfcfg.yaml> --cert <certificate> --key <key> --invoker <API invoker ID> [--api <name>]`, all the APIs of the invoker without `--api`. The CCF sends `Revoke_Authorization` to each AEF (TS 29.222 cl. 6.2.2.3) and answers with the status of each one.

In both, the CCF keeps the APIs as revoked for that invoker until it offboards, takes the AEF out of its security context, notifies the invoker with a `SecurityNotification` at its `notificationDestination`, and emits `API_INVOKER_AUTHORIZATION_REVOKED`. From then on, the invoker gets no security method for that AEF, and `400 invalid_scope` for a token.

**Invocation logs** (TS 23.222 cl. 8.19; TS 29.222 cl. 5.8). Only the provider of the AEF may write them. The CCF keeps each entry for `logs.retention`, 24 hours in the example, up to `logs.maxEntries`, 10,000, also after the invoker leaves, and emits the event of its result: `SUCCESS` for a 2xx, `FAILURE` for the others.

**Auditing** (TS 23.222 cl. 8.22; TS 29.222 cl. 5.9). The API management function reads the logs of the AEFs of its provider. Filters: `aef-id`, `api-invoker-id`, `time-range-start`, `time-range-end`, `api-id`, `api-name`, `api-version`, `protocol`, `operation`, `result`, `resource-name`, `src-interface` and `dest-interface`. With `supported-features=1` (`EnQueryInvokeLog`), the answer is an `InvocationLogs`, with one `InvocationLog` per pair of AEF and invoker. Without it, one pair comes as an `InvocationLog`, and more than one gets `400`. No entry gets `404`. An example is in [install.md](install.md#125-invocation-logs).

All other errors carry `ProblemDetails` in `application/problem+json`. CAPIF-1e negotiates HTTP/1.1 or HTTP/2 with ALPN. The CCF supports two optional features, `Enhanced_event_report` and `EnQueryInvokeLog`; in the other APIs `supportedFeatures` is `"0"`.

**State.** The invokers, the security contexts, the published APIs, the subscriptions and the invocation logs live in memory. After a restart, the NEF publishes and subscribes again, and the AF onboards again. The CRL is a file, and the revocations of certificates survive a restart.

## 5. The NEF

The `capif` section of `nefcfg.yaml` ([nef-akma-api.md](nef-akma-api.md), section 7) turns CAPIF on:

- **publication.** At start, the NEF publishes `3gpp-akma` (`v1`, custom operation `retrieve`, `POST`, `OAUTH`) with its `fqdn` and port. Without the CCF it tries again every 5 s. On shutdown, it unpublishes;
- **events.** After each publication, it subscribes to `API_INVOKER_OFFBOARDED` and `API_INVOKER_AUTHORIZATION_REVOKED`, and the CCF notifies it at `/capif-notify/v1/events`. For each invoker named there, before it answers `204`, the NEF deletes its data, refuses its tokens with `401 invalid_token`, saying why in `error_description`, and closes its TLS connections (TS 33.122 cl. 6.8 steps 8 to 10). It remembers the invoker for `goneInvokerRetention`, one hour in the example, more than the life of a token;
- **usage limit.** `usageLimit` counts the K_AF requests of each invoker with an accepted token. The one that goes over the limit makes the NEF ask the CCF for the revocation, with the cause `OVERLIMIT_USAGE`, and gets `401 invalid_token`. If the CCF does not answer `204`, nothing is revoked, and the request gets `429` with `Retry-After`;
- **`revoke-authorization`** (AEF_Security_API): `POST /aef-security/v1/revoke-authorization`, only from the CCF, with the same effect;
- **invocation logs.** With `invocationLogs`, each K_AF request with an accepted token goes to the CCF as an `InvocationLog`, in the background: the AF_ID, the A-KID, `anonInd`, the result, the time, the latency and the two ends of the connection, never the K_AF or the GPSI. With the CCF down, the logs are lost, and a warning counts them;
- **`check-authentication`** (AEF_Security_API, TS 29.222 cl. 10): `POST /aef-security/v1/check-authentication`. The CN of the client certificate has to be the `apiInvokerId` of the body, and the certificate has to come from the CA of `authenticationInfo` (TS 33.122 cl. 6.5.2.3 step 5);
- **the token of the CCF** on `retrieve`: [nef-akma-api.md](nef-akma-api.md), section 4.

## 6. The AF as API invoker

The `capif` section of `af/config/afcfg-capif.yaml` is a list, with one entry for each home network. The AF finds the home network in the realm of the A-KID (TS 33.535 cl. 6.3 step 1) and takes the entry with that `domain`; without one, it refuses the A-KID. At start, for each entry, the AF:

1. without its state file, makes a key pair and onboards; the state goes to the file of `state`, with mode `0600`;
2. discovers `3gpp-akma` `v1` and builds the `apiRoot` of the first profile with `OAUTH`, with the scheme of `apiScheme` (TS 29.222 has no scheme in `InterfaceDescription`);
3. obtains the security method `OAUTH` for that AEF;
4. calls `check-authentication` at the NEF;
5. serves the notifications of the CCF at `notificationListen`, with the certificate of the invoker. Its `notificationDestination` is the URI it gives the CCF;
6. at the first K_AF request, gets the token, keeps it in memory only and renews it 30 s before it expires (TS 33.122 C.4.1 and C.5).

When the CCF no longer knows the invoker, the AF deletes its state and onboards again, once. With `offboardOnExit: true`, it offboards on shutdown.

When the CCF notifies a revocation, the AF discards the token and asks for no more K_AF through that entry: the UE gets `503 AANF_UNAVAILABLE`. To onboard again is up to the operator ([install.md](install.md#124-revoke-an-api-invoker)).

## 7. Logs

No log shows a token, a credential, a secret or a private key.

| Where | Messages |
|---|---|
| CCF | `API invoker <id> onboarded, profile <profile>`; `API invoker <id> offboarded`; `<apiName> published by <apfId> as <apiId>, AEF <aefId>`; `security method OAUTH for API invoker <id> at AEF <aefId>`; `access token for API invoker <id>, scope <scope>, expires in <n> s`; `CRL <file> signed: <n> revoked`; `Event subscription <id> of <subscriberId> created: <events>, features <n>`; `<event> notified to <subscriberId> (subscription <id>): <status>`; `Authorization of API invoker <id> revoked for <apiIds> at the request of AEF <aefId>, cause <cause>`, or `… by OAM: AEF <aefId> answered <status>`; `API invoker <id> notified of the revocation: <status>`; `Invocation log <logId> of AEF <aefId>, API invoker <id>: <n> entries`; `API invocation logs queried by <id>: <n> entries of <m> API invokers`; a warning for each refusal, with the reason |
| NEF | `3gpp-akma published at the CCF as <apiId>`; `check-authentication of API invoker <id>: <n> AF_IDs from the CCF`; `Access token of API invoker <id> accepted for AF_ID <afId>`; `Subscribed at the CCF to API_INVOKER_OFFBOARDED, API_INVOKER_AUTHORIZATION_REVOKED as <id>`; `API invoker <id> offboarded (CCF event): data deleted, <n> TLS connections closed`; `Authorization of API invoker <id> revoked by the CCF for <apiIds> (<cause>): <n> TLS connections closed`; in a warning, `API invoker <id> over the usage limit (<n> requests in <period>): revocation at the CCF <status>` |
| AF | `Onboarded at the CCF as API invoker <id>`; `3gpp-akma discovered at <apiRoot>, AEF <aefId>`; `Security method OAUTH at AEF <aefId>`; `The NEF has the authentication data of API invoker <id>`; `CCF notifications served at <address>`; `Access token obtained, expires in <n> s`; in a warning, `Authorization of API invoker <id> revoked by the CCF for <apiIds> (<cause>): access token discarded` |

## 8. Limitations

- Partial CAPIF: no access control policy, topology hiding, routing, API provider registration through the API, open discovery, interconnection or charging; CAPIF-2e security methods 1 (TLS-PSK) and 2 (PKI) are not implemented.
- One CCF, one API provider (the NEF), one AEF.
- State in memory (section 4).
- The AF_IDs of an external AF are in three configurations: the profile of the CCF, the policy of the NEF and the list of the AAnF.
- The AF remembers a revocation in memory only. When it restarts with the same state, it stops at the security method, which the CCF no longer gives.

Where the specifications contradict each other or leave a choice open, the choice of this repository is in [3gpp-recommendations.md](3gpp-recommendations.md), items AA to AJ, AX to AZ and BA.
