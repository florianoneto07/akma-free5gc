# Installation guide

What to do **after installing free5GC** with the official guide to use AKMA (3GPP TS 33.535). Each part builds on the previous one, and each ends with a check.

| Part | Content |
|---|---|
| 1 | Requirements and addresses |
| 2 | Check the key derivations |
| 3 | Install the AAnF |
| 4 | Enable AKMA in the UDM and the AUSF; provision a subscriber |
| 5 | AKMA in the logs of free5GC and UERANSIM |
| 6 | Run the test AF |
| 7 | Prepare the UE for Ua\* |
| 8 | End-to-end run |
| 9 | AF outside the operator network, anonymous access, context removal, GPSI |
| 10 | UERANSIM on another host |
| 11 | Refresh K_AKMA: the AAnF asks for a new authentication |
| 12 | CAPIF: the external AF gets its token from the CCF; revocation and invocation logs |
| 13 | Mutual TLS on the SBI, and the revocation service |
| 14 | Upgrading from V3 |
| 15 | Undo |

**Order of a new installation.** The configurations of this repository run the SBI over mutual TLS, by name. On a new installation, do:

1. parts 1 and 2;
2. sections 13.1 to 13.5: the names, the certificates, the patches of every NF, the revocation service and the certificates of the AF host;
3. parts 3 to 7;
4. sections 9.1, 11.1 and 12.1 to 12.3;
5. part 8, the end-to-end run, which needs everything above.

The commands of parts 3, 4, 5, 9 and 11 that apply patches find them already applied after section 13.3: the script says `patches already applied` and rebuilds. Every URI in the commands is a name of section 13.6. On hosts that run V3, follow part 14 instead.

---

## 1. Requirements

| Item | Version |
|---|---|
| free5GC | v4.2.3, installed with the official guide, `TestRegistration` passing |
| MongoDB | the one of the guide, with `mongosh` (parts 3 and 4) |
| Go | 1.26.2, the version of free5GC v4.2.3 |
| OpenSSL | the command line tool, 1.1.1 or newer, on the free5GC host (certificates of part 13) and on the AF host |
| Python | 3.10 or newer on the AF host (oracle and negative tests); 3.6 or newer on the free5GC host (part 8) |
| OpenLDAP clients | the package `ldap-utils`, on the AF host (section 13.7 and part 8) |
| tcpdump, curl | on the free5GC host (section 12.5 and part 8) |
| UERANSIM | v3.2.6, commit `85a0fbf` of the free5GC guide |
| Clocks | both hosts synchronized with NTP: access tokens and certificates are checked without tolerance |

The reference setup has two hosts: free5GC, the AAnF, the CCF and UERANSIM on one, and the AF and this repository on the other. One host is enough for parts 1 and 2. Part 10 moves UERANSIM to a third host, as in the free5GC guide.

If Go is missing, install it in your home directory, without root:

```bash
mkdir -p ~/sdk/go1.26.2 && curl -fsSL https://go.dev/dl/go1.26.2.linux-amd64.tar.gz | tar -xz -C ~/sdk/go1.26.2 --strip-components=1
```

```bash
export PATH=$HOME/sdk/go1.26.2/bin:$PATH
```

Check the SHA-256 of the archive against the one published at https://go.dev/dl/ before you use it.

### 1.1 Before part 3

**Clone the repository on both hosts.**

- On the AF host, clone it anywhere. Commands without `~/` run from its root.
- On the free5GC host, clone it as `~/akma-free5gc`, next to `~/free5gc`. The scripts run from there, and the patched `go.mod` files point to that folder by relative path.

```bash
git clone https://github.com/florianoneto07/akma-free5gc.git ~/akma-free5gc
```

**SSH with a key** from the AF host to the free5GC host. `deploy.sh` (section 3.4) and `e2e.sh` (part 8) do not ask for an SSH password.

**UERANSIM on the free5GC host.** The free5GC guide installs UERANSIM on a separate host and points the gNB to the AMF. On a single host there is one change: `amfConfigs` in `config/free5gc-gnb.yaml` goes from `127.0.0.1` to `127.0.0.18`, the `ngapIpList` of the AMF. Leave the rest as it is.

**The subscriber.** Use the default subscriber of the web console, `imsi-208930000000001`, with the operator code type **OPc**, which comes selected. The guide says to switch to "OP", but `free5gc-ue.yaml` of UERANSIM has `opType: 'OPC'`, and the guide's own note applies: the parameters have to match those of the UE. Create the subscriber before section 13.3 (see section 13.8).

**Ubuntu 18.04.** The guide expects Ubuntu 20.04 or newer. On 18.04, with kernel 5.4, four things change:

- MongoDB 5.0 from the `bionic` repository, since the 8.2 of the guide has no package for 18.04;
- Node.js 22 built for glibc 2.17, from unofficial-builds.nodejs.org, since the official build needs glibc 2.28;
- the web console with the manual alternative of the guide, since `make webconsole` runs `sudo corepack enable`;
- gcc 9 and CMake 3.17 or newer for UERANSIM.

### 1.2 Addresses

The commands and the example configurations use the example topology:

| Host | Address |
|---|---|
| free5GC host | 192.168.16.130 |
| AF host | 192.168.16.129 |
| UERANSIM host (part 10) | 192.168.16.131 |

**Give both hosts a fixed address.** The certificates carry the one of the revocation service, on the free5GC host, and without that service every TLS connection is refused. If that address changes after the installation, change it in `/etc/hosts` on both hosts, in the places below and in the copies of the configurations in `~/free5gc/config/`. Then run the first and the third commands of section 13.2 again, which remake the certificates that carry it, and the copy of section 13.5.

The NFs, the AAnF and the AF reach each other by name (section 13.1), and the names resolve through `/etc/hosts`. With other addresses, change them in the commands and in these places:

| Where | Fields |
|---|---|
| `free5gc/config/sba-entities.conf` (section 13.1), before the certificates | both names of `crl`, and `ocsp`; the address of `nef` and of `aanf`, which the AF host reaches; the one of `capif-mgmt`, the AF host |
| `free5gc/config/crlcfg.yaml` (section 13.4) | `bindingIPv4` |
| `make-capif-certs.sh` (section 13.2) | its second argument, the address of the CCF for the AF host |
| `free5gc/config/ccfcfg.yaml` (section 12.1) | `capif1e.bindingIPv4`, `capif5.bindingIPv4`, `ca.crlLdapUri`, `ca.crlUri`, `ca.ocspUri` |
| `free5gc/config/aanfcfg.yaml` (section 3.2) | `sbi.registerIPv4`, `sbi.bindingIPv4` |
| `~/free5gc/config/nefcfg.yaml`, after the configuration patch (section 9.1) | `sbi.registerIPv4`, `sbi.bindingIPv4` |
| `~/free5gc/config/ausfcfg.yaml`, only for a fixed AAnF (section 4.2) | `akma.aanfUri`, which the configuration patch leaves commented out |
| `af/config/crlcfg.yaml` (section 6.2), before the certificate of the AF | `bindingIPv4` |
| `af/config/afcfg.yaml` (section 6.2) | `listen` of each profile |
| `af/config/afcfg-capif.yaml` (section 12.3) | `listen` of each profile; `ccfUri`, `notificationDestination` and `notificationListen` of `capif` |
| `uaclient` | `-connect`, default `192.168.16.129` with the port of the profile |
| `e2e.sh` | its argument, `user@host` of the free5GC host |

If you edit `nefcfg.yaml` after the configuration patch, `patch-nf.sh config status` says `patches not applied`, also in the first lines of `e2e.sh`, and `revert` only works with 192.168.16.130 back in the file. To avoid both, change the address in the patches before section 13.3, on the free5GC host:

```bash
sed -i 's/192\.168\.16\.130/<address>/' ~/akma-free5gc/free5gc/patches/config/*.patch
```

**The PLMN.** The names and the certificates carry the home network domain of MCC 208 and MNC 93, `5gc.mnc093.mcc208.3gppnetwork.org` (TS 23.003 cl. 28.2), the PLMN of the free5GC guide. Another PLMN changes `domain`, the `O=` of the first name of `crl` and every name in `sba-entities.conf`, the names in every configuration, and `domain` of `capif` in `afcfg-capif.yaml`.

---

## 2. Check the key derivations

AKMA derives three values from the K_AUSF that the 5G primary authentication leaves in the AUSF and in the UE (TS 33.535 Annex A):

- **K_AKMA**, the anchor key, kept by the AAnF;
- **A-TID**, part of the A-KID that the UE presents to the application;
- **K_AF**, the key that the application function (AF) gets from the AAnF.

All three use the KDF of TS 33.220 Annex B.2, the same one that free5GC already uses for K_SEAF.

### 2.1 Run the oracle

```bash
python3 reference/kdf/akma_kdf.py
```

It prints the `S` string and the result of each derivation for a worked example. K_AKMA must be `d6aa856e127fb8de3eb1a1d0cebf52a7df6b69b4a6c68c21c18c1c27d466dbba`.

### 2.2 Test the library against the vectors

```bash
cd shared/akma && go test ./...
```

```bash
cd shared/crosscheck && go test ./...
```

The first compares the Go library with the vectors of the oracle. The second compares it with the KDF of free5GC itself (`free5gc/util`). The vectors are not 3GPP vectors: TS 33.535 publishes none.

### 2.3 Two mistakes that give no error

1. **The SUPI goes into the KDF without the `imsi-` prefix.** free5GC carries `imsi-208930000000001`; the KDF uses `208930000000001` (TS 33.501 A.7.0). With the prefix, every key comes out wrong.
2. **The AF_ID of the KDF is not the `afId` of the API.** The API carries `af1.akma.example.FF00000001`; the KDF uses the FQDN followed by the five raw octets `FF 00 00 00 01` (TS 33.535 A.4).

Both are in `shared/akma/testdata/vectors.json`, under `counterexamples`, with the wrong result each one produces.

### 2.4 A mistake that only shows for some subscribers

The Routing Indicator is a string of 1 to 4 digits where every digit counts: `"0000"`, `"012"` and `"12"` are different values (TS 23.003 cl. 2.2B). Storing it as a number drops the leading zeros and breaks the A-KID of the subscribers whose RID starts with zero. The UERANSIM UE uses `"0000"`.

---

## 3. Install the AAnF

The AAnF (AKMA Anchor Function) keeps the anchor key K_AKMA of each subscriber and hands K_AF to each authorized application (TS 33.535 cl. 4.2.1). free5GC has no such NF. This part adds one, with the layout of the other NFs, **without changing any file of free5GC**: a binary in `bin/` and a configuration in `config/`. Details in [aanf.md](aanf.md).

In this part the AAnF does not get keys from the AUSF yet; that is part 4. It is tested with the `seed` tool, which plays the AUSF and the AF.

### 3.1 Prepare `openapi` and build

`free5gc/openapi` v1.2.4 has no data types for the Naanf_AKMA service. The patches of `free5gc/patches/openapi/` add them to a local copy of the module, without touching the Go module cache, together with the CAPIF clients, the TLS of the SBI, with OCSP and the CRLs, and the checks of the access tokens. The script below prepares that copy when it is missing or older than the patches, and builds the AAnF and `seed` as static binaries in `free5gc/build/bin/`:

```bash
free5gc/scripts/build-aanf.sh
```

Build also the revocation service of section 13.4, which `deploy.sh` installs with the AAnF:

```bash
free5gc/scripts/build-crl.sh
```

To check before installing:

```bash
cd free5gc/aanf && go test ./...
```

### 3.2 Configure

`deploy.sh` (section 3.4) installs `free5gc/config/aanfcfg.yaml` when the free5GC host has none, and never overwrites it afterwards. Edit the file before you deploy, or edit the installed copy, `~/free5gc/config/aanfcfg.yaml`, on the free5GC host. The fields:

- `nfInstanceId`: the one of the certificate of the AAnF, in `free5gc/config/sba-entities.conf`.
- `sbi.scheme`, `sbi.fqdn` and `sbi.tls`: `https`, the name of the AAnF and its certificate (part 13). With `https`, the AAnF does not start without `sbi.fqdn` (TS 29.510 table 6.1.6.2.2-1 NOTE 1).
- `sbi.registerIPv4` and `sbi.bindingIPv4`: an address of the free5GC host that the AF host can reach, the one of `aanf` in `sba-entities.conf`. Port 8010: the free5GC NFs use 8000, and the NEF uses it on the host address (part 9).
- `nrfUri` and `nrfCertPem`: the same as the other NFs (`https://nrf.5gc.mnc093.mcc208.3gppnetwork.org:8000`, `cert/sba/nrf-token.pem`).
- `plmnSupportList`: the PLMN of your network.
- `routingIndicators`: the RIDs of the subscribers, **quoted** (`"0000"`). With an empty list, the AAnF serves any RID.
- `heartBeatTimer`: the interval of the heart-beat that the AAnF proposes to the NRF, in seconds; the value of the NRF prevails (TS 29.510 cl. 5.2.2.3.2).
- `akma.authorizedAfs`: each AF that may ask for K_AF, with its AF_ID (`<FQDN>.<Ua* identifier in 10 hex digits>`) and the NF instance IDs of the client certificates of that AF. With `ueId: gpsi`, the AF gets a GPSI of the UE in place of the SUPI (section 9.5).
- `akma.authorizedNefs`: the NF instance ID of the NEF and the external AF_IDs accepted from it (part 9).

### 3.3 Fix the NRF

The NRF of free5GC v4.2.3 has three issues against TS 29.510 that affect the AAnF (fixes F1 to F3 in [free5gc-fixes.md](free5gc-fixes.md)):

- it drops the `aanfInfoList` of the profile;
- it refuses discovery of the `AANF` type;
- it issues tokens without `aud`.

The AAnF requires `aud` in the token. **Without this fix, key registration answers 401.** The patches of `free5gc/patches/nrf/` fix them, together with the TLS and the tokens of part 13. After section 13.3 they are applied; otherwise, on the free5GC host, with free5GC stopped and the repository at `~/akma-free5gc`:

```bash
~/akma-free5gc/free5gc/scripts/patch-nf.sh nrf apply
```

The script:

1. applies the patches of `free5gc/patches/nrf/` to `~/free5gc/NFs/nrf`, in order;
2. keeps the original binary as `bin/nrf.orig`;
3. rebuilds with `make nrf`.

`patch-nf.sh nrf revert` undoes it. After the fix, check that free5GC still works as before: `./run.sh -crl` and the UE registration of the installation test.

### 3.4 Install and start

Copy `free5gc/build/bin/aanf` to `~/free5gc/bin/aanf` and the configuration to `~/free5gc/config/aanfcfg.yaml`. From the AF host, `deploy.sh` does it over SSH, with the revocation service and `seed`, and leaves an installed configuration alone:

```bash
free5gc/scripts/deploy.sh user@192.168.16.130
```

`FREE5GC_HOST=user@192.168.16.130` works in place of the argument. If the deploy installed the configuration of the repository without the changes of section 3.2, make them now on the free5GC host. With free5GC running (at least the revocation service and the NRF), start the AAnF on the free5GC host:

```bash
~/akma-free5gc/free5gc/scripts/run-aanf.sh start
```

Or from the AF host:

```bash
ssh user@192.168.16.130 bash -s -- start < free5gc/scripts/run-aanf.sh
```

The log goes to `~/free5gc/log/aanf/aanf.log`. Look for `OAuth2 setting receive from NRF: true` and `Start SBI server (listen on …:8010)`. `run-aanf.sh stop` stops the AAnF, which deregisters from the NRF first.

### 3.5 Check registration and discovery at the NRF

```bash
mongosh --quiet free5gc --eval 'printjson(db.NfProfile.find({nfType: "AANF"}, {_id: 0}).toArray())'
```

The profile must have `nfType: 'AANF'`, the `fqdn` of the AAnF, the `naanf-akma` service (version `v1`) and `aanfInfoList` with the RIDs. To check discovery, run on the free5GC host the `seed` that `deploy.sh` left in `~/akma-tools/`, outside the `PATH`. It asks as an AUSF, with a certificate of that type, which the NRF checks:

```bash
~/akma-tools/seed discover --nrf https://nrf.5gc.mnc093.mcc208.3gppnetwork.org:8000 --cert ~/free5gc/cert/sba/seed-ausf.pem --routing-indicator 0000
```

The AAnF must be in the list. With a RID it does not serve, the answer is `null`. This is how the AUSF finds it in part 4 (TS 33.535 cl. 6.7). Every `heartBeatTimer` seconds, the AAnF log shows `Heart-beat sent to the NRF, next in 1m0s`.

### 3.6 Test the three operations

The values below are those of the `testbed-ue` vector (`shared/akma/testdata/vectors.json`). `seed` is a TLS client of the SBI. On the free5GC host it takes, from `~/free5gc/cert/sba` (section 13.2), the certificate of the role of each command: `seed-ausf` for `register` and `remove`, `af1` for `retrieve`, `seed-af` for the others. For a token, it registers at the NRF as a temporary NF, with the identity of its certificate, and deregisters on exit. `--aanf` is the URI of the AAnF, the `sbi.fqdn` of section 3.2 with port 8010.

On the free5GC host, in the role of the AUSF:

```bash
~/akma-tools/seed register --nrf https://nrf.5gc.mnc093.mcc208.3gppnetwork.org:8000 --aanf https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010 --supi imsi-208930000000001 --k-ausf 141ef548f86e3a2a1ad949331caa9e6bb12401afa321bde4f9f23b84870dd654 --rid 0000 --mcc 208 --mnc 93
```

The output must show the A-KID `rid0000.atidiz1FN8DkMGyxwtfTVYsKUsWnzOJdBOLlQEiQlK2gHNA=@5gc.mnc093.mcc208.3gppnetwork.org`.

On the AF host, in the role of the AF, with the `seed` of section 3.1 and the certificate of the AF of section 13.5:

```bash
free5gc/build/bin/seed retrieve --cert af/build/sba/af1.pem --aanf https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010 --af-id af1.akma.example.FF00000001 --akid 'rid0000.atidiz1FN8DkMGyxwtfTVYsKUsWnzOJdBOLlQEiQlK2gHNA=@5gc.mnc093.mcc208.3gppnetwork.org'
```

K_AF must be `00c16845c2e4e1256755b84bb06d94e2e659d8ba53c59e874fc149bffd5ea04b`, the one the oracle of part 2 computes. `expiry` must be one hour ahead, in UTC.

Answers that point to a configuration problem:

| Answer | Likely cause |
|---|---|
| `401` on `register` | no `--nrf`; the `nrfCertPem` of the AAnF is not the `nrf-token.pem` of section 13.2; or the clocks of the hosts differ |
| `403` without cause on `retrieve` | the AF_ID is not in `authorizedAfs`, or the client certificate is not one of the NF instances listed for that AF_ID |
| `403 (K_AKMA_NOT_PRESENT)` | the A-KID was not registered, was replaced by a newer registration of the same SUPI, or the AAnF restarted (contexts live in memory) |
| TLS error | the name is not in `/etc/hosts` (section 13.1); the certificate is missing (sections 13.2 and 13.5); or the revocation service is down or its CRL expired (section 13.4) |
| `connection refused` | `--aanf` missing, or the AAnF is down |

Last, remove the context, on the free5GC host:

```bash
~/akma-tools/seed remove --nrf https://nrf.5gc.mnc093.mcc208.3gppnetwork.org:8000 --aanf https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010 --supi imsi-208930000000001
```

---

## 4. Enable AKMA in the UDM and the AUSF; provision a subscriber

After a successful primary authentication of a subscriber with an AKMA subscription:

- the UDM tells the AUSF that the UE uses AKMA and gives its Routing Indicator;
- the AUSF derives K_AKMA and the A-KID from K_AUSF and registers them at the AAnF of part 3 (TS 33.535 cl. 6.1).

This part patches the UDM and the AUSF of free5GC (fixes F7 and F8 in [free5gc-fixes.md](free5gc-fixes.md)).

### 4.1 Where the repository lives

The patched AUSF depends on code of this repository: the `shared/akma` library and the `openapi` copy of part 3. The patched `go.mod` files point to `~/akma-free5gc` by relative path, so **the repository has to be there, next to `~/free5gc`** (section 1.1). On the free5GC host, the two `openapi` copies, one for the NFs and one for the free5GC test bench, come from section 13.3. To make them again:

```bash
~/akma-free5gc/free5gc/scripts/prepare-openapi.sh
```

```bash
~/akma-free5gc/free5gc/scripts/prepare-openapi.sh ~/akma-free5gc/free5gc/build/openapi-test v1.2.5-0.20260527003827-02dc71b4d94f
```

### 4.2 Apply the patches

With free5GC stopped, patch the UDM and the AUSF. The script keeps the original binaries as `bin/udm.orig` and `bin/ausf.orig` and rebuilds. After section 13.3, it only rebuilds.

```bash
~/akma-free5gc/free5gc/scripts/patch-nf.sh udm apply
```

```bash
~/akma-free5gc/free5gc/scripts/patch-nf.sh ausf apply
```

Turn AKMA on in the configuration. The configuration patches add `akma.enable: true` to `ausfcfg.yaml`, and the AKMA and CAPIF settings of the NEF of part 9 to `nefcfg.yaml`:

```bash
~/akma-free5gc/free5gc/scripts/patch-nf.sh config apply
```

Without `akma.aanfUri`, the AUSF finds the AAnF at the NRF by Routing Indicator, which needs the NRF fix of section 3.3. It keeps the result during its validity period (TS 29.510 cl. 5.3.2.2.1). With the default Routing Indicator, `0`, any AAnF of the home network will do (TS 33.535 cl. 6.7), and the AUSF searches without it. To use a fixed address, uncomment `aanfUri` in `ausfcfg.yaml` and set it to `https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010`.

For the AKMA tests of the test bench (section 4.4), also apply:

```bash
~/akma-free5gc/free5gc/scripts/patch-nf.sh test apply
```

Each of these steps is undone with `revert` in place of `apply`.

### 4.3 Provision a subscriber

The AKMA subscription is two attributes of the subscriber in the UDR (TS 29.505 table 5.4.2.2-1): `akmaAllowed` and `routingId`. `routingId` is the Routing Indicator of the SUCI of the UE, as a string: `"0000"` for the UERANSIM UE. The web console has no such fields and drops them when you edit the subscriber (fix F9). Provision with the script:

```bash
~/akma-free5gc/free5gc/scripts/provision-akma-subscriber.sh imsi-208930000000001 0000
```

`provision-akma-subscriber.sh imsi-208930000000001 --revoke` takes the subscription away. Run the script again after editing the subscriber in the web console.

### 4.4 Check

**With the free5GC test bench**, with free5GC stopped and without `sudo`. The test bench keeps the SBI on `http`:

```bash
cd ~/free5gc/test && go test -v -count=1 -run TestAkma .
```

Three tests must pass:

- `TestAkma5GAKA` and `TestAkmaEAPAKAPrime`: the test UE derives K_AF from its own K_AUSF, and it equals the one the AAnF hands out;
- `TestAkmaWithoutSubscription`: without the subscription, nothing is registered.

**With UERANSIM.** Start free5GC (`./run.sh -crl`), the AAnF (`~/akma-free5gc/free5gc/scripts/run-aanf.sh start`), the gNB and the UE. The free5GC log must show `AKMA key material of imsi-208930000000001 registered at the AAnF`. The AAnF log (`~/free5gc/log/aanf/aanf.log`) shows the stored A-KID, in the form `rid0000.atid<44 characters>@5gc.mnc093.mcc208.3gppnetwork.org`. Part 5 puts all of it on one screen.

If the UERANSIM UE stays in `MM-DEREGISTERED/LIMITED-SERVICE` right after it starts, restart the UE. It is a race in the cell selection of UERANSIM ("no SI"), unrelated to AKMA.

If the AAnF is down, the UE registers anyway and the AUSF only logs the failure: AKMA does not hold up the primary authentication.

---

## 5. AKMA in the logs of free5GC and UERANSIM

Up to here AKMA only showed in the log files. This part does two things:

- the AKMA events show in the terminal of `run.sh`, in the format of the other NFs, with the AAnF in the same terminal;
- the UERANSIM UE derives K_AKMA and the A-KID and shows the A-KID.

That way you can follow the same UE on both screens.

### 5.1 free5GC

The UDM and AUSF patches of part 4 already log the AKMA events. What is left is the `-aanf` option of `run.sh`, with free5GC stopped; after section 13.3, it is there:

```bash
~/akma-free5gc/free5gc/scripts/patch-nf.sh run apply
```

If the AAnF is running from `run-aanf.sh`, stop it: both would use the same port.

```bash
~/akma-free5gc/free5gc/scripts/run-aanf.sh stop
```

From now on, start free5GC like this, and add `-ccf` after part 12:

```bash
cd ~/free5gc && ./run.sh -crl -aanf
```

The AAnF shows on the same screen, with a start line that tells what it serves:

```
[INFO][AANF][AKMA] Routing Indicators [0000]; K_AF lifetime 1h0m0s; AF_IDs authorized by local policy: [af1.akma.example.0100000007 af1.akma.example.0100011301 …]
```

### 5.2 UERANSIM

On the UERANSIM host, apply the UE patches. The script downloads utf8proc 2.12.0 (MIT license), checks its SHA-256 and puts it in `src/utf8proc`: the ME applies NFKC to the FQDN of the AF with it (TS 33.220 Annex B.2.1.2). Without access to the Internet, give a copy of its release archive in `UTF8PROC_TGZ`. It keeps `build/nr-ue.orig` and rebuilds `nr-ue` and the self-test `nr-akma-selftest`; the first time takes a few minutes.

```bash
~/akma-free5gc/af/scripts/patch-ueransim.sh apply
```

The patches change three things in `config/free5gc-ue.yaml`:

- they turn on the option `akma: true`;
- they make the UE look for the gNB at 10.100.0.1;
- they add the policy of the AKMA key service of the ME, which gives an application only the K_AF of its own AF_IDs (TS 33.535 cl. 4.4.3):

  ```yaml
  akmaKeyService:
    applications:
      - name: uaclient
        uid: 1000            # the user that runs the application
        afIds:             # one per Ua* profile and cipher suite (TS 33.220 H.3)
          - af1.akma.example.0100011301   # Digest in TLS 1.3 (K.2)
          - af1.akma.example.0100011302
          - af1.akma.example.0100011303
          - af1.akma.example.010001C02B   # Digest in TLS 1.2
          - af1.akma.example.010001C02C
          - af1.akma.example.0100000007   # TLS 1.3 with K_AF as pre-shared key (K.3.3)
          - af1.akma.example.010001D001   # (D)TLS 1.2 with K_AF as pre-shared key (K.3.2)
          - af1.akma.example.0100000009   # DTLS 1.3 with K_AF as pre-shared key (TS 33.535 Annex C)
          - af1.akma.example.0100000008   # OSCORE with a context from K_AF (TS 33.535 Annex D)
          - af1.akma.example.FF00000001   # simplified Ua*, test only
  akmaCliKaf: false
  ```

If the user that runs the Ua\* client is not uid 1000 (`id -u`), change `uid`. If you use another configuration file, do the same there. `executable`, optional, also ties the application to the absolute path of its executable. The ME compares the AF_IDs in NFKC, and an AF_ID given to two applications makes `nr-ue` refuse the configuration.

10.100.0.1 is the host side of a `veth` pair that links the host to the network namespace of the UE. With UERANSIM and free5GC on the same host, the UE needs that namespace for the PDU session to work: in the host namespace, the address of the PDU session would be local to the host, and the kernel would drop the packets that the UPF delivers. Make the gNB listen there, and create the namespace once per boot:

```bash
sed -i 's/^linkIp: 127.0.0.1 /linkIp: 10.100.0.1 /' ~/UERANSIM/config/free5gc-gnb.yaml
```

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh up
```

From now on, the UE runs in the namespace:

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ue
```

### 5.3 What to look for

Start the gNB as in part 4 and the UE with `ue-netns.sh ue`. On the UE screen, right after `Security Mode Command received`:

```
[nas] [info] AKMA key material derived, A-KID[rid0000.atid<44 characters>@5gc.mnc093.mcc208.3gppnetwork.org]
```

On the `run.sh` screen, the lines with `[AKMA]`, in this order:

1. `[UDM][AKMA] AKMA indication sent to the AUSF for imsi-…, Routing Indicator 0000`;
2. `[AUSF][AKMA] AKMA indication received from the UDM …`;
3. `[AUSF][AKMA] K_AKMA and A-KID derived for imsi-…: A-KID …`;
4. `[AUSF][AKMA] AAnF for Routing Indicator 0000: https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010 (discovered at the NRF)`, or `(search result reused)` while the result of the search is valid;
5. `[AANF][AKMA] AKMA context of imsi-… registered, A-KID …`;
6. `[AUSF][AKMA] AKMA key material of imsi-… registered at the AAnF`.

The A-KID must be the same, character by character, on the UE screen and in lines 3 and 5. At each new authentication the UE and the network move to a new A-KID together, and the AAnF adds `(previous context replaced)`.

When an AF asks for K_AF (part 6), the AAnF shows `K_AF of imsi-… provided to AF_ID … for A-KID …, expires …`. An AF outside the policy shows as a `WARN`. Each request to the AAnF also shows on an `SBI` line, with the `User-Agent` and the `3gpp-Sbi-NF-Peer-Info` of the consumer (TS 29.500).

No key shows on either screen. In the log file the same messages are in `key=value` form; to filter them:

```bash
grep 'CAT="AKMA"' ~/free5gc/log/<date>/free5gc.log
```

To go back: `patch-nf.sh run revert` and `patch-ueransim.sh revert`.

---

## 6. Run the test AF

An AF that uses AKMA does three things (TS 33.535 cl. 6.2.1):

- it gets the A-KID from the UE;
- it asks the AAnF for the K_AF of that A-KID for its own AF_ID;
- it uses K_AF to authenticate the UE.

The test AF serves the Ua\* profiles of TS 24.109 Annex K, each on its own port:

| Profile | Port in the example | How the UE authenticates | AF_ID |
|---|---|---|---|
| `digest-tls` (K.2) | 8443 | HTTP Digest keyed with K_AF inside TLS; the AF authenticates with its certificate | `<FQDN>.010001<cipher suite>` |
| `psk-tls13` (K.3.3) | 8444 | TLS 1.3 with K_AF as external pre-shared key | `<FQDN>.0100000007` |
| `psk-tls12` (K.3.2) | 8445 | TLS 1.2 `ECDHE-PSK` with K_AF | `<FQDN>.010001D001` |
| `psk-dtls13` (TS 33.535 Annex C) | UDP 5684 | DTLS 1.3 with K_AF as pre-shared key; CoAP inside | `<FQDN>.0100000009` |
| `psk-dtls12` | UDP 5685 | DTLS 1.2 `ECDHE-PSK` with K_AF; CoAP inside | `<FQDN>.010001D001` |
| `oscore` (TS 33.535 Annex D) | UDP 5683 | CoAP protected by OSCORE, with a context derived from K_AF | `<FQDN>.0100000008` |
| `digest-http` (test, off by default) | 8080 | the simplified Ua\*: the Digest without TLS ([ua-star.md](ua-star.md)) | `<FQDN>.FF00000001` |

### 6.1 Authorize the AF at the AAnF

The AAnF only hands K_AF to an authorized AF_ID, and only to the AF of the client certificate that the policy names. Each profile, and in K.2 each cipher suite, has its own AF_ID (TS 33.220 H.3). The `aanfcfg.yaml` of part 3 already has the ten AF_IDs of `af1.akma.example`, each with the NF instance ID of the certificate `af1` of section 13.2, and a test entry for the GPSI (section 9.5):

```yaml
configuration:
  akma:
    authorizedAfs:
      - afId: af1.akma.example.0100011301   # K.2 in TLS 1.3, TLS_AES_128_GCM_SHA256
        nfInstanceIds:
          - 2170454b-4cfa-406a-a77c-2137042b54b4
      # ... 0100011302, 0100011303, 010001C02B, 010001C02C (K.2),
      #     0100000007 (PSK TLS 1.3), 010001D001 (PSK TLS and DTLS 1.2),
      #     0100000009 (PSK DTLS 1.3), 0100000008 (OSCORE), FF00000001 (test)
```

The AF_ID is the FQDN of the AF followed by the Ua\* identifier (TS 33.535 A.4). If you change the FQDN or the certificate of the AF, change every entry.

### 6.2 Build and configure the AF

On the AF host, with Go 1.26.2, `gcc`, `make` and `unzip`. First wolfSSL, for the PSK profiles: Go's `crypto/tls` has neither the PSK cipher suites of TS 33.210 nor DTLS. The script downloads wolfSSL 5.9.4, checks its SHA-256 and builds it in `af/build/wolfssl`:

```bash
af/scripts/build-wolfssl.sh
```

Then a test CA, the certificate of the AF for K.2 and the OCSP responder of the CA, in `af/build/cert`, and its CRL, in `af/build/crl`. The certificate carries the addresses of the revocation service of the CA, from `af/config/crlcfg.yaml`. If the AF host has another address, change `bindingIPv4` there first:

```bash
af/scripts/make-test-ca.sh
```

And the AF, the client and that revocation service:

```bash
af/scripts/build-af.sh
```

Linked with wolfSSL, the binaries are licensed under the GPL v3, like wolfSSL. Without it (`AF_WOLFSSL=no`), the AF has no PSK profiles and refuses to start with one in its configuration.

The configuration is `af/config/afcfg.yaml`. The fields that matter:

- `fqdn`: the name by which the UE calls the AF. It goes into K_AF, and the AF only accepts that name in the `Host` header and in the TLS `server_name`.
- `profiles`: one server per profile, with `type` and `listen`; `digest-tls` also has `certificate`, `key` and `ca`, relative to the file. With `ca`, the AF staples the OCSP response of its certificate.
- `aanfList`: one entry per AAnF, with its `uri`, `https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010`, and the `routingIndicators` it serves, the ones of `aanfcfg.yaml`, quoted. The AF picks the AAnF by the Routing Indicator of the A-KID, and refuses an A-KID that no AAnF of the list serves.
- `sbiTls`: the client certificate of the AF and the CA of the operator, copied in section 13.5. The AAnF knows the AF by this certificate.
- `kafExpiry`: what to do when K_AF expires, `refetch` or `reject`. In the PSK profiles the AF also ends the TLS session when K_AF expires.

Start the revocation service of the CA of K.2, which runs until Ctrl-C. It serves the CRL and the OCSP responses on port 8030, and the CRL also by LDAPv3 on port 8389. The UE reaches both over the PDU session: with a firewall on the AF host, open them to the free5GC host.

```bash
cd af && build/bin/crl -c config/crlcfg.yaml
```

In another terminal, start the AF:

```bash
af/build/bin/af -c af/config/afcfg.yaml
```

The start lines show the OCSP response that the AF staples and each profile:

```
[INFO][AF][Main] Built with wolfSSL: PSK profiles available
[INFO][AF][UA] OCSP response for af1.akma.example (serial 43ca…): good, next update 2026-12-23T22:42:48Z
[INFO][AF][Main] Ua* server digest-tls listening on 192.168.16.129:8443 for https://af1.akma.example/ua/v1/session, AF_ID af1.akma.example.010001<cipher suite> (TS 24.109 K.2)
[INFO][AF][Main] Ua* server psk-tls13 listening on 192.168.16.129:8444 for https://af1.akma.example/ua/v1/session, AF_ID af1.akma.example.0100000007 (TS 24.109 K.3.3)
[INFO][AF][Main] Ua* server psk-tls12 listening on 192.168.16.129:8445 for https://af1.akma.example/ua/v1/session, AF_ID af1.akma.example.010001<cipher suite> (TS 24.109 K.3.2)
```

While free5GC is stopped, the AF warns every minute that it cannot reach the revocation service of the operator, on the free5GC host. It serves the Ua\* anyway.

### 6.3 Test without a UE

The UERANSIM UE only hands out K_AF in part 7, and it derives it for any profile. Before that, play the UE with a test vector. A vector carries the K_AF of one AF_ID only, `af1.akma.example.FF00000001`, the one of the test profile. Turn it on by uncommenting these lines of `af/config/afcfg.yaml`, and restart the AF:

```yaml
    - type: digest-http
      listen: 192.168.16.129:8080
```

Then:

1. seed the AAnF with the context of the `testbed-ue` vector, as in section 3.6 (`~/akma-tools/seed register`, with `--aanf`);
2. run the Ua\* client with the same vector:

   ```bash
   af/build/bin/uaclient -vector testbed-ue -n 3
   ```

The client asks for the session, gets the challenge, answers with the A-KID and K_AF, and checks the `rspauth` of the AF:

```
session established (nc 00000001): AF authenticated by rspauth; A-KID …; AF_ID af1.akma.example.FF00000001; K_AF valid until ...
```

The AF shows `K_AF for A-KID … and AF_ID af1.akma.example.FF00000001 obtained from the AAnF` and `UE with A-KID … authenticated`. The AAnF shows `K_AF of imsi-… provided to AF_ID af1.akma.example.FF00000001`.

What to try next, and what to expect:

| Case | Answer of the AF |
|---|---|
| wrong K_AF: `-akid` with the A-KID of the vector and `-kaf` with another value (`-kaf` is ignored with `-vector`) | `401` |
| an A-KID the AAnF does not know (`-vector rid-012`) | `403 AKMA_KEY_NOT_AVAILABLE` |
| another name in `Host` (`-vector testbed-ue -fqdn af2.akma.example`) | `421 MISDIRECTED_REQUEST` |
| AF_ID outside the policy of the AAnF: a second AF with `fqdn: af2.akma.example` and only `digest-http`, on another port (the certificate of `digest-tls` names `af1`); the client with `-vector testbed-ue -fqdn af2.akma.example -connect <listen of that AF>` | `503 AANF_UNAVAILABLE` |
| a certificate of another name in K.2: `-profile digest-tls -ca af/build/cert/ca.pem -vector testbed-ue -fqdn af2.akma.example` | the client ends the TLS before sending the A-KID |
| PSK with the K_AF of another AF_ID: `-profile psk-tls13 -vector testbed-ue` | the handshake fails |

Turn `digest-http` off again after the test.

**Before part 7.** The `testbed-ue` vector has the SUPI of the UERANSIM UE (`imsi-208930000000001`). If the UE has already registered, the `seed register` of this test replaced its context at the AAnF. Run a new authentication of the UE (section 7.4) before section 7.3. Otherwise the AF refuses the UE, because the AAnF no longer has the A-KID the UE presents.

### 6.4 Revocation on K.2

The AF staples the OCSP response of its certificate, and the client of the UE checks it. Without a response, the client gets the CRL over the PDU session, by LDAPv3 or HTTP. Without either, it refuses the AF (TS 33.222 cl. 5.3.1.0; [ua-profiles.md](ua-profiles.md)). To see the response, on the AF host, with the service and the AF of section 6.2 up:

```bash
openssl s_client -connect 192.168.16.129:8443 -servername af1.akma.example -status -CAfile af/build/cert/ca.pem </dev/null | grep -E 'OCSP Response Status|Cert Status'
```

It shows `OCSP Response Status: successful (0x0)` and `Cert Status: good`.

To see a refusal, revoke the certificate and restart the AF, which otherwise keeps its response for up to half an hour:

```bash
af/scripts/make-test-ca.sh revoke af1.akma.example
```

The AF logs `OCSP response for af1.akma.example (serial <n>): revoked`, and the client of section 7.3 ends the connection before it sends the A-KID, with `certificate <n> revoked by OCSP response`. To go back, run `af/scripts/make-test-ca.sh`, which makes a new certificate, and restart the AF.

**The CRL is valid for one week.** After that the service gives no OCSP response, and the UE refuses K.2. Sign it again before; the service reads the new one by itself, and `e2e.sh` signs it at each run:

```bash
af/scripts/make-test-ca.sh crl
```

### 6.5 Limitations

- **`digest-http`.** Without TLS, the A-KID and the content travel in clear, and the AF is only authenticated by `rspauth` ([ua-star.md](ua-star.md)). Test only.
- **Certificate.** The certificate of K.2 comes from a test CA, whose key has no password.

---

## 7. Prepare the UE for Ua\*

In part 5 the UE started to derive K_AKMA and the A-KID. Now it also derives the K_AF of an AF and hands it to an application, which reaches the AF over the PDU session (TS 33.535 cl. 6.2.1 step 1).

### 7.1 Open the user plane

With the UE in the namespace of part 5, the free5GC host still needs NAT on N6. It brings the answers of the AF, or of the Internet, back to the UE. It is not persistent: run it again after a reboot.

```bash
sudo ~/akma-free5gc/free5gc/scripts/n6-nat.sh apply
```

With free5GC, the gNB and the UE up, the UE must reach the AF and the Internet through `uesimtun0`:

```bash
sudo ip netns exec ueransim-ue ping -I uesimtun0 -c 3 192.168.16.129
```

### 7.2 Check the derivations of the UE

The self-test compares the derivations of the UE with the test vectors of part 2:

```bash
~/UERANSIM/build/nr-akma-selftest ~/akma-free5gc/shared/akma/testdata/vectors.json
```

Expected: `8 vectors passed, 0 failed; 15 FQDN checks passed, 0 failed`. Three of the vectors have the same FQDN in three non-ASCII forms, which NFKC makes equal; the FQDN checks are the names that the ME takes or refuses after NFKC.

### 7.3 Authenticate at the AF from the UE

Put the Ua\* client and the test CA of the AF on the UERANSIM host, where the script looks for them. The client built on the AF host is static and runs there. From the AF host:

```bash
ssh user@192.168.16.130 'mkdir -p ~/akma-free5gc/af/build/bin ~/akma-free5gc/af/build/cert'
```

```bash
scp af/build/bin/uaclient user@192.168.16.130:akma-free5gc/af/build/bin/ && scp af/build/cert/ca.pem user@192.168.16.130:akma-free5gc/af/build/cert/
```

The AAnF must have the context of the last authentication of the UE: if section 6.3 seeded the `testbed-ue` vector after the UE registered, run the new authentication of section 7.4 first. With the AF of part 6 up, on the UERANSIM host:

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile psk-tls13 -n 2
```

The client runs in the namespace of the UE, as your user:

- it asks the AKMA key service of the ME, on `/run/ueransim/akma-<SUPI>.sock`, for the A-KID and the K_AF of the AF_ID of the profile;
- it goes to the AF from the address of the PDU session;
- in TLS 1.3 with a pre-shared key, the handshake authenticates both sides with K_AF.

```
AF af1.akma.example at 192.168.16.129:8444 from 10.60.0.1, profile psk-tls13
ME: K_AF derived for AF_ID af1.akma.example.0100000007
session established: AF authenticated by the TLS handshake with K_AF; A-KID rid0000.atid…; AF_ID af1.akma.example.0100000007; TLS 1.3, cipher suite 1301; K_AF valid until …
```

The other profiles:

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile psk-tls12 -reconnect -n 2
```

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile digest-tls -ca ~/akma-free5gc/af/build/cert/ca.pem -n 3
```

And the DTLS profiles, with CoAP over UDP through the PDU session:

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile psk-dtls13 -reconnect -n 2
```

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile psk-dtls12 -reconnect -n 2
```

And the OSCORE profile: one `POST /akma` and two protected requests in the same context; with `-rekey`, the context is renewed before each request:

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile oscore -n 2
```

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile oscore -rekey -n 2
```

In TLS 1.2, the ME derives K_AF after the AF has picked the cipher suite (`AF_ID af1.akma.example.010001D001`), and with `-reconnect` the second connection resumes the session (`resumed true`). In DTLS 1.3 the AF_ID is `af1.akma.example.0100000009`; the AF answers the first ClientHello with a cookie and asks the AAnF for K_AF only once the UE sends it back. In K.2, the client checks the certificate of the AF against `af1.akma.example`, the CA and its revocation (`OCSP response of the AF: good, next update …`), and runs the Digest inside TLS; the AF_ID carries the cipher suite of the connection, such as `af1.akma.example.0100011301`.

The same A-KID shows on the screens of the UE, of free5GC (AUSF and AAnF) and of the AF. The UE screen also shows `K_AF for AF_ID[af1.akma.example.0100000007] given to application [uaclient] (uid 1000), …`.

### 7.4 New authentication

Force a new primary authentication:

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh cli imsi-208930000000001 -e "deregister normal"
```

The UE registers again by itself, with a new authentication. What changes:

- the UE and the network derive a new A-KID;
- the AAnF logs `(previous context replaced)`;
- the Ua\* client uses the new A-KID;
- a K_AF request with the old A-KID gets `403 K_AKMA_NOT_PRESENT` from the AAnF.

### 7.5 Limitations

The key service tells applications apart by user. The executable in the policy is a best-effort check: a process of the same user can replace or inject into an application. K_AKMA never leaves the UE (TS 33.535 cl. 4.4.3).

`nr-cli akma-kaf` also gives the K_AF of any AF, but only with `akmaCliKaf: true`, for tests: it answers any local process.

---

## 8. End-to-end run

With parts 3 to 7, sections 9.1 and 11.1, part 12 and part 13 done, one script runs all of AKMA and the negative tests on both hosts, and writes a report. Details in [testing.md](testing.md).

### 8.1 Prepare

On the AF host:

```bash
af/scripts/build-wolfssl.sh
```

```bash
af/scripts/make-test-ca.sh
```

```bash
af/scripts/build-af.sh
```

```bash
free5gc/scripts/build-aanf.sh
```

The AF host needs SSH with a key to the free5GC host (section 1.1), `openssl`, `ldap-utils`, the names of section 13.1, and the `af/config/afcfg.yaml` of section 6.2. On the free5GC host, the script expects what the previous parts left:

- the repository at `~/akma-free5gc`;
- the patches applied, the AAnF and the revocation service deployed, and `seed` in `~/akma-tools/`;
- the names, the certificates and the revocation service of part 13;
- the CCF of part 12: `bin/ccf`, `config/ccfcfg.yaml` and the keys of `make-capif-certs.sh` in `cert/`;
- UERANSIM with the patches and `linkIp: 10.100.0.1`;
- `uaclient` built with wolfSSL in `~/akma-free5gc/af/build/bin/` (section 7.3);
- `tcpdump`, which shows the path of the CRL that the UE gets, and `curl`.

The script runs its own AF with the profiles of `afcfg.yaml` plus `digest-http` on port 8080, copies the test CA to the free5GC host, and copies the certificates of section 13.5 from the free5GC host to `af/build/sba/`. It issues the onboarding credential of part 12 itself.

The script also checks the NEF path of part 9, so do section 9.1 first: the patched NEF, the configuration patch and `akma.authorizedNefs` in the AAnF. Without them, the NEF checks fail.

It checks the refresh of K_AKMA of part 11 too, so do section 11.1 first: the patched AMF. Without it, the R6r checks fail. Leave the line `kakmaRefresh: 0` of the repository in the installed `aanfcfg.yaml`: the script turns the policy on only for step R6r, in a copy of the configuration with `20s`.

free5GC must be stopped: the script starts it. Stop your own AFs and the revocation service of section 6.2 too: the script starts its own, on these ports of the AF host. With a firewall there, open them to the free5GC host:

- TCP 8080 to 8088, 8443 to 8448, 8456 and 8457, and UDP 5683 to 5685, 5687 and 5688, for the Ua\*;
- TCP 8030 and 8389, for the revocation of the certificate of K.2;
- TCP 8091 to 8094, 8096, 8097 and 8466, for the notifications of the CCF.

### 8.2 Run

On the AF host, with the user and address of the free5GC host:

```bash
af/scripts/e2e.sh user@192.168.16.130
```

`FREE5GC_HOST=user@192.168.16.130` works in place of the argument. The URI of the AAnF comes from the first `uri` of `aanfList` in `af/config/afcfg.yaml`. Before it starts, the script checks that it is the `sbi.fqdn` of the `aanfcfg.yaml` installed on the free5GC host.

The script asks once for the `sudo` password of the free5GC host and takes about five minutes. It:

- applies the N6 NAT and creates the namespace of the UE;
- signs the CRLs again and starts free5GC with the revocation service, the AAnF and the CCF, the gNB and the UE;
- checks the mutual TLS of every port of the SBI, the identity in the tokens and in the policies, and the profiles of the certificates;
- checks the OCSP responders, the OCSP stapling of every server and the CRLs by LDAPv3 and HTTP, with revoked certificates and with each of them out of service;
- authenticates the UE at the AF over every profile: K.2 in TLS 1.3 and 1.2, PSK in TLS 1.3 and 1.2, PSK in DTLS 1.3 and 1.2 with CoAP, and OSCORE, with session resumption and context renewal;
- checks PSK TLS 1.3 with `openssl s_client` as the UE, and the expiry of K_AF in a TLS session; with an OpenSSL 4.1 in `OPENSSL_DTLS13`, it also checks PSK DTLS 1.3, and with libcoap in `LIBCOAP_CLIENT`, OSCORE ([testing.md](testing.md) section 5.1);
- runs AFs outside the operator network as API invokers of the CCF, through the NEF, with the events, the revocation, the invocation logs and the auditing of CAPIF;
- gives the GPSI of a test subscriber to an AF through the NEF and to an AF inside the operator network;
- forces new primary authentications: with the AAnF down, without the AKMA subscription and with it restored;
- refreshes K_AKMA through the AAnF, with `kakmaRefresh: 20s`: the UDM notifies the AMF, which re-authenticates the registered UE (part 11);
- runs the negative tests;
- stops everything.

Each check prints `PASS` or `FAIL`, and the end shows the total:

```
report: …/af/build/e2e/<date-time>/report.md
469 passed, 0 failed, 0 skipped
```

Without `OPENSSL_DTLS13`, check D03 is reported as skipped; without `LIBCOAP_CLIENT`, checks O04 and O05. Without both: `466 passed, 0 failed, 3 skipped`.

### 8.3 Read the report

`report.md` has the A-KID of each authentication, the table of checks, and the AKMA lines of free5GC, of the UE and of the AF. It lets you follow the whole chain:

1. **Primary authentication and registration.** The UE authenticates; the UDM signals AKMA; the AUSF derives the A-KID and registers it at the AAnF.
2. **Same A-KID.** The UE derived the same A-KID.
3. **Ua\*.** The AF gets K_AF from the AAnF and authenticates the UE with it, and the UE checks the AF.

---

## 9. AF outside the operator network, anonymous access, context removal, GPSI

Up to here the AF sat inside the operator network and asked the AAnF directly. This part shows:

- an AF outside the network asking the NEF for K_AF (TS 33.535 cl. 6.3);
- anonymous access, where the AF gets K_AF without the SUPI (cl. 6.2.2);
- the removal of the AKMA context (cl. 6.6);
- an AF that gets a GPSI of the UE and never the SUPI (cl. 6.2.1 and 6.3).

The API is described in [nef-akma-api.md](nef-akma-api.md).

### 9.1 Prepare the NEF

The NEF of free5GC has no AKMA API. With free5GC stopped, on the free5GC host; after section 13.3, the patches are there:

```bash
~/akma-free5gc/free5gc/scripts/patch-nf.sh nef apply
```

The patches add `POST /3gpp-akma/v1/retrieve` (TS 29.522 cl. 5.14) to the NEF, make it the API publishing and exposing function of CAPIF (part 12), have the UDM translate the SUPI into a GPSI (section 9.5), and rebuild it; the original binary stays as `bin/nef.orig`.

The configuration of the NEF comes from the configuration patches of part 4. In `~/free5gc/config/nefcfg.yaml`, check:

- `sbi.registerIPv4` and `sbi.bindingIPv4`: the address of the free5GC host, which the external AF can reach. The port stays 8000;
- `3gpp-akma` in `serviceList`;
- `akma.authorizedAfs`: each external AF_ID (cl. 6.3 step 2): the same ten AF_IDs of `af1.akma.example` as the AAnF. The certificate and the access token of the AF say who it is, and `sourceAddresses` is optional;
- the `capif` section of part 12: the NEF reads the certificate of the tokens of the CCF at start (`tokenCertificate`), and `allowNrfTokens: false` makes `3gpp-akma` accept only the tokens of the CCF.

The patch also authorizes `af3.akma.example.FF00000001` and `af5.akma.example.FF00000001`, which the CCF or the AAnF do not accept, and `af6.akma.example.FF00000001`, which gets a GPSI. They are there for the checks of part 8; remove them outside a test bed.

The keys and the certificates of the CCF come from section 13.2. Without the CCF up, the NEF tries to publish its API every 5 s, with a warning at the first failure.

The AAnF has to accept requests that come through the NEF. In `~/free5gc/config/aanfcfg.yaml`, `akma.authorizedNefs` gives the NF instance ID of the NEF certificate and the external AF_IDs accepted from it ([aanf.md](aanf.md), section 5).

Start free5GC with `./run.sh -crl -aanf -ccf`. The NEF shows `Start SBI server (listen on 192.168.16.130:8000)`; the AAnF shows `AF_IDs accepted from a NEF: [af1.akma.example.0100000007 af1.akma.example.0100011301 …]`.

### 9.2 Run the AF outside the operator network

The AF outside the network is an API invoker of CAPIF: it gets its token from the CCF and talks to the NEF over mutual TLS. Part 12 runs it, with `af/config/afcfg-capif.yaml`: the same profiles as the internal AF, on TCP ports 8453 to 8455 and UDP ports 5693 to 5695.

With the UE up (part 7), authenticate the UE at the external AF:

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile psk-tls13 -connect 192.168.16.129:8454 -n 1
```

The output of the client is that of section 7.3. The free5GC screen shows the lines of the NEF and of the AAnF:

```
[INFO][NEF][AKMA] K_AF request from AF_ID af1.akma.example.0100000007 for A-KID rid0000.atid…
[INFO][AANF][AKMA] K_AF of imsi-208930000000001 provided to AF_ID af1.akma.example.0100000007 for A-KID …, through the NEF at 192.168.16.130
[INFO][NEF][AKMA] K_AF for A-KID rid0000.atid… relayed to AF_ID af1.akma.example.0100000007, expires …
```

The NEF lines do not show the SUPI, and neither does the answer of the NEF to the AF (cl. 6.3 step 5).

With `offboardOnExit: true`, the AF leaves the CCF on Ctrl-C.

### 9.3 Anonymous access

With `anonymous: true` in the configuration, the AF asks for K_AF with `anonInd` and gets only K_AF and its expiry, without the SUPI (cl. 6.2.2). It works for the internal and the external AF. The AF uses the A-KID as a temporary user identifier.

On the NEF screen the anonymous request shows as `K_AF request … , anonymous`. The NEF asks the AAnF with `Naanf_AKMA_ApplicationKey_Get` and keeps the SUPI to itself (cl. 6.3 steps 3 and 5). The AAnF still knows whose context it is: the anonymity is towards the AF.

### 9.4 Remove the context at the AAnF

The consumer of context removal in the specification is the OAM (TS 29.535 cl. 4.2.1.3.2 and table 4.2.2.1-1). Here `seed` plays that role, on the free5GC host:

```bash
~/akma-tools/seed remove --nrf https://nrf.5gc.mnc093.mcc208.3gppnetwork.org:8000 --aanf https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010 --supi imsi-208930000000001
```

The answer is `removed`. From then on, the AF gets `403 AKMA_KEY_NOT_AVAILABLE` until a new primary authentication of the UE (section 7.4).

### 9.5 A GPSI in place of the SUPI

By the local policy of the operator, an AF gets a GPSI of the UE, an MSISDN or an External Identifier, and never the SUPI:

- **outside the operator network**, with `gpsi: true` in its entry of `akma.authorizedAfs` in `nefcfg.yaml`. The NEF asks the UDM for the External Identifier of that AF (TS 33.535 cl. 6.3 step 5). Without one, the answer has no GPSI;
- **inside**, with `ueId: gpsi` in its entry of `akma.authorizedAfs` in `aanfcfg.yaml`. The AAnF asks the UDM and answers with the GPSI in place of the SUPI (cl. 6.2.1 steps 3, 4 and 8). The AF has to support `AKMA_GPSI_Support` (TS 29.535 table 5.1.8-1), with `gpsiSupport: true` in its configuration. A request without the feature, or of a UE without a GPSI, gets `403`.

The repository has one test AF_ID for each: `af6.akma.example.FF00000001` at the NEF and `af7.akma.example.FF00000001` at the AAnF.

The GPSIs are identity data of the subscriber in the UDR (TS 29.505 table 5.4.2.7-1). The MSISDN is the one of the web console, which has no field for the others. On the free5GC host, give the subscriber an External Identifier, and one of its own to each AF:

```bash
~/akma-free5gc/free5gc/scripts/provision-gpsi.sh imsi-208930000000001 --extid extid-ue1@akma.example --af af6.akma.example.FF00000001=extid-af6-ue1@akma.example --af af7.akma.example.FF00000001=extid-af7-ue1@akma.example
```

Each run replaces these identifiers, and `--remove` takes them away. With the UE registered, `seed` plays the AF inside the operator network, on the AF host, with the A-KID that the UE shows on its screen:

```bash
free5gc/build/bin/seed retrieve --supp-feat 1 --cert af/build/sba/af1.pem --aanf https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010 --af-id af7.akma.example.FF00000001 --akid '<A-KID>'
```

The output has `gpsi: extid-af7-ue1@akma.example` and no `supi`. The screen of free5GC shows the translation at the UDM and the answer of the AAnF:

```
[INFO][UDM][SDM] Identifier translation of imsi-208930000000001: GPSI extid-af7-ue1@akma.example (af-id "af7.akma.example.FF00000001", requested GPSI type "")
[INFO][AANF][AKMA] K_AF of imsi-208930000000001 provided to AF_ID af7.akma.example.FF00000001 for A-KID …, expires …, with the GPSI extid-af7-ue1@akma.example
```

An anonymous request (section 9.3) gets neither the SUPI nor the GPSI.

---

## 10. UERANSIM on another host

The free5GC guide installs UERANSIM on a separate host. In the example topology: free5GC on 192.168.16.130, the AF on 192.168.16.129 and UERANSIM on 192.168.16.131.

**On the free5GC host**, N2 and N3 move from the loopback to the host address, as the free5GC guide says. Change them after the configuration patches of section 13.3: `patch-nf.sh config` refuses files with local changes, and `amfcfg.yaml` and `smfcfg.yaml` are among the files it patches.

| File | Field | Value |
|---|---|---|
| `config/amfcfg.yaml` | `ngapIpList` | `192.168.16.130` |
| `config/smfcfg.yaml` | `endpoints` of the N3 interface of the UPF | `192.168.16.130` |
| `config/upfcfg.yaml` | `gtpu.ifList[].addr` | `192.168.16.130` |

If the free5GC host still runs a gNB, it needs two changes in `free5gc-gnb.yaml`:

- `ngapIp`: the host address. A gNB on the loopback does not reach the AMF on 192.168.16.130 (`Network is unreachable`);
- `gtpIp`: `10.100.0.1`, the address of the `veth` of the namespace. It cannot be `127.0.0.1`, for the same reason, and it cannot be the host address, because port 2152 of that address belongs to the UPF.

**On the UERANSIM host**, follow parts 5 and 7 with the repository at `~/akma-free5gc`: the UERANSIM patches, the namespace of the UE and `uaclient`. In `config/free5gc-gnb.yaml`:

| Field | Value |
|---|---|
| `linkIp` | `10.100.0.1` |
| `ngapIp`, `gtpIp` | the address of the UERANSIM host, `192.168.16.131` |
| `amfConfigs[].address` | the address of the free5GC host, `192.168.16.130` |

The N6 NAT stays on the free5GC host; the UERANSIM host needs no NAT. On the UERANSIM host, one terminal per command:

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh up
```

```bash
~/UERANSIM/build/nr-gnb -c ~/UERANSIM/config/free5gc-gnb.yaml
```

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ue
```

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile psk-tls13 -n 2
```

The gNB shows `SCTP connection established (192.168.16.130:38412)` and `NG Setup procedure is successful`. The UE shows the A-KID, which is the same in the AUSF and AAnF lines on the free5GC screen. For the external AF, use `ua -profile psk-tls13 -connect 192.168.16.129:8454`.

`e2e.sh` expects the gNB and the UE on the free5GC host.

---

## 11. Refresh K_AKMA: the AAnF asks for a new authentication

K_AKMA only changes with a new primary authentication (TS 33.535 cl. 6.4.1). By the local policy of the operator, the AAnF may ask the UDM for one (cl. 6.4.4): the UDM notifies the AMF, the AMF authenticates the registered UE again, and the AUSF registers the new K_AKMA and A-KID at the AAnF. The UE derives its own at the Security Mode Command the AMF sends next. Nothing changes in the UERANSIM UE.

free5GC has none of this chain. This part applies the patches of the UDM, the AMF and `openapi` ([free5gc-fixes.md](free5gc-fixes.md), F16 to F19) and turns on the policy of the AAnF ([aanf.md](aanf.md) section 8).

### 11.1 Fix the AMF

After section 13.3, `openapi`, the UDM and the AMF have their patches: `patch-nf.sh amf status` and `udm status` say `patches applied`. Otherwise, on the free5GC host, with free5GC stopped and both `openapi` copies of section 4.1 made, the script keeps `bin/amf.orig` and rebuilds:

```bash
~/akma-free5gc/free5gc/scripts/patch-nf.sh amf apply
```

### 11.2 Turn on the policy of the AAnF

`deploy.sh` keeps the installed configuration. In the `akma` block of `~/free5gc/config/aanfcfg.yaml`, set `kakmaRefresh`, which the repository leaves at `0`, to the age after which the AAnF asks for the refresh:

```yaml
  akma:
    kakmaRefresh: 1m
```

`0`, or no line, turns it off. With a value, when an AF asks for the K_AF of a K_AKMA registered longer ago, the AAnF hands out the K_AF and asks the UDM for the refresh in the background, once per K_AKMA, and again after 5 minutes if the K_AKMA did not change. One minute is enough to watch it; in a real network the value is the authentication policy of the operator. Set it back to `0` before you run `e2e.sh` (part 8).

### 11.3 Watch the refresh

Start free5GC with the AAnF (`./run.sh -crl -aanf`, part 5), the gNB and the UE in its namespace (part 7). Wait one minute after the UE registers, then run a Ua\* with an AF_ID the AF has not used yet with this A-KID; the AF keeps each K_AF until it expires and would not ask the AAnF again:

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh ua -profile psk-tls13 -n 1
```

The AF gets the K_AF, and the console of free5GC shows the chain: the AAnF (`K_AKMA of <SUPI> registered <age> ago: refresh requested from the UDM`, then `UDM for Nudm_UECM_AuthTrigger: https://udm.5gc.mnc093.mcc208.3gppnetwork.org:8000 (discovered at the NRF)`), the UDM (`AuthTrigger for <SUPI> from AANF at <address>: re-authentication notified to the AMF <id>`), the AMF (`Re-authentication of <SUPI> requested by the UDM: started`), the AUSF with the new A-KID, the AMF again (`completed, new KAMF in use`) and the AAnF (`AKMA context of <SUPI> registered, A-KID <new A-KID> (previous context replaced)`). The UE prints `AKMA key material derived, A-KID[...]` with the same new A-KID. The PDU session goes on: the next Ua\* goes through the same `uesimtun0`, with the new A-KID. The AF still accepts the previous K_AF until it expires (TS 33.535 cl. 6.4.2).

### 11.4 Ask for the refresh by hand

`seed` sends the same request as the AAnF, without waiting for the policy. On the free5GC host:

```bash
~/akma-tools/seed trigger-auth --nrf https://nrf.5gc.mnc093.mcc208.3gppnetwork.org:8000 --supi imsi-208930000000001
```

It prints `accepted (204)`. A second request for the same SUPI within 60 s gets `UDM answered 403 (REAUTHENTICATION_NOT_ALLOWED; ...)`: that is the policy of the UDM (TS 33.501 cl. 6.1.5.2, NOTE A).

### 11.5 Limitations

- 3GPP access only, and no AS re-keying, which is optional (TS 33.501 cl. 6.9.4.4): UERANSIM has no AS security.
- A UE in CM-IDLE (answer `202` and a pending authentication) is only covered by the unit tests of the AMF: UERANSIM does not stay in CM-IDLE.
- After a restart of the UDM, the request gets `404 CONTEXT_NOT_FOUND` until the UE registers again: the UDR of free5GC does not keep the notification address of the AMF.

---

## 12. CAPIF: the external AF gets its token from the CCF

TS 29.522 cl. 6 lets an AF outside the operator network get the token of the `3gpp-akma` API from an authorization server set by local configuration, when CAPIF is not used. With CAPIF, the token comes from the CAPIF Core Function (CCF): the NEF publishes the API at the CCF and checks the token, and the AF is the API invoker (TS 29.522 cl. 7.2; TS 33.122 cl. 6.5.2.3). This repository takes the CAPIF path.

free5GC has no CCF. This part installs the one of this repository (`free5gc/ccf/`) and runs the AF as an API invoker. Details in [capif.md](capif.md).

### 12.1 Install the CCF

On the AF host, build the CCF, a static binary, and copy it to the free5GC host:

```bash
free5gc/scripts/build-ccf.sh
```

```bash
scp free5gc/build/bin/ccf user@192.168.16.130:free5gc/bin/ccf
```

On the free5GC host, copy the configuration:

```bash
cp ~/akma-free5gc/free5gc/config/ccfcfg.yaml ~/free5gc/config/
```

The keys and the certificates come from `make-capif-certs.sh` (section 13.2), with the address that the AF reaches. With an address other than 192.168.16.130, change it also in `capif1e.bindingIPv4`, in `capif5.bindingIPv4` and in the three URIs of `ca` of `ccfcfg.yaml`. The internal server of the CCF, for the NEF, and CAPIF-5, for the API management function, use the certificate `ccf-internal` of `make-sba-certs.sh`. The profile `af1-external` lists the APIs and the AF_IDs that the AF may use.

### 12.2 Start free5GC and issue the onboarding credential

The `-ccf` option of `run.sh` starts the CCF right before the NEF:

```bash
cd ~/free5gc && ./run.sh -crl -aanf -ccf
```

The screen must show:

- from the CCF, `Start CAPIF-1e server (https, listen on 192.168.16.130:8020)` and `Start CAPIF-5 server (https, listen on 192.168.16.130:8021)`;
- from the NEF, `3gpp-akma published at the CCF as <apiId>` and `Subscribed at the CCF to API_INVOKER_OFFBOARDED, API_INVOKER_AUTHORIZATION_REVOKED as <id>`.

The AF needs the onboarding information (TS 33.122 cl. 6.1 step 1): the CA of the CCF and an onboarding credential. On the free5GC host, issue the credential of the profile `af1-external`:

```bash
cd ~/free5gc && ./bin/ccf credential -c config/ccfcfg.yaml --profile af1-external --validity 24h > ~/af1-external.jwt
```

On the AF host, copy both files to `af/build/capif/`, where `af/config/afcfg-capif.yaml` reads them:

```bash
mkdir -p af/build/capif && scp user@192.168.16.130:free5gc/cert/ccf-ca.pem user@192.168.16.130:af1-external.jwt af/build/capif/
```

### 12.3 Run the AF as API invoker

In `af/config/afcfg-capif.yaml`, `capif` is a list with one entry per home network: the AF takes the entry whose `domain` is the realm of the A-KID (TS 33.535 cl. 6.3 step 1), and refuses an A-KID of another realm. The CCF notifies the AF at `notificationDestination`, port 8090 of the AF host: with a firewall there, open it to the free5GC host.

```bash
af/build/bin/af -c af/config/afcfg-capif.yaml
```

The AF onboards at the CCF, discovers the NEF, gets the `OAUTH` security method and asks the NEF for `check-authentication`:

```
[INFO][AF][CAPIF] Onboarded at the CCF as API invoker 6cdc32e3-…
[INFO][AF][CAPIF] 3gpp-akma discovered at https://nef.5gc.mnc093.mcc208.3gppnetwork.org:8000, AEF nef-aef
[INFO][AF][CAPIF] Security method OAUTH at AEF nef-aef
[INFO][AF][CAPIF] The NEF has the authentication data of API invoker 6cdc32e3-…
[INFO][AF][CAPIF] CCF notifications served at 192.168.16.129:8090
```

The AF keeps its state in `af/build/capif/af1-external.json`, with mode `0600`, and uses it at the next start. At the first K_AF request of a UE (part 7, section 9.2), the AF asks the CCF for the token, and the NEF accepts it:

```
[INFO][AF][CAPIF] Access token obtained, expires in 600 s
[INFO][NEF][CAPIF] Access token of API invoker 6cdc32e3-… accepted for AF_ID af1.akma.example.FF00000001
```

`e2e.sh` (part 8) does all of this by itself: it issues the credential, runs the AF in CAPIF mode on port 8086, a second invoker in Python (`af/scripts/negative/capif_api.py`), and the Ua\* of the UE with that AF.

When the AF leaves the CCF, with `offboardOnExit: true` and Ctrl-C, the CCF tells the NEF (TS 33.122 cl. 6.8). The NEF deletes the data of the invoker, refuses its tokens and closes its TLS connections:

```
[INFO][NEF][CAPIF] API invoker 6cdc32e3-… offboarded (CCF event): data deleted, 1 TLS connections closed
```

### 12.4 Revoke an API invoker

The authorization of an API invoker can be revoked without offboarding it (TS 23.222 cl. 8.23), in two ways:

- the NEF asks the CCF for it when the invoker goes over its usage limit, `capif.usageLimit` of `nefcfg.yaml`: 20 K_AF requests in one minute; `requests: 0` turns it off;
- the operator asks the CCF, as the API management function, and the CCF asks the NEF.

Either way, the NEF refuses the tokens of the invoker and closes its TLS connections, and the CCF notifies the invoker. To revoke the AF of section 12.3, on the free5GC host, with the identifier that it showed when it onboarded:

```bash
cd ~/free5gc && ./bin/ccf revoke -c config/ccfcfg.yaml --cert cert/sba/capif-mgmt.pem --key cert/sba/capif-mgmt.key --api 3gpp-akma --invoker '<API invoker ID>'
```

The command shows the answer of the NEF, `{"apiInvokerId":"842b9bf2-…","aefs":[{"aefId":"nef-aef","status":200}]}`. The screens show:

```
[INFO][NEF][CAPIF] Authorization of API invoker 842b9bf2-… revoked by the CCF for d74e103d-… (UNEXPECTED_REASON): 1 TLS connections closed
[INFO][CCF][CAPIF] API invoker 842b9bf2-… notified of the revocation: 204
[WARN][AF][CAPIF] Authorization of API invoker 842b9bf2-… revoked by the CCF for d74e103d-… (UNEXPECTED_REASON): access token discarded
```

From then on, the AF asks for no K_AF: in K.2 the UE gets `503 AANF_UNAVAILABLE`, and in the PSK profiles the handshake fails. To go back, stop the AF, delete its state, `af/build/capif/af1-external.json`, and start it again: it onboards as a new invoker. The credential of section 12.2 has to be still valid; issue another one if it expired.

### 12.5 Invocation logs

The NEF logs each K_AF request of an API invoker at the CCF (TS 23.222 cl. 8.19), with `capif.invocationLogs: true` in `nefcfg.yaml`: the AF_ID, the A-KID, the result, the time and the latency, and never the K_AF or the GPSI. The CCF keeps the entries in memory for 24 hours, 10,000 at most (`logs` of `ccfcfg.yaml`). The API management function reads them at CAPIF-5 (TS 29.222 cl. 5.9). On the free5GC host, the name of the CCF is 127.0.0.1 and CAPIF-5 listens on 192.168.16.130, hence `--resolve`:

```bash
cd ~/free5gc && curl -s --resolve ccf.5gc.mnc093.mcc208.3gppnetwork.org:8021:192.168.16.130 --cacert cert/sba/sba-ca.pem --cert cert/sba/capif-mgmt.pem --key cert/sba/capif-mgmt.key "https://ccf.5gc.mnc093.mcc208.3gppnetwork.org:8021/logs/v1/apiInvocationLogs?aef-id=nef-aef&supported-features=1"
```

The answer is an `InvocationLogs` with one `InvocationLog` per API invoker; without any entry, `404`. More filters in [capif.md](capif.md).

### 12.6 Limitations

- Partial CAPIF: only the path of AKMA, with one CCF, one API provider and one AEF, the NEF. No CAPIF-2e security methods 1 and 2 ([capif.md](capif.md)).
- The CCF keeps everything in memory, the invocation logs too. After a restart, the NEF publishes and subscribes again, and the AF onboards again when the CCF no longer knows it.

To undo: `./run.sh -crl -aanf`, without `-ccf`, leaves the CCF stopped. The external AF then stops working, since it needs the CCF for the token.

---

## 13. Mutual TLS on the SBI

TS 33.501 cl. 13.1.0 asks for mutually authenticated TLS on the SBI, with the certificates of TS 33.310. This part sets up a CA of the operator, one certificate per NF with its name and NF instance ID, the names of the SBI in place of addresses, and the revocation of the certificates, by OCSP and CRL. The NFs, the AAnF, the NEF, the CCF and the AF all talk over mutual TLS. Details in [sbi-tls.md](sbi-tls.md).

On a new installation, do sections 13.1 to 13.5 right after part 2.

### 13.1 Names

The names resolve through `/etc/hosts`. With the repository at `~/akma-free5gc`, on the free5GC host, add the thirteen names of `free5gc/config/sba-entities.conf`:

```bash
awk '$1 == "nf" || $1 == "ccf" { print $5, $4 }' ~/akma-free5gc/free5gc/config/sba-entities.conf | sudo tee -a /etc/hosts
```

On the AF host, only the servers it reaches by name: the AAnF and the NEF, and the CCF at its address for CAPIF-5, which the checks of part 8 use:

```bash
awk '$1 == "nf" && ($2 == "aanf" || $2 == "nef") { print $5, $4 }' free5gc/config/sba-entities.conf | sudo tee -a /etc/hosts
```

```bash
echo '192.168.16.130 ccf.5gc.mnc093.mcc208.3gppnetwork.org' | sudo tee -a /etc/hosts
```

With other addresses, change them in `sba-entities.conf` before you make the certificates, together with the ones of `crl` and `ocsp`.

### 13.2 Certificates

On the free5GC host:

```bash
~/akma-free5gc/free5gc/scripts/make-sba-certs.sh ~/free5gc/cert/sba ~/akma-free5gc/free5gc/config/sba-entities.conf
```

The script makes the CA of the operator and its OCSP responder, the certificates of the NFs, of the AF and of the test tools, and the CRL, in `cert/crl/sba-ca.crl`. **The CRL is valid for one week**; without a valid CRL there is no OCSP response either, and every TLS connection is refused. To sign it again, pass `crl` as third argument; `e2e.sh` does it at each run. To check each certificate against its profile, pass `check`:

```bash
~/akma-free5gc/free5gc/scripts/make-sba-certs.sh ~/free5gc/cert/sba ~/akma-free5gc/free5gc/config/sba-entities.conf check
```

The answer is `every certificate fits its profile`. The key of the CA stays on that host, without a password: this is a test PKI.

The revocation service serves the CA of the CCF too, and the NEF reads the certificate of the tokens of the CCF at start. Make them now, with the address of the free5GC host that the AF reaches; the script keeps the keys that exist:

```bash
~/akma-free5gc/free5gc/scripts/make-capif-certs.sh ~/free5gc/cert 192.168.16.130
```

With the OpenSSL of Ubuntu 18.04, `Can't load …/.rnd into RNG` is only a warning: the certificates are made.

### 13.3 `openapi`, `util` and the NFs

With free5GC stopped, on the free5GC host:

```bash
~/akma-free5gc/free5gc/scripts/prepare-openapi.sh
```

```bash
~/akma-free5gc/free5gc/scripts/prepare-openapi.sh ~/akma-free5gc/free5gc/build/openapi-test v1.2.5-0.20260527003827-02dc71b4d94f
```

```bash
~/akma-free5gc/free5gc/scripts/prepare-util.sh
```

`openapi` gets the `sbitls` package, the TLS with OCSP and CRLs that every NF, the AAnF, the CCF and the AF use, and the checks of the access tokens. `util` no longer writes the secrets of the TLS sessions to `log/<nf>sslkey.log` (F22).

Apply the patches. Each NF is rebuilt, and its original binary stays as `bin/<nf>.orig`:

```bash
for t in nrf amf ausf udm nef smf udr pcf nssf chf bsf config run test; do ~/akma-free5gc/free5gc/scripts/patch-nf.sh $t apply; done
```

The configurations move to `https`, with `sbi.fqdn`, `sbi.tls.ca` and the `nrfUri` by name. With `https`, an NF without `sbi.fqdn` does not start (TS 29.510 table 6.1.6.2.2-1 NOTE 1). Each NF has a fixed `nfInstanceId`, the one of its certificate, and `amfName` becomes the FQDN of the AMF.

### 13.4 Revocation service

Each end of a TLS connection staples the OCSP response of its own certificate and checks the one of the peer (TS 33.210 cl. 6.2.2 and 6.2.3; the client staples in TLS 1.3 only). Without a response, it gets the CRL from the addresses in the certificate, first by LDAPv3 and then over HTTP (TS 33.310 cl. 6.1a). Without either, the connection is refused. One service does it all: the OCSP responder and the CRLs at `http://192.168.16.130:8030`, and the directory at `ldap://192.168.16.130:8389`. On the AF host, build it; `deploy.sh` of section 3.4 copies it with `config/crlcfg.yaml`:

```bash
free5gc/scripts/build-crl.sh
```

The `-crl` option of `run.sh` starts it before every NF. With the AAnF of part 3 and the CCF of part 12 installed, start free5GC like this:

```bash
cd ~/free5gc && ./run.sh -crl -aanf -ccf
```

### 13.5 The certificates of the AF host

The AF needs its own certificate and the CA of the operator in `af/build/sba/`. The key of the CA never leaves the free5GC host. On the AF host:

```bash
mkdir -p af/build/sba && scp user@192.168.16.130:free5gc/cert/sba/sba-ca.pem user@192.168.16.130:free5gc/cert/sba/af1.pem user@192.168.16.130:free5gc/cert/sba/af1.key af/build/sba/
```

### 13.6 URIs

The commands of the other parts use the names:

| Where | URI |
|---|---|
| NRF, in `--nrf` of `seed` | `https://nrf.5gc.mnc093.mcc208.3gppnetwork.org:8000` |
| AAnF, in `--aanf` of `seed` and `aanfList` of the AF | `https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010` |
| NEF, discovered at the CCF | `https://nef.5gc.mnc093.mcc208.3gppnetwork.org:8000` |
| CCF for the NEF (CAPIF-3/4) | `https://ccf.5gc.mnc093.mcc208.3gppnetwork.org:8020` |
| CCF for the AF (CAPIF-1e) | `https://192.168.16.130:8020` |
| CCF for the API management function (CAPIF-5) | `https://ccf.5gc.mnc093.mcc208.3gppnetwork.org:8021`, at 192.168.16.130 |
| OCSP responder | `http://192.168.16.130:8030/ocsp` |
| CRL | `ldap://192.168.16.130:8389`, one entry per CA; `http://192.168.16.130:8030/sba-ca.crl`, `…/ccf-ca.crl` |

On the free5GC host, `seed` uses the certificate of the role of each command, in `~/free5gc/cert/sba`. On the AF host, pass `--cert af/build/sba/af1.pem` to `retrieve`.

### 13.7 Check

Start free5GC as in section 13.4. The screen must show:

- from the revocation service, `OCSP responder at /ocsp for sba-ca, ccf-ca`, `LDAP directory (ldap, listen on 192.168.16.130:8389) for sba-ca, ccf-ca` and `Start CRL service (http, listen on 192.168.16.130:8030)`;
- from each NF, the OCSP response that it staples, such as `OCSP response for aanf.5gc.mnc093.mcc208.3gppnetwork.org (serial <n>): good, next update <time>`;
- from the NFs, the URIs with names, such as `AAnF for Routing Indicator 0000: https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010 (discovered at the NRF)`.

On the AF host, ask for the OCSP response of the certificate of the AF. The output ends with `Response verify OK` and `af/build/sba/af1.pem: good`:

```bash
openssl ocsp -sha256 -no_nonce -issuer af/build/sba/sba-ca.pem -cert af/build/sba/af1.pem -url http://192.168.16.130:8030/ocsp -CAfile af/build/sba/sba-ca.pem
```

The response that the AAnF staples, with `OCSP Response Status: successful (0x0)` and `Cert Status: good`:

```bash
openssl s_client -connect aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010 -status -cert af/build/sba/af1.pem -key af/build/sba/af1.key -CAfile af/build/sba/sba-ca.pem </dev/null | grep -E 'OCSP Response Status|Cert Status'
```

And the entry of the CA in the directory, with the names of its attributes. Without `certificateRevocationList;binary`, the CRL expired (section 13.2):

```bash
ldapsearch -x -LLL -H ldap://192.168.16.130:8389 -s base -A -b 'CN=SBA test CA,O=5gc.mnc093.mcc208.3gppnetwork.org,C=FR'
```

A client with a revoked certificate is refused in the handshake, and the server logs the reason. No NF writes `log/<nf>sslkey.log` any more.

The tokens of the NRF are signed with `ES256`, with `sub` bound to the certificate of the NF that asked. The NRF checks each request against that certificate, and every producer checks `iss`, `aud`, `sub`, `exp` and the scopes of each operation. The policy of the AAnF names the NF instance IDs of the certificates of the AF and of the NEF, without source addresses ([sbi-tls.md](sbi-tls.md)).

The NEF talks to the CCF at `https://ccf.5gc.mnc093.mcc208.3gppnetwork.org:8020`, over mutual TLS, and the CCF knows the NEF by the NF instance ID of its certificate. On CAPIF-2e, the certificate of the AF has to be the one of the invoker of the token, and `3gpp-akma` only accepts the tokens of the CCF. When an invoker offboards, the CCF revokes its certificate, refuses it at once and tells the NEF (section 12.3).

If an NF stops right after it starts, look at its first lines: `sbi.fqdn is required with https` is a configuration without `sbi.fqdn`; a TLS or CRL error is usually a name missing in `/etc/hosts`, the revocation service down, or a CRL older than one week (section 13.2). The service itself does not start without the files of `make-capif-certs.sh`.

`e2e.sh` (part 8) checks all of this. Its step R1s tests each port of the SBI without the Go code of this repository, and `seed` against an `openssl s_server`.

### 13.8 Limitations

- The web console of free5GC does not talk to the NRF over mutual TLS, and this setup does not use it after section 13.3. Create the subscribers in it before that section; the script of section 4.3 only adds the AKMA subscription.
- The BSF has its patch and its certificate, but `run.sh` only starts it with `-bsf`.
- The free5GC test bench keeps the SBI on `http`.
- `apiPrefix` still carries the whole URI, now with the name, as free5GC does (F24).
- The directory is read only and has one entry per CA, without TLS or users; the peers follow no LDAP referral.
- No automatic enrolment of certificates (TS 33.310 cl. 10): they come from the script.

---

## 14. Upgrading from V3

For hosts that run V3 of this repository. The patches of V3 did not change. V4 adds patches to the series of `openapi`, the configuration, the NEF, the AUSF, the UDM, the UDR and UERANSIM; the ones of the other NFs, of `run.sh`, of the test bench and of `util` are the same. V4 also changes the certificates, the configurations of the revocation service, of the AAnF, of the CCF and of the AF, and the client of the UE.

This part was rehearsed on copies of the sources: the patches, the builds of the NFs and of the tools, and the certificates, not the build of UERANSIM nor a running core. For V2, follow first part 14 of the [guide of V3](https://github.com/florianoneto07/akma-free5gc/blob/v3.0.0/docs/install.md#14-upgrading-from-v2).

### 14.1 free5GC and UERANSIM

Stop free5GC, the AAnF, the gNB and the UE.

If you changed a file of `~/free5gc/config` after the patches, such as `amfcfg.yaml` and `smfcfg.yaml` for part 10 or your addresses in `nefcfg.yaml`, undo those lines now, and set them again after the new patches: `patch-nf.sh` refuses files with local changes.

`patch-nf.sh` and `patch-ueransim.sh` reverse exactly the patches they find, so revert the series that grow **before** you update the clone. On the free5GC host:

```bash
for t in config nef ausf udm udr; do ~/akma-free5gc/free5gc/scripts/patch-nf.sh $t revert; done
```

On the UERANSIM host:

```bash
~/akma-free5gc/af/scripts/patch-ueransim.sh revert
```

If the clone is already on V4, take the patches of V3 from its tag, and give their directory as the last argument of each command, `~/akma-v3/free5gc/patches/$t` for `patch-nf.sh` and `~/akma-v3/af/ue/ueransim/patches` for `patch-ueransim.sh`:

```bash
git -C ~/akma-free5gc worktree add --detach ~/akma-v3 v3.0.0
```

Update the clone, on every host. If `git pull` refuses because you changed a configuration, keep your copy, restore the file with `git checkout`, pull, and set your values again (section 1.2):

```bash
cd ~/akma-free5gc && git pull
```

On the free5GC host, make the two copies of `openapi` again and apply the series:

```bash
~/akma-free5gc/free5gc/scripts/prepare-openapi.sh
```

```bash
~/akma-free5gc/free5gc/scripts/prepare-openapi.sh ~/akma-free5gc/free5gc/build/openapi-test v1.2.5-0.20260527003827-02dc71b4d94f
```

```bash
for t in config nef ausf udm udr; do ~/akma-free5gc/free5gc/scripts/patch-nf.sh $t apply; done
```

That rebuilds four NFs. The others change only in `openapi`, which the `make` of free5GC does not look at, so force them. An NF without the new `openapi` staples no OCSP response, and its peers refuse the new certificate, which requires one:

```bash
cd ~/free5gc && make -B nrf amf smf udr pcf udm nssf ausf chf nef bsf
```

Make the certificates again. The CAs stay, and every other certificate gets its new extensions:

```bash
~/akma-free5gc/free5gc/scripts/make-sba-certs.sh ~/free5gc/cert/sba ~/akma-free5gc/free5gc/config/sba-entities.conf
```

```bash
~/akma-free5gc/free5gc/scripts/make-capif-certs.sh ~/free5gc/cert 192.168.16.130
```

```bash
~/akma-free5gc/free5gc/scripts/make-sba-certs.sh ~/free5gc/cert/sba ~/akma-free5gc/free5gc/config/sba-entities.conf check
```

Replace the configuration of the CCF, and set your addresses again (section 1.2):

```bash
cp ~/akma-free5gc/free5gc/config/ccfcfg.yaml ~/free5gc/config/
```

On the UERANSIM host, apply the patches and run the self-test of section 7.2:

```bash
~/akma-free5gc/af/scripts/patch-ueransim.sh apply
```

### 14.2 AF host

The clone is already on V4 (section 14.1). If you keep a configuration of your own for the AF, change two keys: `aanfList` replaces `aanfUri`, and `capif` is a list, with a `domain` in each entry. The AF does not start with the old forms.

Add the name of the CCF of section 13.1 to `/etc/hosts`, install `ldap-utils`, and build everything again. `make-test-ca.sh` makes a new CA for K.2, with a P-384 key:

```bash
free5gc/scripts/build-aanf.sh && free5gc/scripts/build-crl.sh && free5gc/scripts/build-ccf.sh
```

```bash
af/scripts/make-test-ca.sh && af/scripts/build-af.sh
```

Install the AAnF, the revocation service and `seed`. `--force-config` replaces `aanfcfg.yaml` and `crlcfg.yaml`, and shows the differences first; set your addresses again:

```bash
free5gc/scripts/deploy.sh user@192.168.16.130 --force-config
```

```bash
scp free5gc/build/bin/ccf user@192.168.16.130:free5gc/bin/ccf
```

Then:

1. copy the certificates of section 13.5 again;
2. copy `uaclient` and `ca.pem` to the UERANSIM host (section 7.3): the client of V3 does not check the revocation, and the CA of K.2 is a new one;
3. issue a new onboarding credential for the AF in CAPIF mode (section 12.2): it onboards again;
4. run `af/scripts/e2e.sh` (part 8): `469 passed, 0 failed`.

---

## 15. Undo

Everything above is undone in reverse order, with free5GC stopped:

```bash
~/akma-free5gc/free5gc/scripts/run-aanf.sh stop
```

```bash
for nf in test run config bsf chf nssf pcf udr smf nef amf ausf udm nrf; do ~/akma-free5gc/free5gc/scripts/patch-nf.sh $nf revert; done
```

```bash
~/akma-free5gc/af/scripts/patch-ueransim.sh revert
```

```bash
sudo ~/akma-free5gc/free5gc/scripts/n6-nat.sh remove
```

```bash
sudo ~/akma-free5gc/af/scripts/ue-netns.sh down
```

```bash
~/akma-free5gc/free5gc/scripts/provision-akma-subscriber.sh imsi-208930000000001 --revoke
```

```bash
~/akma-free5gc/free5gc/scripts/provision-gpsi.sh imsi-208930000000001 --remove
```

`revert` restores the original binaries from `bin/<nf>.orig`. These are new files: remove them by hand.

- `bin/aanf`, `bin/crl`, `bin/ccf`;
- `config/aanfcfg.yaml`, `config/crlcfg.yaml`, `config/ccfcfg.yaml`;
- `cert/sba/`, `cert/crl/` and the files of `make-capif-certs.sh` in `cert/`;
- `~/akma-tools/`.

The names in `/etc/hosts` of both hosts, the `linkIp` of the gNB and the N2 and N3 changes of part 10 are manual too.

To move to a newer version of the patches, revert with the old version first: `patch-nf.sh` and `patch-ueransim.sh` reverse exactly the patches they find in the repository.
