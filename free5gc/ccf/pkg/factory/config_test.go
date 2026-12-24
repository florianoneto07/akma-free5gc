package factory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample = `info:
  version: 1.0.0
  description: CCF test configuration

configuration:
  ccfName: ccf
  capif1e:
    bindingIPv4: 192.168.16.130
    port: 8020
    certificate: cert/ccf.pem
    key: cert/ccf.key
  internal:
    bindingIPv4: 127.0.0.1
    port: 8020
  ca:
    certificate: cert/ccf-ca.pem
    key: cert/ccf-ca.key
    invokerCertLifetime: 8760h
  token:
    key: cert/ccf-token.key
    lifetime: 10m
  credentialKey: cert/ccf-credential.key
  providers:
    - name: nef
      apfId: nef-apf
      aefIds:
        - nef-aef
  invokerProfiles:
    - name: af1-external
      apis:
        - 3gpp-akma
      afIds:
        - af1.akma.example.FF00000001

logger:
  enable: true
  level: info
  reportCaller: false
`

func readSample(t *testing.T, text string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ccfcfg.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return ReadConfig(path)
}

func TestConfig(t *testing.T) {
	cfg, err := readSample(t, sample)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Configuration.Capif1e.Addr() != "192.168.16.130:8020" || cfg.Configuration.Internal.Addr() != "127.0.0.1:8020" {
		t.Fatalf("addresses: %+v", cfg.Configuration)
	}
	if p, ok := cfg.Profile("af1-external"); !ok || p.Apis[0] != "3gpp-akma" {
		t.Fatalf("profile: %+v", p)
	}
	if p, ok := cfg.Provider("nef-apf"); !ok || p.AefIds[0] != "nef-aef" {
		t.Fatalf("provider: %+v", p)
	}
	if d, _ := cfg.Configuration.Token.GetLifetime(); d.Minutes() != 10 {
		t.Fatalf("token lifetime: %v", d)
	}

	for name, change := range map[string][2]string{
		"0.0.0.0":           {"bindingIPv4: 192.168.16.130", "bindingIPv4: 0.0.0.0"},
		"apfId with ':'":    {"apfId: nef-apf", "apfId: nef:apf"},
		"aefId with space":  {"- nef-aef", "- nef aef"},
		"API with '#'":      {"- 3gpp-akma", "- 3gpp#akma"},
		"bad AF_ID":         {"- af1.akma.example.FF00000001", "- af1.akma.example"},
		"short token":       {"lifetime: 10m", "lifetime: 500ms"},
		"unknown attribute": {"ccfName: ccf", "ccfName: ccf\n  extra: 1"},
		"no credential key": {"credentialKey: cert/ccf-credential.key", ""},
	} {
		if _, err := readSample(t, strings.Replace(sample, change[0], change[1], 1)); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// The URIs of the certificates of the API invokers: HTTP, with a host.
	withUris := func(crl, ocsp string) string {
		return strings.Replace(sample, "    invokerCertLifetime: 8760h\n",
			"    invokerCertLifetime: 8760h\n    crlUri: "+crl+"\n    ocspUri: "+ocsp+"\n", 1)
	}
	uriCfg, err := readSample(t, withUris("http://192.168.16.130:8030/ccf-ca.crl", "http://192.168.16.130:8030/ocsp"))
	if err != nil || uriCfg.Configuration.Ca.OcspUri != "http://192.168.16.130:8030/ocsp" {
		t.Fatalf("ocspUri: %v", err)
	}
	// The name by LDAPv3: a host, the DN and the single attribute of the CRL
	// (RFC 4516; RFC 4523 cl. 2.2), in the form that the readers support.
	const ldapUri = "ldap://192.168.16.130:8389/CN=CAPIF%20core%20function%20test%20CA,O=AKMA%20test" +
		"?certificateRevocationList;binary"
	withLdap := func(uri string) string {
		return strings.Replace(sample, "    invokerCertLifetime: 8760h\n",
			"    invokerCertLifetime: 8760h\n    crlLdapUri: "+uri+"\n    crlUri: http://192.168.16.130:8030/ccf-ca.crl\n", 1)
	}
	for _, uri := range []string{
		ldapUri,
		"ldap://192.168.16.130/CN=CAPIF%20core%20function%20test%20CA,O=AKMA%20test?certificateRevocationList;binary?base",
		"ldap://192.168.16.130:8389/O=AKMA%20test?certificateRevocationList;binary?base?(objectClass=*)?x-ext",
	} {
		cfg, err := readSample(t, withLdap(uri))
		if err != nil || cfg.Configuration.Ca.CrlLdapUri != uri {
			t.Fatalf("crlLdapUri %s: %v", uri, err)
		}
	}
	for _, uri := range []string{
		"http://192.168.16.130:8030/ccf-ca.crl",
		"ldap:///CN=CAPIF%20core%20function%20test%20CA,O=AKMA%20test?certificateRevocationList;binary",
		"ldap://192.168.16.130:8389/?certificateRevocationList;binary",
		"ldap://192.168.16.130:8389/O=AKMA%20test",
		"ldap://192.168.16.130:8389/O=AKMA%20test?certificateRevocationList",
		"ldap://192.168.16.130:8389/O=AKMA%20test?certificateRevocationList;binary,cn",
		"ldap://192.168.16.130:8389/O=AKMA%20test?certificateRevocationList;binary?one",
		"ldap://192.168.16.130:8389/O=AKMA%20test?certificateRevocationList;binary?base?(cn=*)",
		"ldap://192.168.16.130:8389/O=AKMA%20test?certificateRevocationList;binary???!x-ext",
		"ldap://user@192.168.16.130:8389/O=AKMA%20test?certificateRevocationList;binary",
		"ldap://192.168.16.130:0/O=AKMA%20test?certificateRevocationList;binary",
	} {
		if _, err := readSample(t, withLdap(uri)); err == nil || !strings.Contains(err.Error(), "ca.crlLdapUri") {
			t.Fatalf("crlLdapUri %s: %v", uri, err)
		}
	}
	for _, uris := range [][2]string{
		{"http://192.168.16.130:8030/ccf-ca.crl", "https://192.168.16.130:8030/ocsp"},
		{"http://192.168.16.130:8030/ccf-ca.crl", "http:///ocsp"},
		{"ldap://192.168.16.130/cn=ca", "http://192.168.16.130:8030/ocsp"},
		{"http://user@192.168.16.130:8030/ccf-ca.crl", "http://192.168.16.130:8030/ocsp"},
	} {
		if _, err := readSample(t, withUris(uris[0], uris[1])); err == nil {
			t.Fatalf("crlUri %s, ocspUri %s: accepted", uris[0], uris[1])
		}
	}
	withTls := strings.Replace(sample, "    bindingIPv4: 127.0.0.1\n    port: 8020\n",
		"    bindingIPv4: 127.0.0.1\n    port: 8020\n    fqdn: ccf.example\n"+
			"    certificate: cert/sba/ccf-internal.pem\n    key: cert/sba/ccf-internal.key\n    ca: cert/sba/sba-ca.pem\n", 1)
	if _, err := readSample(t, withTls); err == nil {
		t.Fatal("TLS on the internal interface without the NF instance of the provider: accepted")
	}
	withInstance := strings.Replace(withTls, "      apfId: nef-apf\n",
		"      apfId: nef-apf\n      nfInstanceId: 8e73ad07-906c-4952-93ac-cd32bbb076ed\n", 1)
	tlsCfg, err := readSample(t, withInstance)
	if err != nil {
		t.Fatal(err)
	}
	if got := tlsCfg.Configuration.Internal.ApiRoot(); got != "https://ccf.example:8020" {
		t.Fatalf("apiRoot with TLS: %s", got)
	}
	if got := cfg.Configuration.Internal.ApiRoot(); got != "http://127.0.0.1:8020" {
		t.Fatalf("apiRoot without TLS: %s", got)
	}
	if p, ok := tlsCfg.ProviderOf("8E73AD07-906C-4952-93AC-CD32BBB076ED"); !ok || p.ApfId != "nef-apf" {
		t.Fatalf("provider of an NF instance: %+v", p)
	}
	if _, err := readSample(t, strings.Replace(withInstance, "    ca: cert/sba/sba-ca.pem\n", "", 1)); err == nil {
		t.Fatal("internal.certificate without internal.ca: accepted")
	}
	// With TLS, no apiRoot by IP address.
	if _, err := readSample(t, strings.Replace(withInstance, "    fqdn: ccf.example\n", "", 1)); err == nil {
		t.Fatal("TLS on the internal interface without fqdn: accepted")
	}
	twoProviders := strings.Replace(sample, "  invokerProfiles:",
		"    - name: other\n      apfId: other-apf\n      aefIds:\n        - nef-aef\n  invokerProfiles:", 1)
	if _, err := readSample(t, twoProviders); err == nil {
		t.Fatal("an AEF in two providers: accepted")
	}

	// The API invocation logs (TS 23.222 cl. 8.19.3 NOTE 2).
	if d, _ := cfg.Configuration.Logs.GetRetention(); d != 24*time.Hour {
		t.Fatalf("default retention: %v", d)
	}
	if n, _ := cfg.Configuration.Logs.GetMaxEntries(); n != 10000 {
		t.Fatalf("default maxEntries: %d", n)
	}
	withLogs := func(logs string) string {
		return strings.Replace(sample, "  invokerProfiles:", "  logs:\n"+logs+"  invokerProfiles:", 1)
	}
	logsCfg, err := readSample(t, withLogs("    retention: 2h\n    maxEntries: 50\n"))
	if err != nil {
		t.Fatal(err)
	}
	d, _ := logsCfg.Configuration.Logs.GetRetention()
	n, _ := logsCfg.Configuration.Logs.GetMaxEntries()
	if d != 2*time.Hour || n != 50 {
		t.Fatalf("logs: %v %d", d, n)
	}
	for _, bad := range []string{"    retention: 30s\n", "    retention: 721h\n", "    retention: a day\n",
		"    maxEntries: 0\n", "    maxEntries: 1000001\n"} {
		if _, err := readSample(t, withLogs(bad)); err == nil {
			t.Fatalf("logs %q: accepted", bad)
		}
	}
}
