package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func base() Config {
	return Config{Configuration: Configuration{
		FQDN: "af1.akma.example", UaStarID: "FF00000001", Listen: "192.168.16.129:8080",
		AanfList: []Aanf{{URI: "http://192.168.16.130:8010/", RoutingIndicators: []string{"0000"}}},
	}}
}

func TestDefaults(t *testing.T) {
	s, err := base().Settings()
	if err != nil {
		t.Fatal(err)
	}
	if s.AfID.Transport() != "af1.akma.example.FF00000001" || s.Realm != "3GPP-bootstrapping-akma@af1.akma.example" ||
		len(s.Profiles) != 1 || s.Profiles[0] != (Profile{Type: "digest-http", Listen: "192.168.16.129:8080"}) ||
		s.Path != DefaultPath || len(s.Qop) != 1 || s.Qop[0] != "auth" || s.NonceLifetime != DefaultNonceLifetime ||
		s.KafExpiry != KafExpiryRefetch || len(s.Aanfs) != 1 || s.Aanfs[0].URI != "http://192.168.16.130:8010" ||
		len(s.Aanfs[0].RoutingIndicators) != 1 || s.Aanfs[0].RoutingIndicators[0] != "0000" {
		t.Fatalf("settings %+v", s)
	}
}

func TestInvalid(t *testing.T) {
	for name, mutate := range map[string]func(*Configuration){
		"fqdn with port":         func(c *Configuration) { c.FQDN = "af1.akma.example:8080" },
		"fqdn empty label":       func(c *Configuration) { c.FQDN = "af1..example" },
		"fqdn non ascii":         func(c *Configuration) { c.FQDN = "äf1.example" },
		"ua* id short":           func(c *Configuration) { c.UaStarID = "FF0000" },
		"listen without port":    func(c *Configuration) { c.Listen = "192.168.16.129" },
		"aanfUri, the old key":   func(c *Configuration) { c.AanfURI = "http://192.168.16.130:8010" },
		"aanfList uri":           func(c *Configuration) { c.AanfList[0].URI = "192.168.16.130:8010" },
		"qop":                    func(c *Configuration) { c.Qop = []string{"auth-conf"} },
		"nonceLifetime":          func(c *Configuration) { c.NonceLifetime = "-1s" },
		"kafExpiry":              func(c *Configuration) { c.KafExpiry = "renew" },
		"realmPrefix with @":     func(c *Configuration) { c.RealmPrefix = "a@b" },
		"path":                   func(c *Configuration) { c.Path = "ua" },
		"clockOffset":            func(c *Configuration) { c.ClockOffset = "two hours" },
		"no aanfList nor nefUri": func(c *Configuration) { c.AanfList = nil },
		"aanfList and nefUri":    func(c *Configuration) { c.NefURI = "http://192.168.16.130:8000" },
		"nefUri without nrfUri": func(c *Configuration) {
			c.AanfList, c.NefURI = nil, "http://192.168.16.130:8000"
		},
		"nefUri not an apiRoot": func(c *Configuration) {
			c.AanfList, c.NefURI, c.NrfURI = nil, "192.168.16.130:8000", "http://127.0.0.10:8000"
		},
		"nfInstanceId": func(c *Configuration) { c.NfInstanceID = "af1" },
		// AKMA_GPSI_Support is a feature of the AAnF (TS 29.535 table 5.1.8-1).
		"gpsiSupport through the NEF": func(c *Configuration) {
			c.AanfList, c.NefURI, c.NrfURI, c.GpsiSupport = nil, "http://192.168.16.130:8000", "http://127.0.0.10:8000", true
		},
		"listen and profiles": func(c *Configuration) {
			c.Profiles = []Profile{{Type: "psk-tls13", Listen: "192.168.16.129:8444"}}
		},
		"profile type": func(c *Configuration) {
			c.Listen, c.Profiles = "", []Profile{{Type: "psk-tls", Listen: "192.168.16.129:8444"}}
		},
		"profile listen": func(c *Configuration) {
			c.Listen, c.Profiles = "", []Profile{{Type: "psk-tls13", Listen: "8444"}}
		},
		"profile port twice": func(c *Configuration) {
			c.Listen, c.Profiles = "", []Profile{{Type: "psk-tls13", Listen: ":8444"}, {Type: "psk-tls12", Listen: ":8444"}}
		},
		"DTLS port twice": func(c *Configuration) {
			c.Listen, c.Profiles = "", []Profile{{Type: "psk-dtls13", Listen: ":5684"}, {Type: "psk-dtls12", Listen: ":5684"}}
		},
		"OSCORE and DTLS on one port": func(c *Configuration) {
			c.Listen, c.Profiles = "", []Profile{{Type: "oscore", Listen: ":5683"}, {Type: "psk-dtls13", Listen: ":5683"}}
		},
		"OSCORE with a certificate": func(c *Configuration) {
			c.Listen, c.Profiles = "", []Profile{{Type: "oscore", Listen: ":5683", Certificate: "c.pem", Key: "c.key"}}
		},
		"digest-tls without certificate": func(c *Configuration) {
			c.Listen, c.Profiles = "", []Profile{{Type: "digest-tls", Listen: ":8443"}}
		},
		"psk with ca": func(c *Configuration) {
			c.Listen, c.Profiles = "", []Profile{{Type: "psk-tls12", Listen: ":8445", CA: "ca.pem"}}
		},
		"psk with certificate": func(c *Configuration) {
			c.Listen, c.Profiles = "", []Profile{{Type: "psk-tls12", Listen: ":8445", Certificate: "a.pem", Key: "a.key"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := base()
			mutate(&c.Configuration)
			if _, err := c.Settings(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// The AF outside the operator network: NEF, NRF and an NF instance ID.
// gpsiSupport with aanfList (TS 33.535 cl. 6.2.1 step 8).
func TestGpsiSupport(t *testing.T) {
	c := base()
	c.Configuration.GpsiSupport = true
	s, err := c.Settings()
	if err != nil || !s.GpsiSupport {
		t.Fatalf("settings %+v, %v", s, err)
	}
}

func TestExternal(t *testing.T) {
	c := base()
	c.Configuration.AanfList = nil
	c.Configuration.NefURI = "http://192.168.16.130:8000/"
	c.Configuration.NrfURI = "http://127.0.0.10:8000"
	c.Configuration.Anonymous = true
	s, err := c.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if s.NefURI != "http://192.168.16.130:8000" || s.NrfURI != "http://127.0.0.10:8000" || len(s.Aanfs) != 0 ||
		!s.Anonymous || len(s.NfInstanceID) != 36 {
		t.Fatalf("settings %+v", s)
	}
	c.Configuration.NfInstanceID = "b6f417f0-06fa-4c38-b291-33066f5a5fe8"
	if s, err = c.Settings(); err != nil || s.NfInstanceID != c.Configuration.NfInstanceID {
		t.Fatalf("settings %+v, %v", s, err)
	}
}

func TestClockOffset(t *testing.T) {
	c := base()
	c.Configuration.ClockOffset = "-2h"
	s, err := c.Settings()
	if err != nil || s.ClockOffset != -2*time.Hour {
		t.Fatalf("settings %+v, %v", s, err)
	}
}

// The sample configuration: the three profiles of TS 24.109 Annex K, and no
// digest-http, a test profile off by default.
func TestSampleConfig(t *testing.T) {
	s, err := Load("../../../config/afcfg.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if s.AfID.Transport() != "af1.akma.example.FF00000001" || len(s.Profiles) != 6 ||
		s.NonceLifetime != 300*time.Second || s.KafExpiry != KafExpiryRefetch || !s.Logger.Enable {
		t.Fatalf("settings %+v", s)
	}
	if len(s.Aanfs) != 1 || s.Aanfs[0].URI != "https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010" ||
		strings.Join(s.Aanfs[0].RoutingIndicators, ",") != "0000" ||
		s.Aanfs[0].NfInstanceID != "b6f417f0-06fa-4c38-b291-33066f5a5fe7" {
		t.Fatalf("aanfList %+v", s.Aanfs)
	}
	if s.SbiTls == nil || s.SbiTls.Certificate != filepath.Join("..", "..", "..", "build", "sba", "af1.pem") ||
		s.SbiTls.Key != filepath.Join("..", "..", "..", "build", "sba", "af1.key") ||
		s.SbiTls.CA != filepath.Join("..", "..", "..", "build", "sba", "sba-ca.pem") {
		t.Fatalf("sbiTls %+v", s.SbiTls)
	}
	cert, _ := filepath.Abs("../../../build/cert/af1.akma.example.pem")
	want := []Profile{
		{Type: "digest-tls", Listen: "192.168.16.129:8443", Certificate: cert,
			Key: strings.TrimSuffix(cert, ".pem") + ".key", CA: filepath.Join(filepath.Dir(cert), "ca.pem")},
		{Type: "psk-tls13", Listen: "192.168.16.129:8444"},
		{Type: "psk-tls12", Listen: "192.168.16.129:8445"},
		{Type: "psk-dtls13", Listen: "192.168.16.129:5684"},
		{Type: "psk-dtls12", Listen: "192.168.16.129:5685"},
		{Type: "oscore", Listen: "192.168.16.129:5683"},
	}
	for i, p := range s.Profiles {
		if p.Certificate != "" {
			p.Certificate, _ = filepath.Abs(p.Certificate)
			p.Key, _ = filepath.Abs(p.Key)
			p.CA, _ = filepath.Abs(p.CA)
		}
		if p != want[i] {
			t.Errorf("profile %d: %+v, want %+v", i, p, want[i])
		}
	}
}

// The key ca of digest-tls: relative to the configuration file, and optional.
func TestProfileCA(t *testing.T) {
	const config = `configuration:
  fqdn: af1.akma.example
  profiles:
    - type: digest-tls
      listen: 127.0.0.1:8443
      certificate: af1.pem
      key: af1.key
%s  aanfList:
    - uri: http://192.168.16.130:8010
      routingIndicators: ["0000"]
`
	dir := t.TempDir()
	path := filepath.Join(dir, "afcfg.yaml")
	for line, want := range map[string]string{
		"      ca: cert/ca.pem\n":  filepath.Join(dir, "cert", "ca.pem"),
		"      ca: /cert/ca.pem\n": "/cert/ca.pem",
		"":                         "",
	} {
		if err := os.WriteFile(path, fmt.Appendf(nil, config, line), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Profiles[0]; got.CA != want || got.Certificate != filepath.Join(dir, "af1.pem") {
			t.Errorf("%q: profile %+v, want ca %q", line, got, want)
		}
	}
}

// Without profiles, listen is a digest-http profile with uaStarId, the
// configuration of earlier versions; uaStarId defaults to FF00000001.
func TestListenOnly(t *testing.T) {
	c := base()
	c.Configuration.UaStarID = ""
	s, err := c.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if s.AfID.Transport() != "af1.akma.example.FF00000001" || len(s.Profiles) != 1 || s.Profiles[0].Type != "digest-http" {
		t.Fatalf("settings %+v", s)
	}
}

// The configuration of the AF outside the operator network.
func TestUnknownField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "afcfg.yaml")
	raw := "configuration:\n  fqdn: af1.akma.example\n  uaStarID: FF00000001\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "uaStarID") {
		t.Fatalf("err = %v", err)
	}
}

// A TCP and a UDP server may share an address and port.
func TestTCPAndUDPOnOnePort(t *testing.T) {
	c := base()
	c.Configuration.Listen = ""
	c.Configuration.Profiles = []Profile{{Type: "psk-tls13", Listen: ":5684"}, {Type: "psk-dtls13", Listen: ":5684"}}
	if _, err := c.Settings(); err != nil {
		t.Fatal(err)
	}
}

func capifEntry() Capif {
	return Capif{
		Domain:                  "5GC.mnc093.mcc208.3gppnetwork.org",
		CcfURI:                  "https://192.168.16.130:8020/",
		CcfCA:                   "ccf-ca.pem",
		Credential:              "af1-external.jwt",
		State:                   "af1-external.json",
		NotificationDestination: "https://192.168.16.129/capif/notify",
		AefCA:                   "sba-ca.pem",
	}
}

func capifBase() Config {
	c := base()
	c.Configuration.AanfList = nil
	c.Configuration.Capif = []Capif{capifEntry()}
	return c
}

// The AF as API invoker of CAPIF.
func TestCapif(t *testing.T) {
	s, err := capifBase().Settings()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Capif) != 1 || s.Capif[0].CcfURI != "https://192.168.16.130:8020" || s.Capif[0].APIScheme != "https" ||
		s.Capif[0].Domain != "5gc.mnc093.mcc208.3gppnetwork.org" || len(s.Aanfs) != 0 || s.NefURI != "" {
		t.Fatalf("settings %+v %+v", s, s.Capif)
	}
	for name, mutate := range map[string]func(*Configuration){
		"no domain":               func(c *Configuration) { c.Capif[0].Domain = "" },
		"domain not a name":       func(c *Configuration) { c.Capif[0].Domain = "operator.com@x" },
		"ccfUri over http":        func(c *Configuration) { c.Capif[0].CcfURI = "http://192.168.16.130:8020" },
		"no ccfCa":                func(c *Configuration) { c.Capif[0].CcfCA = "" },
		"no credential":           func(c *Configuration) { c.Capif[0].Credential = "" },
		"no state":                func(c *Configuration) { c.Capif[0].State = "" },
		"notificationDestination": func(c *Configuration) { c.Capif[0].NotificationDestination = "/capif/notify" },
		"notificationDestination over http": func(c *Configuration) {
			c.Capif[0].NotificationDestination = "http://192.168.16.129/capif/notify"
		},
		"notificationListen without port": func(c *Configuration) { c.Capif[0].NotificationListen = "192.168.16.129" },
		"one notificationListen twice": func(c *Configuration) {
			c.Capif[0].NotificationListen = "192.168.16.129:8090"
			e := capifEntry()
			e.Domain, e.State, e.NotificationListen = "operator.com", "other.json", "192.168.16.129:8090"
			c.Capif = append(c.Capif, e)
		},
		"apiScheme":           func(c *Configuration) { c.Capif[0].APIScheme = "ftp" },
		"https without aefCa": func(c *Configuration) { c.Capif[0].AefCA = "" },
		"capif and aanfList": func(c *Configuration) {
			c.AanfList = []Aanf{{URI: "http://192.168.16.130:8010", RoutingIndicators: []string{"0000"}}}
		},
		"capif and nefUri": func(c *Configuration) { c.NefURI = "http://192.168.16.130:8000" },
		"capif and nrfUri": func(c *Configuration) { c.NrfURI = "http://127.0.0.10:8000" },
		"one domain twice": func(c *Configuration) {
			e := capifEntry()
			e.Domain, e.State = "5gc.MNC093.mcc208.3gppnetwork.org", "other.json"
			c.Capif = append(c.Capif, e)
		},
		"one state twice": func(c *Configuration) {
			e := capifEntry()
			e.Domain = "operator.com"
			c.Capif = append(c.Capif, e)
		},
	} {
		c := capifBase()
		mutate(&c.Configuration)
		if _, err := c.Settings(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// The configuration of the AF as API invoker; its files are relative to it.
func TestSampleCapifConfig(t *testing.T) {
	s, err := Load("../../../config/afcfg-capif.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Capif) != 1 {
		t.Fatalf("capif %+v", s.Capif)
	}
	c := s.Capif[0]
	if len(s.Profiles) != 6 || s.NefURI != "" || s.NrfURI != "" || len(s.Aanfs) != 0 ||
		c.Domain != "5gc.mnc093.mcc208.3gppnetwork.org" ||
		c.CcfURI != "https://192.168.16.130:8020" || c.APIScheme != "https" || c.OffboardOnExit ||
		c.NotificationDestination != "https://192.168.16.129:8090/capif/notify" ||
		c.NotificationListen != "192.168.16.129:8090" ||
		c.AefCA != filepath.Join("..", "..", "..", "build", "sba", "sba-ca.pem") ||
		c.CcfCA != filepath.Join("..", "..", "..", "build", "capif", "ccf-ca.pem") ||
		c.Credential != filepath.Join("..", "..", "..", "build", "capif", "af1-external.jwt") ||
		c.State != filepath.Join("..", "..", "..", "build", "capif", "af1-external.json") {
		t.Fatalf("settings %+v %+v", s, c)
	}
}

// The TLS of the AF as NF of type AF needs its three files.
func TestSbiTls(t *testing.T) {
	c := base()
	c.Configuration.SbiTls = &SbiTls{Certificate: "af1.pem", Key: "af1.key"}
	if _, err := c.Settings(); err == nil || !strings.Contains(err.Error(), "sbiTls") {
		t.Fatalf("err = %v", err)
	}
	c.Configuration.SbiTls.CA = "sba-ca.pem"
	if _, err := c.Settings(); err != nil {
		t.Fatal(err)
	}
}

// Two CAPIF core functions, one per home network, each with its own state.
func TestCapifTwoHomeNetworks(t *testing.T) {
	c := capifBase()
	e := capifEntry()
	e.Domain, e.CcfURI, e.State = "operator.com", "https://ccf.operator.com:8020", "operator.json"
	c.Configuration.Capif = append(c.Configuration.Capif, e)
	s, err := c.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Capif) != 2 || s.Capif[1].Domain != "operator.com" || s.Capif[1].CcfURI != "https://ccf.operator.com:8020" {
		t.Fatalf("capif %+v", s.Capif)
	}
}

// TestAanfList: the AAnF instances and their Routing Indicators
// (TS 33.535 cl. 6.7); with https, the AAnF by its FQDN (TS 29.510
// table 6.1.6.2.2-1 NOTE 1; TS 33.501 cl. 13.1.0).
func TestAanfList(t *testing.T) {
	https := func(c *Configuration) {
		c.SbiTls = &SbiTls{Certificate: "af1.pem", Key: "af1.key", CA: "sba-ca.pem"}
		c.AanfList = []Aanf{
			{URI: "https://aanf.5gc.mnc093.mcc208.3gppnetwork.org:8010", RoutingIndicators: []string{"0000", "012"},
				NfInstanceID: "b6f417f0-06fa-4c38-b291-33066f5a5fe7"},
			{URI: "https://aanf2.5gc.mnc093.mcc208.3gppnetwork.org:8010/", RoutingIndicators: []string{"12"}},
		}
	}
	c := base()
	https(&c.Configuration)
	s, err := c.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Aanfs) != 2 || s.Aanfs[1].URI != "https://aanf2.5gc.mnc093.mcc208.3gppnetwork.org:8010" ||
		len(s.Aanfs[0].RoutingIndicators) != 2 || s.Aanfs[0].NfInstanceID == "" {
		t.Fatalf("aanfs %+v", s.Aanfs)
	}
	// With http, NOTE 1 does not apply: an IP address is accepted.
	c = base()
	if _, err := c.Settings(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Configuration){
		"https by IP": func(c *Configuration) { c.AanfList[0].URI = "https://192.168.16.130:8010" },
		"https by IPv6": func(c *Configuration) {
			c.AanfList[0].URI = "https://[2001:db8::1]:8010"
		},
		"https without sbiTls":  func(c *Configuration) { c.SbiTls = nil },
		"no Routing Indicator":  func(c *Configuration) { c.AanfList[1].RoutingIndicators = nil },
		"five digits":           func(c *Configuration) { c.AanfList[1].RoutingIndicators = []string{"01234"} },
		"not digits":            func(c *Configuration) { c.AanfList[1].RoutingIndicators = []string{"a1"} },
		"empty":                 func(c *Configuration) { c.AanfList[1].RoutingIndicators = []string{""} },
		"nfInstanceId":          func(c *Configuration) { c.AanfList[0].NfInstanceID = "aanf" },
		"uri not http(s)":       func(c *Configuration) { c.AanfList[0].URI = "ftp://aanf.example:8010" },
		"https host not a name": func(c *Configuration) { c.AanfList[0].URI = "https://aanf_1.example:8010" },
	} {
		t.Run(name, func(t *testing.T) {
			c := base()
			https(&c.Configuration)
			mutate(&c.Configuration)
			if _, err := c.Settings(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// The key of earlier versions is refused with a pointer to aanfList.
func TestAanfURIRefused(t *testing.T) {
	c := base()
	c.Configuration.AanfList = nil
	c.Configuration.AanfURI = "http://192.168.16.130:8010"
	if _, err := c.Settings(); err == nil || !strings.Contains(err.Error(), "replaced by aanfList") {
		t.Fatalf("err = %v", err)
	}
}
