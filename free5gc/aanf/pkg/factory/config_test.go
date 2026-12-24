package factory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const baseConfig = `info:
  version: 1.0.0
  description: AANF test configuration
configuration:
  sbi:
    scheme: %SCHEME%
    registerIPv4: 192.168.16.130
    bindingIPv4: 192.168.16.130
    port: 8010
  serviceNameList:
    - naanf-akma
  nrfUri: http://127.0.0.10:8000
  nrfCertPem: cert/nrf.pem
  plmnSupportList:
    - mcc: "208"
      mnc: "93"
  routingIndicators: [%RIDS%]
  heartBeatTimer: %HEARTBEAT%
  akma:
    kafLifetime: %LIFETIME%
    roamingStatusSubscription: %ROAMING%
    authorizedAfs:
      - afId: %AFID%
        nfInstanceIds: [%AF%]
        ueId: %UEID%
    authorizedNefs:
      - nfInstanceIds: [%NEF%]
        afIds: [%NEFAFIDS%]
logger:
  enable: true
  level: info
  reportCaller: false
`

type params map[string]string

func writeConfig(t *testing.T, p params) string {
	t.Helper()
	defaults := params{
		"SCHEME":    "http",
		"HEARTBEAT": "60",
		"RIDS":      `"0000", "012"`,
		"LIFETIME":  "30m",
		"ROAMING":   "false",
		"AFID":      "af1.akma.example.FF00000001",
		"AF":        "2170454b-4cfa-406a-a77c-2137042b54b4",
		"NEF":       "8e73ad07-906c-4952-93ac-cd32bbb076ed",
		"NEFAFIDS":  "af1.akma.example.FF00000001",
		"UEID":      "supi",
	}
	s := baseConfig
	for k, v := range defaults {
		if pv, ok := p[k]; ok {
			v = pv
		}
		s = strings.ReplaceAll(s, "%"+k+"%", v)
	}
	path := filepath.Join(t.TempDir(), "aanfcfg.yaml")
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadConfig(t *testing.T) {
	cfg, err := ReadConfig(writeConfig(t, nil))
	if err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	c := cfg.Configuration
	if got := strings.Join(c.RoutingIndicators, ","); got != "0000,012" {
		t.Errorf("routingIndicators = %q, want 0000,012", got)
	}
	if d, _ := c.Akma.GetKafLifetime(); d != 30*time.Minute {
		t.Errorf("kafLifetime = %v", d)
	}
	if c.NfInstanceId == "" {
		t.Error("nfInstanceId not generated")
	}
	if cfg.GetSbiBindingAddr() != "192.168.16.130:8010" {
		t.Errorf("binding addr = %s", cfg.GetSbiBindingAddr())
	}
}

// Every digit of a Routing Indicator is significant (TS 23.003 cl. 2.2B). An
// unquoted 0000 must still be read as the string "0000", not as 0.
func TestRoutingIndicatorLeadingZerosKept(t *testing.T) {
	cfg, err := ReadConfig(writeConfig(t, params{"RIDS": "0000, 012"}))
	if err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	if got := strings.Join(cfg.Configuration.RoutingIndicators, ","); got != "0000,012" {
		t.Errorf("routingIndicators = %q, want 0000,012", got)
	}
}

func TestDefaultKafLifetime(t *testing.T) {
	cfg, err := ReadConfig(writeConfig(t, params{"LIFETIME": `""`}))
	if err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	if d, _ := cfg.Configuration.Akma.GetKafLifetime(); d != AanfDefaultKafLifetime {
		t.Errorf("kafLifetime = %v, want %v", d, AanfDefaultKafLifetime)
	}
}

func TestInvalidConfigs(t *testing.T) {
	cases := map[string]params{
		"rid too long":             {"RIDS": `"12345"`},
		"rid not digits":           {"RIDS": `"01a"`},
		"roaming subscription on":  {"ROAMING": "true"},
		"lifetime not a duration":  {"LIFETIME": "soon"},
		"lifetime not positive":    {"LIFETIME": "-1m"},
		"afId without Ua* id":      {"AFID": "af1.akma.example"},
		"afId with 9 hex digits":   {"AFID": "af1.akma.example.FF0000001"},
		"NF instance not a UUID":   {"AF": "af1.akma.example"},
		"no NF instance":           {"AF": ""},
		"NEF instance not a UUID":  {"NEF": "192.168.16.130"},
		"NEF without NF instance":  {"NEF": ""},
		"NEF without AF_ID":        {"NEFAFIDS": ""},
		"NEF AF_ID without Ua* id": {"NEFAFIDS": "af1.akma.example"},
		// F24: TS 29.510 table 6.1.6.2.2-1 NOTE 1.
		"https without fqdn": {"SCHEME": "https"},
		// F29: the range of the NRF of free5GC.
		"heartBeatTimer above 3600": {"HEARTBEAT": "3601"},
		"heartBeatTimer negative":   {"HEARTBEAT": "-1"},
		// TS 33.535 cl. 6.2.1 step 8: the SUPI or the GPSI.
		"ueId neither supi nor gpsi": {"UEID": "msisdn"},
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadConfig(writeConfig(t, p)); err == nil {
				t.Error("invalid configuration accepted")
			}
		})
	}
}

// The sample configuration of the repository is valid.
func TestSampleConfig(t *testing.T) {
	cfg, err := ReadConfig("../../../config/aanfcfg.yaml")
	if err != nil {
		t.Fatalf("free5gc/config/aanfcfg.yaml: %v", err)
	}
	c := cfg.Configuration
	if c.NfInstanceId != "b6f417f0-06fa-4c38-b291-33066f5a5fe7" {
		t.Errorf("nfInstanceId = %s", c.NfInstanceId)
	}
	if strings.Join(c.RoutingIndicators, ",") != "0000" || len(c.Akma.AuthorizedAfs) != 11 ||
		len(c.Akma.AuthorizedNefs) != 1 || len(c.Akma.AuthorizedNefs[0].AfIds) != 11 || c.Sbi.Port != 8010 {
		t.Errorf("configuration = %+v", c)
	}
	// Only the test AF_ID of the GPSI inside the operator network has ueId gpsi.
	var gpsi []string
	for _, af := range c.Akma.AuthorizedAfs {
		if af.UeId == UeIdGpsi {
			gpsi = append(gpsi, af.AfId)
		}
	}
	if strings.Join(gpsi, ",") != "af7.akma.example.FF00000001" {
		t.Errorf("AF_IDs with ueId gpsi = %v", gpsi)
	}
}

func TestKakmaRefresh(t *testing.T) {
	for _, c := range []struct {
		value string
		want  time.Duration
		ok    bool
	}{
		{"", 0, true},
		{"0", 0, true},
		{"20s", 20 * time.Second, true},
		{"24h", 24 * time.Hour, true},
		{"-1s", 0, false},
		{"one day", 0, false},
	} {
		a := &Akma{KakmaRefresh: c.value}
		d, err := a.GetKakmaRefresh()
		if (err == nil) != c.ok || d != c.want {
			t.Errorf("kakmaRefresh %q: %v %v", c.value, d, err)
		}
		if err := a.validate(); (err == nil) != c.ok {
			t.Errorf("validate with kakmaRefresh %q: %v", c.value, err)
		}
	}
}

// ueId: gpsi, the GPSI to the AF (TS 33.535 cl. 6.2.1 steps 3 and 8).
func TestUeIdGpsi(t *testing.T) {
	cfg, err := ReadConfig(writeConfig(t, params{"UEID": "gpsi"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Configuration.Akma.AuthorizedAfs[0].UeId; got != UeIdGpsi {
		t.Errorf("ueId = %q", got)
	}
}
