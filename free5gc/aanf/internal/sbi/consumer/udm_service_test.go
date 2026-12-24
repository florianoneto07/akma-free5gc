package consumer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/free5gc/openapi/models"
)

// fakeUdm answers the discovery of the UDM, as the NRF, and trigger-auth, as
// the UDM, on the same server.
type fakeUdm struct {
	mu          sync.Mutex
	url         string
	discoveries int
	triggers    []string
	userAgents  []string
	status      int
}

func (u *fakeUdm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/nnrf-disc/v1/nf-instances":
		u.discoveries++
		q := r.URL.Query()
		if q.Get("target-nf-type") != "UDM" || q.Get("requester-nf-type") != "AANF" {
			http.Error(w, "unexpected query "+r.URL.RawQuery, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(models.SearchResult{NfInstances: []models.NrfNfDiscoveryNfProfile{{
			NfInstanceId: "5f2c0d3e-0000-4000-8000-000000000003",
			NfType:       models.NrfNfManagementNfType_UDM,
			NfStatus:     models.NrfNfManagementNfStatus_REGISTERED,
			NfServices: []models.NrfNfDiscoveryNfService{{
				ServiceInstanceId: "0",
				ServiceName:       models.ServiceName_NUDM_UECM,
				Scheme:            models.UriScheme_HTTP,
				NfServiceStatus:   models.NfServiceStatus_REGISTERED,
				ApiPrefix:         u.url,
			}},
		}}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/registrations/trigger-auth"):
		body, _ := io.ReadAll(r.Body)
		var info models.AuthTriggerInfo
		_ = json.Unmarshal(body, &info)
		ueID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/nudm-uecm/v1/"), "/registrations/trigger-auth")
		if info.Supi != ueID {
			http.Error(w, "supi "+info.Supi+" for "+ueID, http.StatusBadRequest)
			return
		}
		u.triggers = append(u.triggers, info.Supi)
		u.userAgents = append(u.userAgents, r.UserAgent())
		if u.status == http.StatusNoContent {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(u.status)
		_ = json.NewEncoder(w).Encode(models.ProblemDetails{
			Status: int32(u.status), Cause: "REAUTHENTICATION_NOT_ALLOWED", Detail: "interval",
		})
	default:
		http.Error(w, r.Method+" "+r.URL.Path, http.StatusNotFound)
	}
}

// TS 29.503 cl. 5.3.2.16; TS 33.535 cl. 6.4.4.
func TestTriggerAuth(t *testing.T) {
	udm := &fakeUdm{status: http.StatusNoContent}
	ts := httptest.NewServer(h2c.NewHandler(udm, &http2.Server{}))
	t.Cleanup(ts.Close)
	udm.url = ts.URL
	c, ctx := newConsumer(t, &fakeNRF{}, nil)
	ctx.NrfUri = ts.URL

	const supi = "imsi-208930000000001"
	if err := c.TriggerAuth(supi); err != nil {
		t.Fatal(err)
	}
	udm.mu.Lock()
	udm.status = http.StatusForbidden
	udm.mu.Unlock()
	err := c.TriggerAuth(supi)
	if err == nil || !strings.Contains(err.Error(), "403 REAUTHENTICATION_NOT_ALLOWED") {
		t.Fatalf("refused trigger: %v", err)
	}

	udm.mu.Lock()
	defer udm.mu.Unlock()
	if udm.discoveries != 1 {
		t.Errorf("%d discoveries of the UDM, want 1", udm.discoveries)
	}
	if len(udm.triggers) != 2 {
		t.Fatalf("triggers: %v", udm.triggers)
	}
	// TS 29.500 table 5.2.2.2-1: the User-Agent starts with the NF type.
	if want := "AANF-" + ctx.NfId; udm.userAgents[0] != want {
		t.Errorf("User-Agent %q, want %q", udm.userAgents[0], want)
	}
}

// fakeSdmUdm answers the discovery of a UDM with Nudm_SDM, as the NRF, and the
// identifier translation (TS 29.503 cl. 5.2.2.2.10), as the UDM, on the same
// server.
type fakeSdmUdm struct {
	mu          sync.Mutex
	url         string
	discoveries int
	queries     []string
	userAgents  []string
	status      int
	body        string
}

func (u *fakeSdmUdm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/nnrf-disc/v1/nf-instances":
		u.discoveries++
		q := r.URL.Query()
		if q.Get("target-nf-type") != "UDM" || q.Get("service-names") != "nudm-sdm" {
			http.Error(w, "unexpected query "+r.URL.RawQuery, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(models.SearchResult{ValidityPeriod: 100, NfInstances: []models.NrfNfDiscoveryNfProfile{{
			NfInstanceId: "5f2c0d3e-0000-4000-8000-000000000003",
			NfType:       models.NrfNfManagementNfType_UDM,
			NfStatus:     models.NrfNfManagementNfStatus_REGISTERED,
			NfServices: []models.NrfNfDiscoveryNfService{{
				ServiceInstanceId: "0",
				ServiceName:       models.ServiceName_NUDM_SDM,
				Scheme:            models.UriScheme_HTTP,
				NfServiceStatus:   models.NfServiceStatus_REGISTERED,
				ApiPrefix:         u.url,
			}},
		}}})
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/id-translation-result"):
		u.queries = append(u.queries, strings.TrimPrefix(r.URL.Path, "/nudm-sdm/v2/")+"?"+r.URL.RawQuery)
		u.userAgents = append(u.userAgents, r.UserAgent())
		ct := "application/json"
		if u.status != http.StatusOK {
			ct = "application/problem+json"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(u.status)
		_, _ = io.WriteString(w, u.body)
	default:
		http.Error(w, r.Method+" "+r.URL.Path, http.StatusNotFound)
	}
}

// TS 33.535 cl. 6.2.1 steps 3 and 4; TS 29.503 cl. 5.2.2.2.10: the GPSI of
// the UE for the AF, with the AF_ID in af-id, and the outcomes that the AAnF
// answers differently.
func TestGpsiOf(t *testing.T) {
	udm := &fakeSdmUdm{}
	ts := httptest.NewServer(h2c.NewHandler(udm, &http2.Server{}))
	t.Cleanup(ts.Close)
	udm.url = ts.URL
	c, ctx := newConsumer(t, &fakeNRF{}, nil)
	ctx.NrfUri = ts.URL

	const supi, afId = "imsi-208930000000003", "af7.akma.example.FF00000001"
	cases := []struct {
		name   string
		status int
		body   string
		gpsi   string
		err    error
	}{
		{"an MSISDN", http.StatusOK, `{"supi":"` + supi + `","gpsi":"msisdn-5511999990003"}`, "msisdn-5511999990003", nil},
		{"an External Identifier", http.StatusOK, `{"supi":"` + supi + `","gpsi":"extid-ue3@akma.example"}`,
			"extid-ue3@akma.example", nil},
		{"no gpsi", http.StatusOK, `{"supi":"` + supi + `"}`, "", ErrNoGpsi},
		{"the blank MSISDN", http.StatusOK, `{"supi":"` + supi + `","gpsi":"msisdn-"}`, "", ErrNoGpsi},
		{"no identity data", http.StatusNotFound, `{"status":404,"cause":"DATA_NOT_FOUND"}`, "", ErrNoGpsi},
		{"AF_NOT_ALLOWED", http.StatusForbidden, `{"status":403,"cause":"AF_NOT_ALLOWED"}`, "", ErrNoGpsi},
		{"another 403", http.StatusForbidden, `{"status":403,"cause":"ACCESS_TOKEN_CLAIM_MISMATCH"}`, "", ErrUdmRefused},
		{"a 400", http.StatusBadRequest, `{"status":400,"cause":"OPTIONAL_QUERY_PARAM_INCORRECT"}`, "", ErrUdmRefused},
		{"a 500", http.StatusInternalServerError, `{"status":500,"cause":"SYSTEM_FAILURE"}`, "", ErrUdmServerError},
		{"a 429", http.StatusTooManyRequests, `{"status":429,"cause":"NF_CONGESTION_RISK"}`, "", ErrUdmServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			udm.mu.Lock()
			udm.status, udm.body = tc.status, tc.body
			udm.mu.Unlock()
			gpsi, err := c.GpsiOf(context.Background(), supi, afId)
			if gpsi != tc.gpsi || !errors.Is(err, tc.err) {
				t.Fatalf("GpsiOf = %q, %v; want %q, %v", gpsi, err, tc.gpsi, tc.err)
			}
		})
	}

	udm.mu.Lock()
	if udm.discoveries != 1 {
		t.Errorf("%d discoveries of the UDM, want 1: the result is valid for 100 s", udm.discoveries)
	}
	if want := supi + "/id-translation-result?af-id=" + afId; udm.queries[0] != want {
		t.Errorf("request %q, want %q", udm.queries[0], want)
	}
	if want := "AANF-" + ctx.NfId; udm.userAgents[0] != want {
		t.Errorf("User-Agent %q, want %q", udm.userAgents[0], want)
	}
	udm.mu.Unlock()

	// No answer: the UDM found is forgotten.
	ts.Close()
	if _, err := c.GpsiOf(context.Background(), supi, afId); !errors.Is(err, ErrUdmNoAnswer) {
		t.Fatalf("closed UDM: %v", err)
	}
	c.nudmService.mu.Lock()
	forgotten := c.nudmService.sdm.uri == ""
	c.nudmService.mu.Unlock()
	if !forgotten {
		t.Error("the UDM of the search was kept after a transport error")
	}
}
