package akmatls

import (
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/florianoneto07/akma-free5gc/af/internal/pkitest"
	"github.com/free5gc/openapi/sbitls"
)

func TestUaStarTLS(t *testing.T) {
	for suite, want := range map[uint16]string{
		0x1301: "0100011301",
		0xC02B: "010001C02B",
		0xD001: "010001D001",
	} {
		if got := UaStarTLS(suite).String(); got != want {
			t.Errorf("UaStarTLS(%#04x) = %s, want %s", suite, got, want)
		}
	}
}

func TestIdentity(t *testing.T) {
	const aKid = "0001.abc@ba.akma.mnc093.mcc208.3gppnetwork.org"
	id := Identity(aKid)
	if id != "3GPP-AKMA;"+aKid {
		t.Fatalf("Identity = %q", id)
	}
	if got, err := ParseIdentity(id); err != nil || got != aKid {
		t.Fatalf("ParseIdentity(%q) = %q, %v", id, got, err)
	}
	for _, bad := range []string{"", "3GPP-AKMA", "3GPP-AKMA;", "3GPP-AKMA" + aKid, "3GPP-bootstrapping;" + aKid} {
		if _, err := ParseIdentity(bad); !errors.Is(err, ErrIdentity) {
			t.Errorf("ParseIdentity(%q) accepted", bad)
		}
	}
}

// serveTLS serves cfg: each connection gets one octet, which carries the
// ticket of TLS 1.3, and waits for the close of the client.
func serveTLS(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				_, _ = c.Write([]byte{1})
				_, _ = c.Read(make([]byte, 1))
			}()
		}
	}()
	return l.Addr().String()
}

func dialTLS(addr string, cfg *tls.Config) (tls.ConnectionState, error) {
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	_, _ = c.Read(make([]byte, 1))
	return c.ConnectionState(), nil
}

// The certificate of the AF goes with its OCSP response in TLS 1.2 (RFC 6066
// cl. 8) and in TLS 1.3 (RFC 8446 cl. 4.4.2.1), which the client keeps in the
// session; without a response, it goes alone, and the handshake is the same.
func TestServerConfigStaples(t *testing.T) {
	ca := pkitest.New(t)
	stapler := sbitls.NewStapler(ca.Issue("af1.akma.example"), ca.Cert, nil)
	t.Cleanup(stapler.Close)
	ca.StopOcsp()
	alone := sbitls.NewStapler(ca.Issue("af1.akma.example"), ca.Cert, nil)
	t.Cleanup(alone.Close)
	cfg := ServerConfig(stapler)
	if len(cfg.Certificates) != 0 {
		t.Fatal("Certificates: crypto/tls would not call GetCertificate without server_name")
	}
	addr, addrAlone := serveTLS(t, cfg), serveTLS(t, ServerConfig(alone))
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		client := func() *tls.Config {
			cfg := ClientConfig("af1.akma.example", ca.Pool)
			cfg.MaxVersion, cfg.ClientSessionCache = v, tls.NewLRUClientSessionCache(1)
			return cfg
		}
		with := client()
		for i, resumed := range []bool{false, true} {
			st, err := dialTLS(addr, with)
			if err != nil || st.Version != v || st.DidResume != resumed {
				t.Fatalf("%#04x connection %d: version %#04x, resumed %v, %v", v, i, st.Version, st.DidResume, err)
			}
			r, err := ocsp.ParseResponseForCert(st.OCSPResponse, st.PeerCertificates[0], ca.Cert)
			if err != nil || r.Status != ocsp.Good {
				t.Errorf("%#04x connection %d: OCSP response %+v, %v", v, i, r, err)
			}
		}
		st, err := dialTLS(addrAlone, client())
		if err != nil || len(st.OCSPResponse) != 0 {
			t.Errorf("%#04x without a response: %d octets stapled, %v", v, len(st.OCSPResponse), err)
		}
	}
}

// TS 33.222 cl. 5.3.1.5: a session is resumed for at most 24 hours.
func TestTicketLifetime(t *testing.T) {
	ca := pkitest.New(t)
	stapler := sbitls.NewStapler(ca.Issue("af1.akma.example"), ca.Cert, nil)
	t.Cleanup(stapler.Close)
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		var offset atomic.Int64
		now := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
		srvCfg := ServerConfig(stapler)
		srvCfg.Time = now
		boundTickets(srvCfg, SessionLifetime, now)
		addr := serveTLS(t, srvCfg)
		cliCfg := ClientConfig("af1.akma.example", ca.Pool)
		cliCfg.MaxVersion = v
		cliCfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
		if st, err := dialTLS(addr, cliCfg); err != nil || st.DidResume || st.Version != v {
			t.Fatalf("%#04x first: %+v, %v", v, st.DidResume, err)
		}
		if st, err := dialTLS(addr, cliCfg); err != nil || !st.DidResume {
			t.Fatalf("%#04x second: resumed %v, %v", v, st.DidResume, err)
		}
		offset.Store(int64(SessionLifetime + time.Hour))
		if st, err := dialTLS(addr, cliCfg); err != nil || st.DidResume {
			t.Fatalf("%#04x after 25 hours: resumed %v, %v", v, st.DidResume, err)
		}
	}
}
