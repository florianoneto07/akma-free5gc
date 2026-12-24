package selection

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/florianoneto07/akma-free5gc/af/af/internal/aanf"
	"github.com/florianoneto07/akma-free5gc/shared/akma/afid"
	"github.com/florianoneto07/akma-free5gc/shared/akma/akid"
	"github.com/florianoneto07/akma-free5gc/shared/akma/kdf"
)

// provider records the A-KIDs it is asked for.
type provider struct {
	name  string
	aKids []string
}

func (p *provider) ApplicationKey(_ context.Context, _ afid.AfID, aKid string) (aanf.Key, error) {
	p.aKids = append(p.aKids, aKid)
	return aanf.Key{KAf: kdf.Key{1}, Expiry: time.Now().Add(time.Hour)}, nil
}

var testAfID = afid.AfID{FQDN: "af1.akma.example", Protocol: afid.UaStarDigest}

func aKid(t *testing.T, rid, realm string) string {
	t.Helper()
	s, err := akid.AKID{RID: akid.RID(rid), ATID: kdf.Key{9}, Realm: realm}.Format(akid.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const home = "5gc.mnc093.mcc208.3gppnetwork.org"

// TestByRoutingIndicator: the AAnF of the Routing Indicator of the A-KID,
// every digit significant; the default Routing Indicator "0" to the first
// AAnF; any other refused without a request (TS 33.535 cl. 6.7; TS 23.003
// cl. 2.2B).
func TestByRoutingIndicator(t *testing.T) {
	a, b := &provider{name: "a"}, &provider{name: "b"}
	s := NewByRoutingIndicator(akid.DefaultOptions())
	s.Add("a", a, []akid.RID{"0000", "012"})
	s.Add("b", b, []akid.RID{"12", "7"})
	for _, c := range []struct {
		rid  string
		want *provider
	}{
		{"0000", a}, {"012", a}, {"12", b}, {"7", b}, {"0", a},
	} {
		a.aKids, b.aKids = nil, nil
		k := aKid(t, c.rid, home)
		if _, err := s.ApplicationKey(context.Background(), testAfID, k); err != nil {
			t.Fatalf("RID %s: %v", c.rid, err)
		}
		if len(c.want.aKids) != 1 || c.want.aKids[0] != k || len(a.aKids)+len(b.aKids) != 1 {
			t.Fatalf("RID %s: a %v, b %v", c.rid, a.aKids, b.aKids)
		}
	}
	a.aKids, b.aKids = nil, nil
	for _, rid := range []string{"0012", "00", "99"} {
		_, err := s.ApplicationKey(context.Background(), testAfID, aKid(t, rid, home))
		if !errors.Is(err, aanf.ErrNotServed) || !errors.Is(err, aanf.ErrKeyNotAvailable) {
			t.Fatalf("RID %s: err = %v", rid, err)
		}
	}
	if len(a.aKids)+len(b.aKids) != 0 {
		t.Fatalf("a request for an A-KID not served: a %v, b %v", a.aKids, b.aKids)
	}
	if _, err := s.ApplicationKey(context.Background(), testAfID, "not-an-akid"); !errors.Is(err, aanf.ErrUnavailable) {
		t.Fatalf("malformed A-KID: err = %v", err)
	}
	if s.Source() != "the AAnF" {
		t.Fatalf("Source() = %q", s.Source())
	}
}

// TestByDomain: the CAPIF core function of the realm of the A-KID, without
// regard to case; another realm refused without a request (TS 33.535
// cl. 6.3 step 1).
func TestByDomain(t *testing.T) {
	p1, p2 := &provider{name: "p1"}, &provider{name: "p2"}
	s := NewByDomain(akid.DefaultOptions())
	s.Add(home, p1)
	s.Add("Operator.com", p2)
	if d := s.Domains(); len(d) != 2 || d[0] != home || d[1] != "operator.com" {
		t.Fatalf("Domains() = %v", d)
	}
	for _, c := range []struct {
		realm string
		want  *provider
	}{
		{home, p1}, {"5GC.MNC093.mcc208.3gppnetwork.org", p1}, {"operator.com", p2},
	} {
		p1.aKids, p2.aKids = nil, nil
		if _, err := s.ApplicationKey(context.Background(), testAfID, aKid(t, "0000", c.realm)); err != nil {
			t.Fatalf("realm %s: %v", c.realm, err)
		}
		if len(c.want.aKids) != 1 || len(p1.aKids)+len(p2.aKids) != 1 {
			t.Fatalf("realm %s: p1 %v, p2 %v", c.realm, p1.aKids, p2.aKids)
		}
	}
	p1.aKids, p2.aKids = nil, nil
	_, err := s.ApplicationKey(context.Background(), testAfID, aKid(t, "7", "5gc.mnc410.mcc310.3gppnetwork.org"))
	if !errors.Is(err, aanf.ErrNotServed) || len(p1.aKids)+len(p2.aKids) != 0 {
		t.Fatalf("another home network: err = %v, p1 %v, p2 %v", err, p1.aKids, p2.aKids)
	}
	if s.Source() != "the NEF" {
		t.Fatalf("Source() = %q", s.Source())
	}
}
