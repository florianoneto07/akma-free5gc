// Package selection chooses, from the A-KID, where the AF requests K_AF
// (TS 33.535 cl. 4.4.2: "AKMA AF shall be able to identify the AAnF serving
// the UE from the A-KID"): inside the operator network, the AAnF that serves
// the Routing Indicator of the A-KID (cl. 6.7); outside it, the CAPIF core
// function of the home network of the A-KID, and through it the NEF
// (cl. 6.3 step 1). An A-KID that no entry serves is refused without a
// request, with aanf.ErrNotServed.
package selection

import (
	"context"
	"fmt"
	"strings"

	"github.com/florianoneto07/akma-free5gc/af/af/internal/aanf"
	"github.com/florianoneto07/akma-free5gc/af/af/internal/logger"
	"github.com/florianoneto07/akma-free5gc/shared/akma/afid"
	"github.com/florianoneto07/akma-free5gc/shared/akma/akid"
)

// Provider obtains K_AF: the client of an AAnF or of a NEF.
type Provider interface {
	ApplicationKey(ctx context.Context, id afid.AfID, aKid string) (aanf.Key, error)
}

// ByRoutingIndicator selects the AAnF by the Routing Indicator of the
// A-KID: "Internal AFs, the NEF and the AUSF shall select the same AAnF set
// based on the UE's Routing Indicator" (TS 33.535 cl. 6.7).
type ByRoutingIndicator struct {
	opts    akid.Options
	entries []ridEntry
}

type ridEntry struct {
	name     string
	rids     map[akid.RID]bool
	provider Provider
}

// NewByRoutingIndicator returns an empty selection; o reads the A-KIDs.
func NewByRoutingIndicator(o akid.Options) *ByRoutingIndicator {
	return &ByRoutingIndicator{opts: o}
}

// Add appends the AAnF p, named name in the log, which serves rids.
func (s *ByRoutingIndicator) Add(name string, p Provider, rids []akid.RID) {
	e := ridEntry{name: name, rids: make(map[akid.RID]bool, len(rids)), provider: p}
	for _, r := range rids {
		e.rids[r] = true
	}
	s.entries = append(s.entries, e)
}

// Source names where the selection obtains K_AF, for the log.
func (s *ByRoutingIndicator) Source() string { return "the AAnF" }

// ApplicationKey requests the K_AF of aKid at the AAnF of its Routing
// Indicator. The default Routing Indicator, "0" (TS 23.003 cl. 2.2B), goes to
// the first AAnF: "the AAnF NF consumer can select any AAnF instance within
// the home network of the UE" (TS 33.535 cl. 6.7). Every digit of a Routing
// Indicator is significant: "012" is not "12".
func (s *ByRoutingIndicator) ApplicationKey(ctx context.Context, id afid.AfID, aKid string) (aanf.Key, error) {
	a, err := akid.Parse(aKid, s.opts)
	if err != nil {
		return aanf.Key{}, fmt.Errorf("%w: %v", aanf.ErrUnavailable, err)
	}
	for _, e := range s.entries {
		if a.RID == akid.DefaultRID || e.rids[a.RID] {
			logger.ConsumerLog.Debugf("A-KID %s: Routing Indicator %s, AAnF %s", aKid, a.RID, e.name)
			return e.provider.ApplicationKey(ctx, id, aKid)
		}
	}
	return aanf.Key{}, fmt.Errorf("%w: no AAnF for the Routing Indicator %s", aanf.ErrNotServed, a.RID)
}

// ByDomain selects, outside the operator network, the CAPIF core function,
// and through it the NEF, by the realm of the A-KID, the Home Network
// Identifier (TS 33.535 cl. 6.1): "the AF discovers the HPLMN of the UE based
// on the A-KID" (cl. 6.3 step 1).
type ByDomain struct {
	opts     akid.Options
	entries  map[string]Provider
	ordering []string
}

// NewByDomain returns an empty selection; o reads the A-KIDs.
func NewByDomain(o akid.Options) *ByDomain {
	return &ByDomain{opts: o, entries: make(map[string]Provider)}
}

// Add gives the A-KIDs of the realm domain to p. Realms are compared without
// regard to case, as DNS names.
func (s *ByDomain) Add(domain string, p Provider) {
	d := strings.ToLower(domain)
	if _, ok := s.entries[d]; !ok {
		s.ordering = append(s.ordering, d)
	}
	s.entries[d] = p
}

// Domains returns the realms of the selection, in the order of Add.
func (s *ByDomain) Domains() []string {
	return append([]string(nil), s.ordering...)
}

// Source names where the selection obtains K_AF, for the log.
func (s *ByDomain) Source() string { return "the NEF" }

// ApplicationKey requests the K_AF of aKid through the NEF of its home
// network.
func (s *ByDomain) ApplicationKey(ctx context.Context, id afid.AfID, aKid string) (aanf.Key, error) {
	a, err := akid.Parse(aKid, s.opts)
	if err != nil {
		return aanf.Key{}, fmt.Errorf("%w: %v", aanf.ErrUnavailable, err)
	}
	p, ok := s.entries[strings.ToLower(a.Realm)]
	if !ok {
		return aanf.Key{}, fmt.Errorf("%w: no CAPIF core function for the home network %s", aanf.ErrNotServed,
			a.Realm)
	}
	return p.ApplicationKey(ctx, id, aKid)
}
