package processor

import (
	"context"
	"regexp"
	"strconv"

	"github.com/florianoneto07/akma-free5gc/free5gc/aanf/pkg/app"
	"github.com/florianoneto07/akma-free5gc/free5gc/aanf/pkg/factory"
)

type ProcessorAanf interface {
	app.App
}

// Processor implements the Naanf_AKMA service operations.
type Processor struct {
	ProcessorAanf

	// Refresher asks for the refresh of K_AKMA; nil disables it.
	Refresher KAkmaRefresher
	// Gpsi obtains the GPSI of a UE from the UDM; nil gives no GPSI.
	Gpsi GpsiSource
}

// GpsiSource obtains from the UDM the GPSI of a UE for an AF (TS 33.535
// cl. 6.2.1 steps 3 and 4).
type GpsiSource interface {
	GpsiOf(ctx context.Context, supi, afId string) (string, error)
}

func NewProcessor(aanf ProcessorAanf) (*Processor, error) {
	return &Processor{ProcessorAanf: aanf}, nil
}

// featureAkmaGpsiSupport is the number of AKMA_GPSI_Support in TS 29.535
// table 5.1.8-1.
const featureAkmaGpsiSupport = 1

// suppFeatPattern is the SupportedFeatures pattern of TS 29.571.
var suppFeatPattern = regexp.MustCompile(`^[A-Fa-f0-9]*$`)

// hasFeature tells whether the SupportedFeatures string s has feature n:
// the last character holds the features 1 to 4, from its lowest bit
// (TS 29.571 table 5.2.2-1).
func hasFeature(s string, n int) bool {
	i := len(s) - 1 - (n-1)/4
	if i < 0 {
		return false
	}
	v, err := strconv.ParseUint(s[i:i+1], 16, 8)
	return err == nil && v&(1<<((n-1)%4)) != 0
}

// negotiatedFeatures returns the features supported by both sides when the
// consumer asked for feature negotiation (TS 29.500 cl. 6.6.2), or "" when
// it did not. The AAnF supports AKMA_GPSI_Support only
// (factory.AanfSupportedFeatures).
func negotiatedFeatures(requested string) string {
	if requested == "" {
		return ""
	}
	if hasFeature(requested, featureAkmaGpsiSupport) {
		return factory.AanfSupportedFeatures
	}
	return "0"
}
