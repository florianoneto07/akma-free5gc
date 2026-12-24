// Package aanf requests K_AF from the AAnF with
// Naanf_AKMA_ApplicationKey_Get (TS 33.535 cl. 6.2.1 step 2; TS 29.535
// cl. 4.2.2.3), using the Naanf_AKMA client of the patched free5gc/openapi.
package aanf

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/florianoneto07/akma-free5gc/shared/akma/afid"
	"github.com/florianoneto07/akma-free5gc/shared/akma/codec"
	"github.com/florianoneto07/akma-free5gc/shared/akma/kdf"
	"github.com/free5gc/openapi"
	Naanf_AKMA "github.com/free5gc/openapi/aanf/AKMA"
	"github.com/free5gc/openapi/models"
)

// causeKAkmaNotPresent is the application error of TS 29.535 table
// 5.1.7.3-1 for an A-KID without K_AKMA.
const causeKAkmaNotPresent = "K_AKMA_NOT_PRESENT"

var (
	// ErrKeyNotAvailable reports that the AAnF has no K_AKMA for the A-KID.
	ErrKeyNotAvailable = errors.New("aanf: K_AKMA not present for the A-KID")
	// ErrUnavailable reports any other failure to obtain K_AF: the AAnF did
	// not authorize the AF, answered with another error or was not reached.
	ErrUnavailable = errors.New("aanf: K_AF not obtained")
	// ErrNotServed reports an A-KID that no AAnF, or no CAPIF core function,
	// of the configuration serves: the AF refuses it without a request
	// (TS 33.535 cl. 6.7; cl. 6.3 step 1). It is also an ErrKeyNotAvailable:
	// the AF has no K_AF for the A-KID.
	ErrNotServed error = notServed{}
)

type notServed struct{}

func (notServed) Error() string { return "A-KID not served by the configuration" }

func (notServed) Is(target error) bool { return target == ErrKeyNotAvailable }

// Key is the AKMA Application Key material of one A-KID.
type Key struct {
	KAf    kdf.Key
	Expiry time.Time
	Supi   string // never sent to the UE
	// Gpsi is the GPSI of the UE that the NEF gives, an external ID
	// (TS 33.535 cl. 6.3 step 5), or that the AAnF gives in place of the
	// SUPI, with AKMA_GPSI_Support (cl. 6.2.1 step 8); never sent to the UE.
	Gpsi string
}

// Client requests K_AF from the AAnF.
type Client struct {
	api         *Naanf_AKMA.APIClient
	anonymous   bool
	gpsiSupport bool
}

// New returns a client of the AAnF at apiRoot. With anonymous, the requests
// carry anonInd: the AAnF answers without the SUPI
// (Naanf_AKMA_ApplicationKey_AnonUser_Get, TS 33.535 cl. 6.2.2).
// nfInstanceID is the NF instance ID of the AF and aanfInstanceID the one of
// the AAnF, empty when unknown: the requests carry the User-Agent
// "AF-<NF Instance ID>" (TS 29.500 table 5.2.2.2-1) and the
// 3gpp-Sbi-NF-Peer-Info header, with srcinst and, when known, dstinst
// (cl. 5.2.3.2.21; table 5.2.3.2.1-1: "The HTTP client and server should
// include this header in every HTTP request and response messages").
func New(apiRoot string, anonymous bool, nfInstanceID, aanfInstanceID string) *Client {
	cfg := Naanf_AKMA.NewConfiguration()
	cfg.SetBasePath(apiRoot)
	cfg.SetUserAgent(openapi.NfAgent(models.NrfNfManagementNfType_AF, nfInstanceID))
	if info := openapi.NfPeerInfo(nfInstanceID, aanfInstanceID); info != "" {
		cfg.AddDefaultHeader(openapi.HeaderNfPeerInfo, info)
	}
	return &Client{api: Naanf_AKMA.NewAPIClient(cfg), anonymous: anonymous}
}

// WithGpsiSupport makes the requests negotiate AKMA_GPSI_Support, feature 1
// of TS 29.535 table 5.1.8-1 (TS 29.500 cl. 6.6.2): an AAnF whose local
// policy gives this AF the GPSI answers with the GPSI in place of the SUPI
// (TS 33.535 cl. 6.2.1 step 8). It returns c.
func (c *Client) WithGpsiSupport(on bool) *Client {
	c.gpsiSupport = on
	return c
}

// ApplicationKey requests the K_AF of aKid for the AF_ID id: one AF has an
// AF_ID per Ua* security protocol, and so per profile and TLS cipher suite
// (TS 33.220 H.3). The afId is sent in transport form and the aKId exactly
// as received from the UE.
func (c *Client) ApplicationKey(ctx context.Context, id afid.AfID, aKid string) (Key, error) {
	req := &Naanf_AKMA.GetAKMAAPPKeyMaterialRequest{}
	body := models.AkmaAfKeyRequest{AfId: id.Transport(), AKId: aKid, AnonInd: c.anonymous}
	if c.gpsiSupport {
		body.SuppFeat = "1"
	}
	req.SetAkmaAfKeyRequest(body)
	rsp, err := c.api.RetrieveTheAKMAApplicationKeyMaterialCollectionApi.GetAKMAAPPKeyMaterial(ctx, req)
	if err != nil {
		return Key{}, classify(err)
	}
	if rsp.NoContent {
		// Allowed by TS 29.535 cl. 4.2.2.3.2; the AAnF of this repository
		// never sends it.
		return Key{}, fmt.Errorf("%w: 204 No Content", ErrUnavailable)
	}
	d := rsp.AkmaAfKeyData
	kaf, err := codec.ParseHexKey(d.Kaf)
	if err != nil {
		return Key{}, fmt.Errorf("%w: kaf: %v", ErrUnavailable, err)
	}
	if d.Expiry == nil {
		return Key{}, fmt.Errorf("%w: expiry missing", ErrUnavailable)
	}
	return Key{KAf: kaf, Expiry: *d.Expiry, Supi: d.Supi, Gpsi: d.Gpsi}, nil
}

// classify maps an error answer of the AAnF to ErrKeyNotAvailable or
// ErrUnavailable.
func classify(err error) error {
	var apiErr openapi.GenericOpenAPIError
	if !errors.As(err, &apiErr) {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	cause := ""
	if opErr, ok := apiErr.Model().(Naanf_AKMA.OperationError); ok {
		cause = opErr.ProblemDetails.Cause
	}
	if apiErr.ErrorStatus == 403 && cause == causeKAkmaNotPresent {
		return ErrKeyNotAvailable
	}
	if cause != "" {
		return fmt.Errorf("%w: AAnF answered %d %s", ErrUnavailable, apiErr.ErrorStatus, cause)
	}
	return fmt.Errorf("%w: AAnF answered %d", ErrUnavailable, apiErr.ErrorStatus)
}
