package consumer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/florianoneto07/akma-free5gc/free5gc/aanf/internal/logger"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	Nnrf_NFDiscovery "github.com/free5gc/openapi/nrf/NFDiscovery"
	"github.com/free5gc/openapi/oauth"
	Nudm_SDM "github.com/free5gc/openapi/udm/SubscriberDataManagement"
	Nudm_UEContextManagement "github.com/free5gc/openapi/udm/UEContextManagement"
	"github.com/free5gc/util/validator"
)

// The outcomes of the GPSI request to the UDM (TS 29.503 cl. 5.2.2.2.10),
// for the answer of the AAnF to the AF.
var (
	// ErrNoGpsi: the UDM has no valid GPSI of the UE for the AF: an answer
	// without "gpsi", 404, or 403 AF_NOT_ALLOWED.
	ErrNoGpsi = errors.New("no GPSI")
	// ErrUdmRefused: another 4xx answer of the UDM.
	ErrUdmRefused = errors.New("refused by the UDM")
	// ErrUdmServerError: a 5xx or 429 answer of the UDM (TS 29.500
	// cl. 6.4.2.1).
	ErrUdmServerError = errors.New("server error of the UDM")
	// ErrUdmNoAnswer: no answer from the UDM.
	ErrUdmNoAnswer = errors.New("no answer from the UDM")
)

type nudmService struct {
	consumer *Consumer

	mu     sync.Mutex
	udmUri string // apiRoot of the UDM discovered at the NRF
	udmId  string // its NF instance ID
	// sdm is the UDM with Nudm_SDM found at the NRF, kept during the
	// validity period of the search result (TS 29.510 cl. 5.3.2.2.1).
	sdm sdmUdm
}

type sdmUdm struct {
	uri, id string
	expires time.Time
}

// TriggerAuth asks the UDM for a primary (re-)authentication of supi with
// Nudm_UECM_AuthTrigger (TS 29.503 cl. 5.3.2.16), which gives a new K_AKMA
// (TS 33.535 cl. 6.4.4). It returns nil when the UDM accepted the request.
func (s *nudmService) TriggerAuth(supi string) error {
	uri, udmId, err := s.discoverUdm()
	if err != nil {
		return err
	}
	ctx, err := s.tokenCtx(models.ServiceName_NUDM_UECM, models.NrfNfManagementNfType_UDM)
	if err != nil {
		return err
	}

	self := s.consumer.Context().NfId
	cfg := Nudm_UEContextManagement.NewConfiguration()
	cfg.SetBasePath(uri)
	// TS 29.500 table 5.2.2.2-1 and cl. 5.2.3.2.21.
	cfg.SetUserAgent(openapi.NfAgent(models.NrfNfManagementNfType_AANF, self))
	if info := openapi.NfPeerInfo(self, udmId); info != "" {
		cfg.AddDefaultHeader(openapi.HeaderNfPeerInfo, info)
	}
	client := Nudm_UEContextManagement.NewAPIClient(cfg)

	var req Nudm_UEContextManagement.AuthTriggerRequest
	req.SetUeId(supi)
	req.SetAuthTriggerInfo(models.AuthTriggerInfo{Supi: supi})
	if _, err = client.TriggerThePrimaryReAuthenticationApi.AuthTrigger(ctx, &req); err != nil {
		var apiError openapi.GenericOpenAPIError
		if !errors.As(err, &apiError) {
			// The UDM may have moved: discover it again next time.
			s.mu.Lock()
			s.udmUri, s.udmId = "", ""
			s.mu.Unlock()
			return fmt.Errorf("Nudm_UECM_AuthTrigger at %s: %w", uri, err)
		}
		if v, ok := apiError.Model().(Nudm_UEContextManagement.AuthTriggerError); ok {
			return fmt.Errorf("%d %s (%s)", apiError.ErrorStatus, v.ProblemDetails.Cause, v.ProblemDetails.Detail)
		}
		return fmt.Errorf("%d", apiError.ErrorStatus)
	}
	return nil
}

// discoverUdm returns the apiRoot and the NF instance ID of a UDM that offers
// nudm-uecm, discovered at the NRF (TS 29.510 cl. 5.3.2.2) once and then
// kept.
func (s *nudmService) discoverUdm() (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.udmUri != "" {
		return s.udmUri, s.udmId, nil
	}

	ctx, err := s.tokenCtx(models.ServiceName_NNRF_DISC, models.NrfNfManagementNfType_NRF)
	if err != nil {
		return "", "", err
	}
	self := s.consumer.Context().NfId
	cfg := Nnrf_NFDiscovery.NewConfiguration()
	cfg.SetBasePath(s.consumer.Context().NrfUri)
	// TS 29.500 table 5.2.2.2-1 and cl. 5.2.3.2.21.
	cfg.SetUserAgent(openapi.NfAgent(models.NrfNfManagementNfType_AANF, self))
	if info := openapi.NfPeerInfo(self, ""); info != "" {
		cfg.AddDefaultHeader(openapi.HeaderNfPeerInfo, info)
	}
	client := Nnrf_NFDiscovery.NewAPIClient(cfg)

	target := models.NrfNfManagementNfType_UDM
	requester := models.NrfNfManagementNfType_AANF
	param := Nnrf_NFDiscovery.SearchNFInstancesRequest{
		TargetNfType:    &target,
		RequesterNfType: &requester,
		ServiceNames:    []models.ServiceName{models.ServiceName_NUDM_UECM},
	}
	res, err := client.NFInstancesStoreApi.SearchNFInstances(ctx, &param)
	if err != nil {
		return "", "", fmt.Errorf("UDM discovery: %w", err)
	}
	profile, uri, err := openapi.GetServiceNfProfileAndUri(res.SearchResult.NfInstances, models.ServiceName_NUDM_UECM)
	if err != nil {
		return "", "", fmt.Errorf("UDM discovery: %w", err)
	}
	logger.AkmaLog.Infof("UDM for Nudm_UECM_AuthTrigger: %s (discovered at the NRF)", uri)
	s.udmUri, s.udmId = uri, profile.NfInstanceId
	return uri, s.udmId, nil
}

// tokenCtx returns a context with an access token of the NRF for scope when
// OAuth2 is required (TS 33.501 cl. 13.4.1), and context.Background
// otherwise.
func (s *nudmService) tokenCtx(scope models.ServiceName, target models.NrfNfManagementNfType) (
	context.Context, error,
) {
	self := s.consumer.Context()
	if !self.RequiresOAuth2() {
		return context.Background(), nil
	}
	ctx, _, err := oauth.GetTokenCtx(models.NrfNfManagementNfType_AANF, target, self.NfId, self.NrfUri,
		string(scope))
	if err != nil {
		return nil, fmt.Errorf("access token for %s: %w", scope, err)
	}
	return ctx, nil
}

// GpsiOf asks the UDM for the GPSI of supi for the AF with afId (TS 33.535
// cl. 6.2.1 steps 3 and 4), with the identifier translation of Nudm_SDM and
// the AF_ID in "af-id" (TS 29.503 cl. 5.2.2.2.10 and table 6.1.3.12.3.1-1).
// The error wraps ErrNoGpsi, ErrUdmRefused, ErrUdmServerError or
// ErrUdmNoAnswer, or tells that the UDM was not found.
func (s *nudmService) GpsiOf(ctx context.Context, supi, afId string) (string, error) {
	udm, err := s.sdmUdm()
	if err != nil {
		return "", err
	}
	tokenCtx, err := s.tokenCtx(models.ServiceName_NUDM_SDM, models.NrfNfManagementNfType_UDM)
	if err != nil {
		return "", err
	}
	if tok := tokenCtx.Value(openapi.ContextOAuth2); tok != nil {
		ctx = context.WithValue(ctx, openapi.ContextOAuth2, tok)
	}

	self := s.consumer.Context().NfId
	cfg := Nudm_SDM.NewConfiguration()
	cfg.SetBasePath(udm.uri)
	// TS 29.500 table 5.2.2.2-1 and cl. 5.2.3.2.21.
	cfg.SetUserAgent(openapi.NfAgent(models.NrfNfManagementNfType_AANF, self))
	if info := openapi.NfPeerInfo(self, udm.id); info != "" {
		cfg.AddDefaultHeader(openapi.HeaderNfPeerInfo, info)
	}
	client := Nudm_SDM.NewAPIClient(cfg)

	req := &Nudm_SDM.GetSupiOrGpsiRequest{}
	req.SetUeId(supi)
	req.SetAfId(afId)
	rsp, err := client.GPSIToSUPITranslationOrSUPIToGPSITranslationApi.GetSupiOrGpsi(ctx, req)
	if err != nil {
		var apiErr openapi.GenericOpenAPIError
		if !errors.As(err, &apiErr) {
			// The UDM may have moved: search again next time.
			s.mu.Lock()
			s.sdm = sdmUdm{}
			s.mu.Unlock()
			return "", fmt.Errorf("%w at %s: %v", ErrUdmNoAnswer, udm.uri, err)
		}
		cause := ""
		if v, ok := apiErr.Model().(Nudm_SDM.GetSupiOrGpsiError); ok {
			cause = v.ProblemDetails.Cause
		}
		status := apiErr.ErrorStatus
		switch {
		case status == http.StatusNotFound,
			status == http.StatusForbidden && cause == "AF_NOT_ALLOWED":
			return "", fmt.Errorf("%w: %d %s from the UDM", ErrNoGpsi, status, cause)
		case status >= 500 || status == http.StatusTooManyRequests:
			return "", fmt.Errorf("%w: %d %s", ErrUdmServerError, status, cause)
		default:
			return "", fmt.Errorf("%w: %d %s", ErrUdmRefused, status, cause)
		}
	}
	gpsi := rsp.IdTranslationResult.Gpsi
	if !validator.IsValidGpsi(gpsi) {
		return "", fmt.Errorf("%w: the UDM answered without a valid GPSI", ErrNoGpsi)
	}
	return gpsi, nil
}

// sdmUdm returns the UDM with Nudm_SDM found at the NRF, and reuses the
// result while it is valid (TS 29.510 cl. 5.3.2.2.1).
func (s *nudmService) sdmUdm() (sdmUdm, error) {
	s.mu.Lock()
	found := s.sdm
	s.mu.Unlock()
	if found.uri != "" && time.Now().Before(found.expires) {
		return found, nil
	}

	ctx, err := s.tokenCtx(models.ServiceName_NNRF_DISC, models.NrfNfManagementNfType_NRF)
	if err != nil {
		return sdmUdm{}, err
	}
	self := s.consumer.Context().NfId
	cfg := Nnrf_NFDiscovery.NewConfiguration()
	cfg.SetBasePath(s.consumer.Context().NrfUri)
	cfg.SetUserAgent(openapi.NfAgent(models.NrfNfManagementNfType_AANF, self))
	if info := openapi.NfPeerInfo(self, ""); info != "" {
		cfg.AddDefaultHeader(openapi.HeaderNfPeerInfo, info)
	}
	client := Nnrf_NFDiscovery.NewAPIClient(cfg)

	target := models.NrfNfManagementNfType_UDM
	requester := models.NrfNfManagementNfType_AANF
	param := Nnrf_NFDiscovery.SearchNFInstancesRequest{
		TargetNfType:    &target,
		RequesterNfType: &requester,
		ServiceNames:    []models.ServiceName{models.ServiceName_NUDM_SDM},
	}
	res, err := client.NFInstancesStoreApi.SearchNFInstances(ctx, &param)
	if err != nil {
		return sdmUdm{}, fmt.Errorf("UDM discovery: %w", err)
	}
	profile, uri, err := openapi.GetServiceNfProfileAndUri(res.SearchResult.NfInstances, models.ServiceName_NUDM_SDM)
	if err != nil {
		return sdmUdm{}, fmt.Errorf("UDM discovery: %w", err)
	}
	found = sdmUdm{
		uri: uri, id: profile.NfInstanceId,
		expires: time.Now().Add(time.Duration(res.SearchResult.ValidityPeriod) * time.Second),
	}
	s.mu.Lock()
	s.sdm = found
	s.mu.Unlock()
	logger.AkmaLog.Infof("UDM for the GPSI (Nudm_SDM): %s (discovered at the NRF)", uri)
	return found, nil
}
