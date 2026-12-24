package processor

import (
	"errors"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/gin-gonic/gin"

	aanf_context "github.com/florianoneto07/akma-free5gc/free5gc/aanf/internal/context"
	"github.com/florianoneto07/akma-free5gc/free5gc/aanf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/aanf/internal/sbi/consumer"
	"github.com/florianoneto07/akma-free5gc/free5gc/aanf/internal/util"
	"github.com/florianoneto07/akma-free5gc/shared/akma/afid"
	"github.com/florianoneto07/akma-free5gc/shared/akma/akid"
	"github.com/florianoneto07/akma-free5gc/shared/akma/codec"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/oauth"
	"github.com/free5gc/openapi/sbitls"
)

// RetrieveApplicationKey returns the K_AF of the requesting AF
// (Naanf_AKMA_ApplicationKey_Get and _AnonUser_Get, TS 29.535 cl. 4.2.2.3.2;
// TS 33.535 cl. 6.2.1, 6.2.2 and 6.3). The consumer, an AF or a NEF, is the NF
// instance of its client certificate; grant is what its access token gives,
// already verified, and nil without a token.
func (p *Processor) RetrieveApplicationKey(c *gin.Context, req *models.AkmaAfKeyRequest, grant *oauth.Grant) {
	aanfCtx := p.Context()

	if pd := validateAkmaAfKeyRequest(req); pd != nil {
		util.WriteProblem(c, pd)
		return
	}
	af, err := afid.Parse(req.AfId)
	if err != nil {
		util.WriteProblem(c, util.Problem(http.StatusBadRequest, util.CauseMandatoryIEIncorrect, "",
			util.Param("/afId", "expected \"<FQDN>.<Ua* security protocol id>\"")))
		return
	}
	id, err := akid.Parse(req.AKId, aanfCtx.AKidOptions)
	if err != nil {
		util.WriteProblem(c, util.Problem(http.StatusBadRequest, util.CauseMandatoryIEIncorrect, "",
			util.Param("/aKId", "not an A-KID \"rid<RID>.<label><A-TID>@<realm>\"")))
		return
	}

	// TS 33.535 cl. 6.2.1 step 2: the AAnF checks, with its local policy,
	// whether it can provide the service to the AF, and otherwise rejects
	// the procedure. Through a NEF, the request is processed in the same way
	// (cl. 6.3 step 3), with the AF_IDs accepted from that NEF. No application
	// error is defined for this case (TS 29.535 table 5.1.7.3-1): 403 without
	// cause. The source address is only for the log.
	instance, nfTypes := consumerOf(c)
	remote, _, _ := net.SplitHostPort(c.Request.RemoteAddr)
	viaNef := slices.Contains(nfTypes, string(models.NrfNfManagementNfType_NEF)) &&
		aanfCtx.NefPolicy.IsNef(instance) && (grant != nil || !aanfCtx.RequiresOAuth2())
	switch {
	case c.Request.TLS == nil:
		// The SBI over http, as in the test bench of free5GC: there is no
		// certificate, and the policy can only be the list of AF_IDs.
		if !aanfCtx.AfPolicy.Listed(af) {
			logger.AkmaLog.Warnf("AF at %s not authorized for AF_ID %s", remote, af.Transport())
			util.WriteProblem(c, util.Problem(http.StatusForbidden, "", "AF not authorized by local policy"))
			return
		}
	case viaNef && !aanfCtx.NefPolicy.Authorize(af, instance):
		logger.AkmaLog.Warnf("NEF %s at %s not authorized for AF_ID %s", instance, remote, af.Transport())
		util.WriteProblem(c, util.Problem(http.StatusForbidden, "", "AF_ID not accepted from this NEF"))
		return
	case !viaNef && !(slices.Contains(nfTypes, string(models.NrfNfManagementNfType_AF)) &&
		aanfCtx.AfPolicy.Authorize(af, instance)):
		logger.AkmaLog.Warnf("NF %s at %s not authorized for AF_ID %s", instance, remote, af.Transport())
		util.WriteProblem(c, util.Problem(http.StatusForbidden, "", "AF not authorized by local policy"))
		return
	}

	// TS 33.535 cl. 6.2.1 step 2: the K_AKMA identified by the A-KID.
	supi, err := aanfCtx.Store.Supi(id)
	if errors.Is(err, aanf_context.ErrKAkmaNotPresent) {
		logger.AkmaLog.Infof("K_AKMA not present for A-KID %s, requested by AF_ID %s", req.AKId, af.Transport())
		util.WriteProblem(c, util.Problem(http.StatusForbidden, util.CauseKAkmaNotPresent, ""))
		return
	}

	// TS 33.535 cl. 6.2.1 steps 3 and 4: the GPSI, from the UDM, for an AF
	// whose local policy gives it the GPSI. Not in the anonymous user access
	// (cl. 6.2.2), which gives no identity of the UE, nor through a NEF,
	// which gets the SUPI (cl. 4.2.1; cl. 6.3 step 4).
	gpsi := ""
	if !viaNef && !req.AnonInd && aanfCtx.AfPolicy.Gpsi(af) {
		var pd *models.ProblemDetails
		if gpsi, pd = p.gpsiFor(c, supi, af, req); pd != nil {
			util.WriteProblem(c, pd)
			return
		}
	}

	// The roaming status is not subscribed (TS 33.535 cl. 6.2.1 step 5 is not
	// implemented), so ROAMING_AKMA_SERVICE_DENIED is never returned. A K_AF
	// is always derivable when K_AKMA is present, so the "204 No Content" of
	// TS 29.535 cl. 4.2.2.3.2 is never returned either.
	supi, kaf, expiry, err := aanfCtx.Store.ApplicationKey(id, af, aanfCtx.KafLifetime, gpsi)
	if errors.Is(err, aanf_context.ErrKAkmaNotPresent) {
		logger.AkmaLog.Infof("K_AKMA not present for A-KID %s, requested by AF_ID %s", req.AKId, af.Transport())
		util.WriteProblem(c, util.Problem(http.StatusForbidden, util.CauseKAkmaNotPresent, ""))
		return
	}
	if err != nil {
		logger.AkmaLog.Errorf("K_AF derivation failed: %v", err)
		util.WriteProblem(c, util.Problem(http.StatusInternalServerError, util.CauseSystemFailure, ""))
		return
	}

	exp := expiry.UTC()
	rsp := models.AkmaAfKeyData{
		Kaf:      codec.HexKey(kaf),
		Expiry:   &exp,
		SuppFeat: negotiatedFeatures(req.SuppFeat),
	}
	// TS 29.535 cl. 4.2.2.3.2: without anonInd, the SUPI or, with
	// AKMA_GPSI_Support, the GPSI; the AF of the GPSI never gets the SUPI.
	// This follows TS 33.535 cl. 6.2.1 step 8 and TS 29.535 table 5.1.8-1,
	// and not table 5.1.4.3.2-2 NOTE 2, which leaves out "gpsi". With an
	// access token, the SUPI only with its scope (table 5.1.9-1).
	if gpsi != "" {
		rsp.Gpsi = gpsi
	} else if !req.AnonInd && (grant == nil || grant.Has(oauth.ScopeNaanfAkmaSupiAccess)) {
		rsp.Supi = supi
	}
	via := ""
	if viaNef {
		via = ", through the NEF at " + remote
	}
	switch {
	case rsp.Gpsi != "":
		via += ", with the GPSI " + rsp.Gpsi
	case rsp.Supi == "":
		via += ", without the SUPI"
	}
	logger.AkmaLog.Infof("K_AF of %s provided to AF_ID %s for A-KID %s, expires %s%s",
		supi, af.Transport(), req.AKId, exp.Format(time.RFC3339), via)
	util.WriteJSON(c, http.StatusOK, rsp)
	p.refreshKAkma(supi)
}

// gpsiFor obtains from the UDM the GPSI of supi for the AF with af, whose
// local policy gives it the GPSI (TS 33.535 cl. 6.2.1 steps 3 and 4). The
// "gpsi" attribute goes only with AKMA_GPSI_Support (TS 29.535
// table 5.1.8-1; TS 29.500 cl. 6.6.2), and the policy rules out the SUPI for
// this AF. Without the feature, or without a GPSI for the AF, the request is
// refused with 403 without cause, as a refusal of the local policy: no
// application error is defined for it (TS 29.535 table 5.1.7.3-1). A failure
// of the UDM: 502 INBOUND_SERVER_ERROR for a 5xx or 429 (TS 29.500
// cl. 6.4.2.1), 504 TIMED_OUT_REQUEST without an answer, 500 SYSTEM_FAILURE
// otherwise.
func (p *Processor) gpsiFor(c *gin.Context, supi string, af afid.AfID, req *models.AkmaAfKeyRequest) (
	string, *models.ProblemDetails,
) {
	if !hasFeature(req.SuppFeat, featureAkmaGpsiSupport) {
		logger.AkmaLog.Warnf("AF_ID %s gets the GPSI by local policy and did not negotiate AKMA_GPSI_Support: "+
			"request for A-KID %s refused", af.Transport(), req.AKId)
		return "", util.Problem(http.StatusForbidden, "",
			"the AF gets the GPSI by local policy: AKMA_GPSI_Support is required")
	}
	if p.Gpsi == nil {
		logger.AkmaLog.Errorf("No source of the GPSI for AF_ID %s", af.Transport())
		return "", util.Problem(http.StatusInternalServerError, util.CauseSystemFailure, "")
	}
	gpsi, err := p.Gpsi.GpsiOf(c.Request.Context(), supi, af.Transport())
	switch {
	case err == nil:
		logger.AkmaLog.Infof("GPSI of %s for AF_ID %s obtained from the UDM: %s", supi, af.Transport(), gpsi)
		return gpsi, nil
	case errors.Is(err, consumer.ErrNoGpsi):
		logger.AkmaLog.Warnf("No GPSI of %s for AF_ID %s, which gets the GPSI by local policy: %v: request refused",
			supi, af.Transport(), err)
		return "", util.Problem(http.StatusForbidden, "", "no GPSI of the UE for the AF")
	case errors.Is(err, consumer.ErrUdmServerError):
		logger.AkmaLog.Warnf("GPSI of %s for AF_ID %s not obtained: %v", supi, af.Transport(), err)
		return "", util.Problem(http.StatusBadGateway, util.CauseInboundServerError, "")
	case errors.Is(err, consumer.ErrUdmNoAnswer):
		logger.AkmaLog.Warnf("GPSI of %s for AF_ID %s not obtained: %v", supi, af.Transport(), err)
		return "", util.Problem(http.StatusGatewayTimeout, util.CauseTimedOutRequest, "")
	default:
		logger.AkmaLog.Errorf("GPSI of %s for AF_ID %s not obtained: %v", supi, af.Transport(), err)
		return "", util.Problem(http.StatusInternalServerError, util.CauseSystemFailure, "")
	}
}

// consumerOf returns the NF instance ID and the NF types of the client
// certificate of a request (TS 33.310 cl. 6.1.3c.3), empty without them.
func consumerOf(c *gin.Context) (string, []string) {
	cert := sbitls.PeerCertificate(c.Request.TLS)
	if cert == nil {
		return "", nil
	}
	instance, err := sbitls.NfInstanceId(cert)
	if err != nil {
		return "", nil
	}
	nfTypes, err := sbitls.NfTypes(cert)
	if err != nil {
		return instance, nil
	}
	return instance, nfTypes
}

// validateAkmaAfKeyRequest checks the mandatory attributes of TS 29.522
// table 5.14.5.3.2-1. "notifUri" belongs to the RoamingRestriction feature,
// which is not supported, and is ignored.
func validateAkmaAfKeyRequest(req *models.AkmaAfKeyRequest) *models.ProblemDetails {
	var missing []models.InvalidParam
	if req.AfId == "" {
		missing = append(missing, util.Param("/afId", "required"))
	}
	if req.AKId == "" {
		missing = append(missing, util.Param("/aKId", "required"))
	}
	if len(missing) > 0 {
		return util.Problem(http.StatusBadRequest, util.CauseMandatoryIEMissing, "", missing...)
	}
	if !suppFeatPattern.MatchString(req.SuppFeat) {
		return util.Problem(http.StatusBadRequest, util.CauseOptionalIEIncorrect, "",
			util.Param("/suppFeat", "not a SupportedFeatures string"))
	}
	return nil
}
