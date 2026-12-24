package sbi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/oam"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/util"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/capif/AEFSecurity"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/sbitls"
)

// revokedInvokerKey keeps, in the gin context, the API invoker of a
// revocation by OAM, for the log of the refusals.
const revokedInvokerKey = "ccf-revoked-invoker"

// logRevocationRefusal logs each refused revocation, with the reason.
func logRevocationRefusal(c *gin.Context) {
	c.Next()
	v, _ := c.Get(util.ProblemKey)
	pd, ok := v.(*models.ProblemDetails)
	if !ok {
		return
	}
	id := c.Param("apiInvokerId")
	if v, ok := c.Get(revokedInvokerKey); ok {
		id, _ = v.(string)
	}
	logger.CapifLog.Warnf("Revocation of API invoker %q refused: %s", id, refusalReason(pd))
}

// revokingProvider answers 403 unless the client of the internal interface is
// an API provider, by the NF instance of its client certificate (TS 33.122
// cl. 6.6): Revoke_Authorization is for the APIs "exposed by the calling API
// exposing function" (TS 29.222 cl. 5.6.2.5.1).
func (s *Server) revokingProvider(c *gin.Context) (factory.Provider, bool) {
	p, ok := s.clientProvider(c)
	if !ok {
		forbidden(c, "the client certificate of an API provider is required")
	}
	return p, ok
}

// checkSecurityNotification checks the SecurityNotification of a revocation
// (TS 29.222 table 8.5.4.2.5-1): its API invoker is the one of the URI, with
// at least one API identifier (minItems 1) and a cause.
func checkSecurityNotification(n *models.CapifSecurityNotification, id string) *models.ProblemDetails {
	problem := func(cause, param, reason string) *models.ProblemDetails {
		return util.Problem(http.StatusBadRequest, cause, "", util.Param(param, reason))
	}
	switch {
	case n.ApiInvokerId == "":
		return problem(util.CauseMandatoryIEMissing, "/apiInvokerId", "missing")
	case n.ApiInvokerId != id:
		return problem(util.CauseMandatoryIEIncorrect, "/apiInvokerId", "not the API invoker of the URI")
	case len(n.ApiIds) == 0:
		return problem(util.CauseMandatoryIEMissing, "/apiIds", "missing")
	case n.Cause == "":
		return problem(util.CauseMandatoryIEMissing, "/cause", "missing")
	}
	for i, apiId := range n.ApiIds {
		if apiId == "" {
			return problem(util.CauseMandatoryIEIncorrect, fmt.Sprintf("/apiIds/%d", i), "empty")
		}
	}
	return nil
}

// HTTPRevokeForAPIs is Revoke_Authorization for some service APIs: POST .../
// trustedInvokers/{apiInvokerId}/delete, with a SecurityNotification
// (TS 29.222 cl. 5.6.2.5.2 and 8.5.2.3.4.3; TS 23.222 cl. 8.23.3), from an
// API exposing function of the API provider of the client certificate. The
// APIs are published with an AEF profile of that provider, or of the aefId
// when present. The CCF revokes them, answers 204, then notifies the API
// invoker and API_INVOKER_AUTHORIZATION_REVOKED.
func (s *Server) HTTPRevokeForAPIs(c *gin.Context) {
	ctx := s.Context()
	id := c.Param("apiInvokerId")
	p, ok := s.revokingProvider(c)
	if !ok {
		return
	}
	var req models.CapifSecurityNotification
	if !readJSON(c, &req) {
		return
	}
	if pd := checkSecurityNotification(&req, id); pd != nil {
		util.WriteProblem(c, pd)
		return
	}
	if _, ok := ctx.Invoker(id); !ok {
		util.WriteProblem(c, util.Problem(http.StatusNotFound, "", "unknown API invoker"))
		return
	}
	aefIds := p.AefIds
	if req.AefId != "" {
		if !slices.Contains(p.AefIds, req.AefId) {
			forbidden(c, "the API exposing function is of another API provider")
			return
		}
		aefIds = []string{req.AefId}
	}
	target, api := ctx.TargetOfApiIds(aefIds, req.ApiIds)
	if target == nil {
		forbidden(c, "the API "+api+" is not exposed by the API exposing functions of the client")
		return
	}
	rev, ok := ctx.Revoke(id, target, false)
	if !ok {
		util.WriteProblem(c, util.Problem(http.StatusNotFound, "", "unknown API invoker"))
		return
	}
	c.Status(http.StatusNoContent)
	for _, aef := range target.Aefs() {
		logger.CapifLog.Infof("Authorization of API invoker %s revoked for %s at the request of AEF %s, cause %s",
			id, rev.ApiIdList(aef), aef, req.Cause)
	}
	ctx.NotifyRevocation(rev, req.Cause)
	ctx.RevocationEvent(rev)
}

// HTTPRevokeAll is Revoke_Authorization for every service API: DELETE .../
// trustedInvokers/{apiInvokerId} (TS 29.222 cl. 5.6.2.5.2 and 8.5.2.3.3.2),
// from an API exposing function of the API provider of the client
// certificate. The CCF revokes the APIs published with an AEF profile of that
// provider, with the cause UNEXPECTED_REASON, and deletes the resource, the
// security context; it answers 204, then notifies the API invoker and
// API_INVOKER_AUTHORIZATION_REVOKED. The items of the AEFs of other providers
// go with the resource, without a revocation.
func (s *Server) HTTPRevokeAll(c *gin.Context) {
	ctx := s.Context()
	id := c.Param("apiInvokerId")
	p, ok := s.revokingProvider(c)
	if !ok {
		return
	}
	if _, ok := ctx.Invoker(id); !ok {
		util.WriteProblem(c, util.Problem(http.StatusNotFound, "", "unknown API invoker"))
		return
	}
	target := ctx.TargetOfAefs(p.AefIds)
	rev, ok := ctx.Revoke(id, target, true)
	if !ok {
		util.WriteProblem(c, util.Problem(http.StatusNotFound, "", "unknown API invoker"))
		return
	}
	c.Status(http.StatusNoContent)
	cause := models.CapifCause_UNEXPECTED_REASON
	for _, aef := range target.Aefs() {
		logger.CapifLog.Infof("Authorization of API invoker %s revoked for %s at the request of AEF %s, cause %s",
			id, rev.ApiIdList(aef), aef, cause)
	}
	logger.CapifLog.Infof("Security context of API invoker %s deleted at the request of API provider %s", id, p.Name)
	if len(target) == 0 {
		// A SecurityNotification names at least one API (minItems 1).
		logger.CapifLog.Warnf("Revocation not notified to API invoker %s: no API published by API provider %s",
			id, p.Name)
		return
	}
	ctx.NotifyRevocation(rev, cause)
	ctx.RevocationEvent(rev)
}

// apiManagementClient answers 403 unless the client certificate is the one
// of the API management function of an API provider, by its NF instance
// (TS 33.122 cl. 6.6; TS 23.222 cl. 6.3.6).
func (s *Server) apiManagementClient(c *gin.Context) (factory.Provider, bool) {
	cert := sbitls.PeerCertificate(c.Request.TLS)
	if cert == nil {
		forbidden(c, "the client certificate of an API management function is required")
		return factory.Provider{}, false
	}
	nf, err := sbitls.NfInstanceId(cert)
	if err != nil {
		forbidden(c, "the client certificate has no NF instance")
		return factory.Provider{}, false
	}
	p, ok := s.Config().ProviderOfApiManagementInstance(nf)
	if !ok {
		forbidden(c, "the client certificate is of no API management function")
	}
	return p, ok
}

// HTTPOamRevocation is the revocation decided by the CCF (TS 23.222
// cl. 8.23.4), asked by the operator through the API management function of
// an API provider on CAPIF-5: POST /ccf-oam/v1/revocations, an operation of
// the CCF outside the CAPIF APIs. For each API exposing function of the APIs,
// the CCF sends Revoke_Authorization (TS 29.222 cl. 6.2.2.3; steps 2 to 4);
// then it revokes them, even when an AEF did not answer 200 (step 5), answers
// 200 with the answer of each AEF, and notifies the API invoker (step 6) and
// API_INVOKER_AUTHORIZATION_REVOKED.
func (s *Server) HTTPOamRevocation(c *gin.Context) {
	ctx := s.Context()
	p, ok := s.apiManagementClient(c)
	if !ok {
		return
	}
	var req oam.Revocation
	if !readJSON(c, &req) {
		return
	}
	c.Set(revokedInvokerKey, req.ApiInvokerId)
	if req.ApiInvokerId == "" {
		util.WriteProblem(c, util.Problem(http.StatusBadRequest, util.CauseMandatoryIEMissing, "",
			util.Param("/apiInvokerId", "missing")))
		return
	}
	if req.ApiNames != nil && (len(req.ApiNames) == 0 || slices.Contains(req.ApiNames, "")) {
		util.WriteProblem(c, util.Problem(http.StatusBadRequest, util.CauseOptionalIEIncorrect, "",
			util.Param("/apiNames", "empty")))
		return
	}
	inv, ok := ctx.Invoker(req.ApiInvokerId)
	if !ok {
		util.WriteProblem(c, util.Problem(http.StatusNotFound, "", "unknown API invoker"))
		return
	}
	names := req.ApiNames
	if names == nil {
		// Every API of the profile that the provider published.
		profile, _ := s.Config().Profile(inv.Profile)
		published := ctx.PublishedApiNames(p.ApfId)
		for _, name := range profile.Apis {
			if slices.Contains(published, name) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			forbidden(c, "no API of the profile of the API invoker is published by API provider "+p.Name)
			return
		}
	}
	target, name := ctx.TargetOfApiNames(p.ApfId, names)
	if target == nil {
		forbidden(c, "the API "+name+" is not published by API provider "+p.Name)
		return
	}
	cause := models.CapifCause_UNEXPECTED_REASON
	answers := make([]oam.AefAnswer, 0, len(target))
	for _, aef := range target.Aefs() {
		answers = append(answers, s.revokeAtAef(c.Request.Context(), &models.CapifSecurityNotification{
			ApiInvokerId: inv.Id, AefId: aef, ApiIds: target.ApiIds(aef), Cause: cause,
		}))
	}
	rev, ok := ctx.Revoke(inv.Id, target, false)
	if !ok {
		util.WriteProblem(c, util.Problem(http.StatusNotFound, "", "unknown API invoker"))
		return
	}
	util.WriteJSON(c, http.StatusOK, oam.RevocationResult{ApiInvokerId: inv.Id, Aefs: answers})
	for _, a := range answers {
		answered := a.Error
		if a.Status != 0 {
			answered = strconv.Itoa(a.Status)
		}
		logger.CapifLog.Infof("Authorization of API invoker %s revoked for %s by OAM: AEF %s answered %s",
			inv.Id, rev.ApiIdList(a.AefId), a.AefId, answered)
	}
	ctx.NotifyRevocation(rev, cause)
	ctx.RevocationEvent(rev)
}

// revokeAtAef sends Revoke_Authorization to an API exposing function: POST
// {apiRoot}/aef-security/v1/revoke-authorization (TS 29.222 cl. 9.1.2A.3),
// with the apiRoot of the interface it published, once, with the TLS and the
// time of the notifications to the AEFs.
func (s *Server) revokeAtAef(ctx context.Context, n *models.CapifSecurityNotification) oam.AefAnswer {
	a := oam.AefAnswer{AefId: n.AefId}
	root, ok := s.Context().AefApiRoot(n.AefId)
	if !ok {
		a.Error = "no interface published by the AEF"
		return a
	}
	cfg := AEFSecurity.NewConfiguration()
	cfg.SetBasePath(root)
	cfg.SetHTTPClient(s.Context().AefClient())
	_, err := AEFSecurity.NewAPIClient(cfg).RevokeAuthorizationRequestApi.RevokeAuthServAPIs(ctx,
		&models.CapifRevokeAuthorizationReq{RevokeInfo: n, SupportedFeatures: "0"})
	var apiErr openapi.GenericOpenAPIError
	switch {
	case err == nil:
		a.Status = http.StatusOK
	case errors.As(err, &apiErr):
		a.Status = apiErr.ErrorStatus
	default:
		a.Error = strings.TrimSpace(err.Error())
	}
	return a
}
