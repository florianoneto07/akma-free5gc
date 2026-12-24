package sbi

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"

	ccf_context "github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/context"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/oam"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/app"
	"github.com/free5gc/openapi/sbitls"
)

// API URIs of the CAPIF core function (TS 29.222 table 5.1-2): CAPIF-1e
// serves the API invokers, the internal interface the API provider functions
// and CAPIF-5 the API management functions.
const (
	invokerManagementPrefix = "/api-invoker-management/v1"
	discoverPrefix          = "/service-apis/v1"
	securityPrefix          = "/capif-security/v1"
	publishPrefix           = "/published-apis/v1"
)

type ServerCcf interface {
	app.App
}

type Server struct {
	ServerCcf

	external *http.Server
	internal *http.Server
	capif5   *http.Server
	// stapler keeps the OCSP response of the certificate of CAPIF-1e, for
	// the server of CAPIF-1e and the client of the notifications to the API
	// invokers.
	stapler        *sbitls.Stapler
	externalRouter *gin.Engine
	internalRouter *gin.Engine
	capif5Router   *gin.Engine
}

func NewServer(ccf ServerCcf) (*Server, error) {
	s := &Server{
		ServerCcf: ccf,
	}
	s.externalRouter = s.newExternalRouter()
	s.internalRouter = s.newInternalRouter()
	s.capif5Router = s.newCapif5Router()

	cert, err := s.capif1eCertificate()
	if err != nil {
		logger.InitLog.Errorf("Load the certificate of CAPIF-1e failed: %v", err)
		return nil, err
	}
	s.stapler = sbitls.NewStapler(cert, s.Context().CaCertificate(), logger.SBILog)
	tlsConfig := s.tlsConfig()
	// The notifications to the API invokers, with the certificate of
	// CAPIF-1e (TS 33.122 cl. 6.3.1.1).
	s.Context().SetNotificationTLS(ccf_context.SubscriberInvoker, s.invokerNotificationTLS())
	conf := s.Config().Configuration
	if conf.Internal.Tls() {
		// CAPIF-3/4 with the certificates of the operator (TS 33.122 cl. 6.6).
		if err = sbitls.Init(sbitls.Config{
			Certificate: conf.Internal.Certificate, Key: conf.Internal.Key, CA: conf.Internal.Ca, Logger: logger.SBILog,
		}); err != nil {
			logger.InitLog.Errorf("Load the certificate of the internal interface failed: %v", err)
			return nil, err
		}
		// The notifications to the AEFs and to the API management
		// functions, with the certificate of the internal interface
		// (TS 33.122 cl. 6.6).
		client := sbitls.Current().ClientTLSConfig()
		s.Context().SetNotificationTLS(ccf_context.SubscriberAef, client)
		s.Context().SetNotificationTLS(ccf_context.SubscriberApiManagement, client)
	}
	s.external = &http.Server{
		Addr:              conf.Capif1e.Addr(),
		Handler:           s.externalRouter,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(logger.SBILog.WriterLevel(logrus.ErrorLevel), "CAPIF-1e: ", 0),
	}
	s.internal = &http.Server{
		Addr:              conf.Internal.Addr(),
		Handler:           s.internalRouter,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(logger.SBILog.WriterLevel(logrus.ErrorLevel), "internal: ", 0),
	}
	if conf.Internal.Tls() {
		sbitls.ConfigureServer(s.internal)
	}
	if conf.Capif5 != nil {
		// CAPIF-5 has the certificate and the mutual TLS of the internal
		// interface (TS 33.122 cl. 6.6).
		s.capif5 = &http.Server{
			Addr:              conf.Capif5.Addr(),
			Handler:           s.capif5Router,
			ReadHeaderTimeout: 10 * time.Second,
		}
		sbitls.ConfigureServer(s.capif5)
	}
	return s, nil
}

// capif1eCertificate loads the certificate of CAPIF-1e.
func (s *Server) capif1eCertificate() (tls.Certificate, error) {
	conf := s.Config().Configuration.Capif1e
	return tls.LoadX509KeyPair(conf.Certificate, conf.Key)
}

// cipherSuites are the TLS 1.2 suites of CAPIF-1e: only ECDHE and AEAD
// (TS 33.210 cl. 6.2, the profile of TS 33.310 Annex E).
var cipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// invokerNotificationTLS is the TLS of the notifications to the API
// invokers: the certificate of CAPIF-1e as client certificate, with its OCSP
// response in TLS 1.3 (RFC 8446 cl. 4.4.2.1); the API invoker as server
// checked by the CA of the CCF, by the host of the notification destination,
// in its certificate, and against the revocations of the CCF (TS 33.122
// cl. 6.3.1.1; TS 33.310 cl. 6.3.1).
func (s *Server) invokerNotificationTLS() *tls.Config {
	return &tls.Config{
		GetClientCertificate: s.stapler.GetClientCertificate,
		RootCAs:              s.Context().CaPool(),
		MinVersion:           tls.VersionTLS12,
		CipherSuites:         cipherSuites,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) > 0 && s.Context().Revoked(state.PeerCertificates[0].SerialNumber) {
				return errors.New("revoked server certificate")
			}
			return nil
		},
	}
}

// TLSConfig returns the TLS configuration of CAPIF-1e (TS 33.122 cl. 6.1 and
// 6.3.1.1; TS 29.222 cl. 7.3): TLS 1.3 and 1.2, with only ECDHE and AEAD
// cipher suites in TLS 1.2 (TS 33.210 cl. 6.2, the profile of TS 33.310
// Annex E), and HTTP/1.1 or HTTP/2 negotiated by ALPN (RFC 9113 cl. 3.2). The
// client certificate is verified when given: onboarding uses server-side TLS
// only, the other operations need the certificate issued at onboarding, and a
// certificate that the CCF revoked no longer opens a session (TS 33.310
// cl. 6.3.1). The certificate goes with its OCSP response of the moment
// (TS 33.210 cl. 6.2.2; RFC 6066 cl. 8): GetCertificate, without
// Certificates, which crypto/tls then calls in every handshake, also without
// SNI.
func (s *Server) TLSConfig() *tls.Config {
	return s.tlsConfig()
}

func (s *Server) tlsConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: s.stapler.GetCertificate,
		ClientAuth:     tls.VerifyClientCertIfGiven,
		ClientCAs:      s.Context().CaPool(),
		MinVersion:     tls.VersionTLS12,
		CipherSuites:   cipherSuites,
		NextProtos:     []string{"h2", "http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) > 0 && s.Context().Revoked(state.PeerCertificates[0].SerialNumber) {
				return errors.New("revoked client certificate")
			}
			return nil
		},
	}
}

// ExternalRouter returns the handler of CAPIF-1e (tests).
func (s *Server) ExternalRouter() http.Handler {
	return s.externalRouter
}

// InternalRouter returns the handler of the internal interface (tests).
func (s *Server) InternalRouter() http.Handler {
	return s.internalRouter
}

// Capif5Router returns the handler of CAPIF-5 (tests).
func (s *Server) Capif5Router() http.Handler {
	return s.capif5Router
}

func (s *Server) newExternalRouter() *gin.Engine {
	router := newRouter([]string{"api-invoker-management", "service-apis", "capif-security", "capif-events"})
	router.POST(invokerManagementPrefix+"/onboardedInvokers", checkContentLength, s.HTTPOnboard)
	router.DELETE(invokerManagementPrefix+"/onboardedInvokers/:onboardingId", s.HTTPOffboard)
	router.GET(discoverPrefix+"/allServiceAPIs", s.HTTPDiscover)
	router.PUT(securityPrefix+"/trustedInvokers/:apiInvokerId", checkContentLength, s.HTTPObtainSecurityMethod)
	router.POST(securityPrefix+"/securities/:securityId/token", checkContentLength, s.HTTPObtainAuthorization)
	s.addEventRoutes(router, ccf_context.SubscriberInvoker, s.externalRoot)
	return router
}

func (s *Server) newInternalRouter() *gin.Engine {
	router := newRouter([]string{"published-apis", "capif-security", "capif-events", "api-invocation-logs"})
	router.POST(publishPrefix+"/:apfId/service-apis", checkContentLength, s.HTTPPublish)
	router.GET(publishPrefix+"/:apfId/service-apis", s.HTTPGetPublishedAPIs)
	router.GET(publishPrefix+"/:apfId/service-apis/:serviceApiId", s.HTTPGetPublishedAPI)
	router.DELETE(publishPrefix+"/:apfId/service-apis/:serviceApiId", s.HTTPUnpublish)
	router.GET(securityPrefix+"/trustedInvokers/:apiInvokerId", s.HTTPObtainAPIInvokerInfo)
	router.DELETE(securityPrefix+"/trustedInvokers/:apiInvokerId", logRevocationRefusal, s.HTTPRevokeAll)
	router.POST(securityPrefix+"/trustedInvokers/:apiInvokerId/delete", logRevocationRefusal, checkContentLength,
		s.HTTPRevokeForAPIs)
	router.POST(loggingPrefix+"/:aefId/logs", logLoggingRefusal, checkContentLength, s.HTTPLogInvocation)
	s.addEventRoutes(router, ccf_context.SubscriberAef, s.internalRoot)
	return router
}

// newCapif5Router serves the API management functions (TS 23.222
// cl. 6.4.8): their event subscriptions, the auditing of the API invocation
// logs and the revocation by OAM.
func (s *Server) newCapif5Router() *gin.Engine {
	router := newRouter([]string{"capif-events", "logs", "ccf-oam"})
	s.addEventRoutes(router, ccf_context.SubscriberApiManagement, s.capif5Root)
	router.GET(auditingPrefix+"/apiInvocationLogs", logAuditRefusal, s.HTTPQueryInvocationLogs)
	router.POST(oam.Prefix+"/revocations", logRevocationRefusal, checkContentLength, s.HTTPOamRevocation)
	return router
}

// externalRoot is the apiRoot of CAPIF-1e, for the Location headers.
func (s *Server) externalRoot() string {
	return "https://" + s.Config().Configuration.Capif1e.Addr()
}

// internalRoot is the apiRoot of the internal interface.
func (s *Server) internalRoot() string {
	return s.Config().Configuration.Internal.ApiRoot()
}

// capif5Root is the apiRoot of CAPIF-5.
func (s *Server) capif5Root() string {
	return s.Config().Configuration.Capif5ApiRoot()
}

func (s *Server) Run(_ context.Context, wg *sync.WaitGroup) error {
	wg.Add(2)
	go s.serve(wg, s.external, "CAPIF-1e", true)
	go s.serve(wg, s.internal, "internal", s.Config().Configuration.Internal.Tls())
	if s.capif5 != nil {
		wg.Add(1)
		go s.serve(wg, s.capif5, "CAPIF-5", true)
	}
	return nil
}

func (s *Server) serve(wg *sync.WaitGroup, srv *http.Server, name string, tls bool) {
	defer func() {
		if p := recover(); p != nil {
			// Print stack for panic to log. Fatalf() will let program exit.
			logger.SBILog.Fatalf("panic: %v\n%s", p, string(debug.Stack()))
			s.Terminate()
		}
		wg.Done()
	}()

	var err error
	if tls {
		logger.SBILog.Infof("Start %s server (https, listen on %s)", name, srv.Addr)
		err = srv.ListenAndServeTLS("", "")
	} else {
		logger.SBILog.Infof("Start %s server (http, listen on %s)", name, srv.Addr)
		err = srv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		logger.SBILog.Errorf("Server on %s: %v", srv.Addr, err)
	}
	logger.SBILog.Infof("Server on %s stopped", srv.Addr)
}

func (s *Server) Shutdown() {
	const defaultShutdownTimeout time.Duration = 2 * time.Second

	s.stapler.Close()
	for _, srv := range []*http.Server{s.external, s.internal, s.capif5} {
		if srv == nil {
			continue
		}
		toCtx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		if err := srv.Shutdown(toCtx); err != nil {
			logger.SBILog.Errorf("Could not close the server on %s: %v", srv.Addr, err)
		}
		cancel()
	}
}
