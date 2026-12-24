// Package config reads the configuration of the AF (afcfg.yaml).
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v2"

	"github.com/florianoneto07/akma-free5gc/af/akmatls"
	"github.com/florianoneto07/akma-free5gc/af/uastar"
	"github.com/florianoneto07/akma-free5gc/shared/akma/afid"
	"github.com/florianoneto07/akma-free5gc/shared/akma/akid"
)

// KafExpiry is the policy of the AF when a K_AF expires (TS 33.535
// cl. 6.4.2: "based on its policy").
type KafExpiry string

const (
	// KafExpiryRefetch requests the K_AF again from the AAnF.
	KafExpiryRefetch KafExpiry = "refetch"
	// KafExpiryReject rejects the UE with the cause KAF_EXPIRED.
	KafExpiryReject KafExpiry = "reject"
)

// Defaults of the optional fields.
const (
	DefaultPath          = "/ua/v1/session"
	DefaultNonceLifetime = 300 * time.Second
	DefaultAanfTimeout   = 5 * time.Second
)

// Config is the content of afcfg.yaml.
type Config struct {
	Configuration Configuration `yaml:"configuration"`
	Logger        Logger        `yaml:"logger"`
}

// Configuration holds the AF parameters.
type Configuration struct {
	// FQDN of the AF: the only name accepted in the Host header field, the
	// second part of the realm and the FQDN of the AF_ID.
	FQDN string `yaml:"fqdn"`
	// UaStarID is the Ua* security protocol identifier of the digest-http
	// profile, ten hexadecimal digits; FF00000001, the private-range
	// identifier of the simplified Ua* protocol (TS 33.220 H.2 NOTE 2), when
	// absent. The other profiles have the identifiers of TS 33.220 H.3.
	UaStarID string `yaml:"uaStarId,omitempty"`
	// Profiles are the Ua* servers of the AF, one per profile and port.
	Profiles []Profile `yaml:"profiles,omitempty"`
	// Listen is the address of a digest-http profile, when there is no
	// profiles list: the configuration of earlier versions.
	Listen string `yaml:"listen,omitempty"`
	// Path of the protected resource.
	Path string `yaml:"path,omitempty"`
	// RealmPrefix is the first part of the realm; uastar.RealmPrefix when
	// absent.
	RealmPrefix string `yaml:"realmPrefix,omitempty"`
	// Qop lists the qop values offered in the challenge.
	Qop []string `yaml:"qop,omitempty"`
	// NonceLifetime is a Go duration ("300s").
	NonceLifetime string `yaml:"nonceLifetime,omitempty"`
	// KafExpiry is "refetch" or "reject".
	KafExpiry KafExpiry `yaml:"kafExpiry,omitempty"`
	// AanfURI is the key of earlier versions, refused: aanfList replaces it.
	AanfURI string `yaml:"aanfUri,omitempty"`
	// AanfList are the AAnF instances, locally configured (TS 33.535
	// cl. 6.7: "unless AAnF information is available by other means, e.g.
	// locally configured on the AF/NEF"), each with the Routing Indicators it
	// serves. The AF is then inside the operator network.
	AanfList []Aanf `yaml:"aanfList,omitempty"`
	// NefURI is the apiRoot of the NEF. The AF is then outside the operator
	// network and requests K_AF through the NEF (TS 33.535 cl. 6.3). Exactly
	// one of aanfList and nefUri is set.
	NefURI string `yaml:"nefUri,omitempty"`
	// NrfURI is the NRF at which the AF registers and that issues the access
	// token of the NEF API. Without CAPIF, TS 29.522 cl. 6 leaves the token
	// issuer to local configuration. Required with nefUri.
	NrfURI string `yaml:"nrfUri,omitempty"`
	// SbiTls is the TLS of the AF as NF of type AF, a client of the AAnF: its
	// certificate of the SBA profile (TS 33.310 cl. 6.1.3c.3) and the CA of
	// the operator. Without it, only http URIs work.
	SbiTls *SbiTls `yaml:"sbiTls,omitempty"`
	// Capif makes the AF an API invoker of CAPIF: outside the operator
	// network, it discovers the NEF at the CAPIF core function and requests
	// K_AF through it with an access token of the CAPIF core function
	// (TS 29.522 cl. 7.2; TS 33.535 cl. 6.3). One CAPIF core function per
	// home network, the realm of the A-KIDs (cl. 6.3 step 1: "the AF discovers
	// the HPLMN of the UE based on the A-KID"). Exactly one of aanfList,
	// nefUri and capif is set.
	Capif []Capif `yaml:"capif,omitempty"`
	// NfInstanceID identifies the AF at the NRF; a random UUID when absent.
	NfInstanceID string `yaml:"nfInstanceId,omitempty"`
	// Anonymous requests anonymous user access: the K_AF comes without the
	// SUPI (TS 33.535 cl. 6.2.2).
	Anonymous bool `yaml:"anonymous,omitempty"`
	// GpsiSupport makes the AF negotiate AKMA_GPSI_Support with the AAnF
	// (TS 29.535 table 5.1.8-1): an AAnF whose local policy gives this AF the
	// GPSI answers with the GPSI of the UE in place of the SUPI (TS 33.535
	// cl. 6.2.1 step 8). Only with aanfList: through the NEF, the GPSI is the
	// policy of the NEF (cl. 6.3 step 5).
	GpsiSupport bool `yaml:"gpsiSupport,omitempty"`
	// ClockOffset shifts the clock of the AF, a Go duration ("2h", "-2h").
	// Test only: it simulates an AF whose clock disagrees with the AAnF's.
	ClockOffset string `yaml:"clockOffset,omitempty"`
}

// SbiTls configures the TLS client of the SBI. A relative path is relative to
// the configuration file.
type SbiTls struct {
	Certificate string `yaml:"certificate"`
	Key         string `yaml:"key"`
	CA          string `yaml:"ca"`
}

// Aanf is an AAnF instance known to the AF by local configuration
// (TS 33.535 cl. 6.7).
type Aanf struct {
	// URI is the apiRoot of the AAnF. With https, its host is the FQDN of the
	// AAnF, not an IP address (TS 29.510 table 6.1.6.2.2-1 NOTE 1; TS 33.501
	// cl. 13.1.0: the SNI; TS 33.310 cl. 6.1.3c.3: the DNS-ID).
	URI string `yaml:"uri"`
	// RoutingIndicators are the Routing Indicators the AAnF serves: one to
	// four digits, each of them significant (TS 23.003 cl. 2.2B). The A-KID
	// of the default Routing Indicator, "0", goes to the first AAnF of the
	// list (TS 33.535 cl. 6.7: "the AAnF NF consumer can select any AAnF
	// instance within the home network of the UE").
	RoutingIndicators []string `yaml:"routingIndicators"`
	// NfInstanceID, when known, is the NF instance ID of the AAnF, the
	// dstinst of 3gpp-Sbi-NF-Peer-Info (TS 29.500 cl. 5.2.3.2.21).
	NfInstanceID string `yaml:"nfInstanceId,omitempty"`
}

// Capif configures the AF as API invoker of CAPIF (TS 23.222; TS 29.222).
type Capif struct {
	// Domain is the realm of the A-KIDs of the home network whose NEF this
	// CAPIF core function exposes: the Home Network Identifier of TS 23.003
	// cl. 2.2B, such as 5gc.mnc093.mcc208.3gppnetwork.org (TS 33.535 cl. 6.1:
	// "the realm part shall include Home Network Identifier"). The AF refuses
	// an A-KID of another realm without a request.
	Domain string `yaml:"domain"`
	// CcfURI is the apiRoot of the CAPIF core function on CAPIF-1e, over
	// HTTPS (TS 33.122 cl. 6.3.1.1).
	CcfURI string `yaml:"ccfUri"`
	// CcfCA, Credential, State: files. A relative path is relative to the
	// configuration file. CcfCA and Credential are the onboarding enrolment
	// information (TS 33.122 cl. 6.1 step 1): the CA certificate of the CAPIF
	// core function and the onboarding credential. State is written by the
	// AF: its API invoker ID, certificate, private key and onboarding secret.
	CcfCA      string `yaml:"ccfCa"`
	Credential string `yaml:"credential"`
	State      string `yaml:"state"`
	// NotificationDestination is the URI the AF gives at onboarding and in
	// the security method (mandatory, TS 29.222 tables 8.4.4.2.2-1 and
	// 8.5.4.2.2-1), over https: the CAPIF core function puts its host in the
	// certificate of the API invoker, and notifies the AF there over TLS.
	NotificationDestination string `yaml:"notificationDestination"`
	// NotificationListen is the TCP address at which the AF serves the
	// notifications of the CAPIF core function, on the path of
	// NotificationDestination, in mutual TLS with the certificate of the API
	// invoker (TS 29.222 cl. 8.5.3.2). Without it, the AF serves none.
	NotificationListen string `yaml:"notificationListen,omitempty"`
	// APIScheme is the scheme of the apiRoot of the discovered APIs,
	// "http" or "https" (TS 29.501 cl. 4.4.1); https when absent.
	APIScheme string `yaml:"apiScheme,omitempty"`
	// AefCA is the file with the CA of the certificates of the API exposing
	// functions, pre-provisioned (TS 33.122 cl. 6.5.2.3): relative to the
	// configuration file. Mandatory with the https scheme.
	AefCA string `yaml:"aefCa,omitempty"`
	// OffboardOnExit makes the AF offboard from the CAPIF core function
	// when it stops (TS 33.122 cl. 6.8).
	OffboardOnExit bool `yaml:"offboardOnExit,omitempty"`
}

// Profile is one Ua* server of the AF.
type Profile struct {
	// Type is digest-tls (TS 24.109 K.2), psk-tls13 (K.3.3), psk-tls12
	// (K.3.2), psk-dtls13 or psk-dtls12 (TS 33.535 Annex C, CoAP inside),
	// oscore (TS 33.535 Annex D) or digest-http (the simplified Ua*, test
	// only).
	Type string `yaml:"type"`
	// Listen is a TCP address, or a UDP address for the DTLS and OSCORE
	// profiles.
	Listen string `yaml:"listen"`
	// Certificate and Key are the PEM files of the certificate of the AF
	// and its private key, for digest-tls. A relative path is relative to
	// the configuration file.
	Certificate string `yaml:"certificate,omitempty"`
	Key         string `yaml:"key,omitempty"`
	// CA is the PEM file of the CA that issued Certificate, for digest-tls:
	// with it, the AF asks the OCSP responder for the response of its
	// certificate, checks it and sends it in the handshake (TS 33.310
	// cl. 6.1b). Without it, the certificate goes without a response. A
	// relative path is relative to the configuration file.
	CA string `yaml:"ca,omitempty"`
}

// Logger holds the log settings, as in the free5GC configurations.
type Logger struct {
	Enable       bool   `yaml:"enable"`
	Level        string `yaml:"level"`
	ReportCaller bool   `yaml:"reportCaller"`
}

// Settings is the validated configuration.
type Settings struct {
	// AfID is the AF_ID of the digest-http profile.
	AfID          afid.AfID
	FQDN          string
	Profiles      []Profile
	Path          string
	Realm         string
	Qop           []string
	NonceLifetime time.Duration
	KafExpiry     KafExpiry
	// Aanfs are the AAnF instances, with the trailing "/" of their URI
	// removed and their Routing Indicators checked.
	Aanfs        []Aanf
	NefURI       string
	NrfURI       string
	Capif        []Capif
	SbiTls       *SbiTls
	NfInstanceID string
	Anonymous    bool
	GpsiSupport  bool
	ClockOffset  time.Duration
	Logger       Logger
}

// Load reads and validates path.
func Load(path string) (*Settings, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.UnmarshalStrict(raw, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s, err := c.Settings()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	for i := range s.Capif {
		c := &s.Capif[i]
		for _, f := range []*string{&c.CcfCA, &c.Credential, &c.State} {
			if !filepath.IsAbs(*f) {
				*f = filepath.Join(dir, *f)
			}
		}
		if c.AefCA != "" && !filepath.IsAbs(c.AefCA) {
			c.AefCA = filepath.Join(dir, c.AefCA)
		}
	}
	if c := s.SbiTls; c != nil {
		for _, f := range []*string{&c.Certificate, &c.Key, &c.CA} {
			if !filepath.IsAbs(*f) {
				*f = filepath.Join(dir, *f)
			}
		}
	}
	for i, p := range s.Profiles {
		if p.Certificate != "" && !filepath.IsAbs(p.Certificate) {
			s.Profiles[i].Certificate = filepath.Join(dir, p.Certificate)
		}
		if p.Key != "" && !filepath.IsAbs(p.Key) {
			s.Profiles[i].Key = filepath.Join(dir, p.Key)
		}
		if p.CA != "" && !filepath.IsAbs(p.CA) {
			s.Profiles[i].CA = filepath.Join(dir, p.CA)
		}
	}
	return s, nil
}

// Settings validates the configuration and applies the defaults.
func (c Config) Settings() (*Settings, error) {
	cf := c.Configuration
	var errs []error

	ua := afid.UaStarDigest
	if cf.UaStarID != "" {
		var err error
		if ua, err = parseUaStarID(cf.UaStarID); err != nil {
			errs = append(errs, err)
		}
	}
	if !isHostname(cf.FQDN) {
		errs = append(errs, fmt.Errorf("fqdn: %q is not a DNS name", cf.FQDN))
	}
	id, err := afid.New(cf.FQDN, ua)
	if err != nil {
		errs = append(errs, fmt.Errorf("fqdn: %w", err))
	}
	profiles, err := checkProfiles(cf)
	if err != nil {
		errs = append(errs, err)
	}
	var aanfs []Aanf
	if cf.AanfURI != "" {
		errs = append(errs, errors.New("aanfUri: replaced by aanfList, each AAnF with the Routing Indicators "+
			"it serves (TS 33.535 cl. 6.7)"))
	}
	if cf.GpsiSupport && len(cf.AanfList) == 0 {
		errs = append(errs, errors.New("gpsiSupport: only with aanfList; through the NEF, "+
			"the GPSI is the local policy of the NEF (TS 33.535 cl. 6.3 step 5)"))
	}
	switch {
	case len(cf.AanfList) > 0 && cf.NefURI != "":
		errs = append(errs, errors.New("aanfList and nefUri: set only one of them"))
	case len(cf.Capif) > 0 && (len(cf.AanfList) > 0 || cf.NefURI != "" || cf.NrfURI != ""):
		errs = append(errs, errors.New("capif: aanfList, nefUri and nrfUri are not used with it"))
	case len(cf.Capif) > 0:
		errs = append(errs, checkCapifList(cf.Capif)...)
	case cf.NefURI != "":
		if !isAPIRoot(cf.NefURI) {
			errs = append(errs, fmt.Errorf("nefUri: %q is not an http(s) apiRoot", cf.NefURI))
		}
		if !isAPIRoot(cf.NrfURI) {
			errs = append(errs, fmt.Errorf("nrfUri: %q is not an http(s) apiRoot (required with nefUri)", cf.NrfURI))
		}
	case len(cf.AanfList) == 0:
		errs = append(errs, errors.New("aanfList, nefUri or capif: one of them is required"))
	default:
		var aanfErrs []error
		aanfs, aanfErrs = checkAanfList(cf.AanfList, cf.SbiTls != nil)
		errs = append(errs, aanfErrs...)
	}
	if t := cf.SbiTls; t != nil && (t.Certificate == "" || t.Key == "" || t.CA == "") {
		errs = append(errs, errors.New("sbiTls: certificate, key and ca are required"))
	}
	nfID := cf.NfInstanceID
	if nfID == "" {
		nfID = uuid.New().String()
	} else if _, err := uuid.Parse(nfID); err != nil {
		errs = append(errs, fmt.Errorf("nfInstanceId: %q is not a UUID", nfID))
	}

	s := &Settings{
		AfID: id, FQDN: cf.FQDN, Profiles: profiles, Path: cf.Path, Qop: cf.Qop,
		NonceLifetime: DefaultNonceLifetime, KafExpiry: cf.KafExpiry, Aanfs: aanfs,
		NefURI: strings.TrimRight(cf.NefURI, "/"), NrfURI: strings.TrimRight(cf.NrfURI, "/"),
		NfInstanceID: nfID, Anonymous: cf.Anonymous, GpsiSupport: cf.GpsiSupport, SbiTls: cf.SbiTls, Logger: c.Logger,
	}
	for _, capif := range cf.Capif {
		capif.Domain = strings.ToLower(capif.Domain)
		capif.CcfURI = strings.TrimRight(capif.CcfURI, "/")
		if capif.APIScheme == "" {
			capif.APIScheme = "https"
		}
		s.Capif = append(s.Capif, capif)
	}
	if s.Path == "" {
		s.Path = DefaultPath
	}
	if !strings.HasPrefix(s.Path, "/") {
		errs = append(errs, fmt.Errorf("path: %q must start with /", s.Path))
	}
	prefix := cf.RealmPrefix
	if prefix == "" {
		prefix = uastar.RealmPrefix
	}
	if strings.ContainsAny(prefix, "@\"") {
		errs = append(errs, fmt.Errorf("realmPrefix: %q must not contain @ or \"", prefix))
	}
	s.Realm = uastar.Realm(prefix, cf.FQDN)
	if len(s.Qop) == 0 {
		s.Qop = []string{uastar.QopAuth}
	}
	for _, q := range s.Qop {
		if q != uastar.QopAuth && q != uastar.QopAuthInt {
			errs = append(errs, fmt.Errorf("qop: %q is neither auth nor auth-int", q))
		}
	}
	if cf.NonceLifetime != "" {
		d, err := time.ParseDuration(cf.NonceLifetime)
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("nonceLifetime: %q is not a positive duration", cf.NonceLifetime))
		}
		s.NonceLifetime = d
	}
	if cf.ClockOffset != "" {
		d, err := time.ParseDuration(cf.ClockOffset)
		if err != nil {
			errs = append(errs, fmt.Errorf("clockOffset: %q is not a duration", cf.ClockOffset))
		}
		s.ClockOffset = d
	}
	switch s.KafExpiry {
	case "":
		s.KafExpiry = KafExpiryRefetch
	case KafExpiryRefetch, KafExpiryReject:
	default:
		errs = append(errs, fmt.Errorf("kafExpiry: %q is neither refetch nor reject", s.KafExpiry))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return s, nil
}

// checkProfiles validates the profiles. Without a list, listen is a
// digest-http profile.
func checkProfiles(cf Configuration) ([]Profile, error) {
	if len(cf.Profiles) == 0 {
		if _, _, err := net.SplitHostPort(cf.Listen); err != nil {
			return nil, fmt.Errorf("listen: %w", err)
		}
		return []Profile{{Type: akmatls.ProfileDigestHTTP, Listen: cf.Listen}}, nil
	}
	if cf.Listen != "" {
		return nil, errors.New("listen: give the address in profiles, not here")
	}
	var errs []error
	seen := map[string]bool{}
	for i, p := range cf.Profiles {
		where := fmt.Sprintf("profiles[%d]", i)
		switch p.Type {
		case akmatls.ProfileDigestTLS:
			if p.Certificate == "" || p.Key == "" {
				errs = append(errs, fmt.Errorf("%s: %s needs certificate and key", where, p.Type))
			}
		case akmatls.ProfilePSKTLS13, akmatls.ProfilePSKTLS12, akmatls.ProfilePSKDTLS13, akmatls.ProfilePSKDTLS12,
			akmatls.ProfileOSCORE, akmatls.ProfileDigestHTTP:
			if p.Certificate != "" || p.Key != "" || p.CA != "" {
				errs = append(errs, fmt.Errorf("%s: %s takes no certificate", where, p.Type))
			}
		default:
			errs = append(errs, fmt.Errorf("%s: type %q is not digest-tls, psk-tls13, psk-tls12, psk-dtls13, "+
				"psk-dtls12, oscore or digest-http", where, p.Type))
		}
		if _, _, err := net.SplitHostPort(p.Listen); err != nil {
			errs = append(errs, fmt.Errorf("%s: listen: %w", where, err))
		} else if key := transport(p.Type) + p.Listen; seen[key] {
			errs = append(errs, fmt.Errorf("%s: listen %s already used", where, p.Listen))
		} else {
			seen[key] = true
		}
	}
	return cf.Profiles, errors.Join(errs...)
}

// transport names the transport of a profile: a TCP and a UDP server may
// share an address and port.
func transport(profile string) string {
	if akmatls.IsUDP(profile) {
		return "udp/"
	}
	return "tcp/"
}

// checkAanfList validates the AAnF instances and returns them with the
// trailing "/" of their URI removed. sbiTls tells whether the AF has the TLS
// client of the SBI, which an https URI needs.
func checkAanfList(list []Aanf, sbiTls bool) ([]Aanf, []error) {
	var errs []error
	out := make([]Aanf, 0, len(list))
	for i, a := range list {
		where := fmt.Sprintf("aanfList[%d]", i)
		a.URI = strings.TrimRight(a.URI, "/")
		if u, err := url.Parse(a.URI); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s.uri: %q is not an http(s) apiRoot", where, a.URI))
		} else if u.Scheme == "https" {
			// TS 29.510 table 6.1.6.2.2-1 NOTE 1: with https, the target URI
			// is built from the FQDN, which goes in the SNI (TS 33.501
			// cl. 13.1.0) and is checked against the DNS-ID of the
			// certificate (TS 33.310 cl. 6.1.3c.3).
			if net.ParseIP(u.Hostname()) != nil || !isHostname(u.Hostname()) {
				errs = append(errs, fmt.Errorf("%s.uri: with https, the host is the FQDN of the AAnF, not %q "+
					"(TS 29.510 table 6.1.6.2.2-1 NOTE 1; TS 33.501 cl. 13.1.0)", where, u.Hostname()))
			}
			if !sbiTls {
				errs = append(errs, fmt.Errorf("%s.uri: https needs sbiTls, the TLS client of the SBI", where))
			}
		}
		if len(a.RoutingIndicators) == 0 {
			errs = append(errs, fmt.Errorf("%s.routingIndicators: at least one Routing Indicator", where))
		}
		for j, r := range a.RoutingIndicators {
			if _, err := akid.ParseRID(r); err != nil {
				errs = append(errs, fmt.Errorf("%s.routingIndicators[%d]: %q is not one to four digits "+
					"(TS 23.003 cl. 2.2B)", where, j, r))
			}
		}
		if a.NfInstanceID != "" {
			if _, err := uuid.Parse(a.NfInstanceID); err != nil {
				errs = append(errs, fmt.Errorf("%s.nfInstanceId: %q is not a UUID", where, a.NfInstanceID))
			}
		}
		out = append(out, a)
	}
	return out, errs
}

// checkCapifList validates the capif entries: one per home network, each
// with a state of its own.
func checkCapifList(list []Capif) []error {
	var errs []error
	domains := map[string]int{}
	states := map[string]int{}
	listens := map[string]int{}
	for i, c := range list {
		where := fmt.Sprintf("capif[%d]", i)
		errs = append(errs, checkCapif(where, &c)...)
		if d := strings.ToLower(c.Domain); d != "" {
			if j, ok := domains[d]; ok {
				errs = append(errs, fmt.Errorf("%s.domain: %s already in capif[%d]", where, c.Domain, j))
			}
			domains[d] = i
		}
		if c.State != "" {
			if j, ok := states[c.State]; ok {
				errs = append(errs, fmt.Errorf("%s.state: %s already used by capif[%d]", where, c.State, j))
			}
			states[c.State] = i
		}
		if c.NotificationListen != "" {
			if j, ok := listens[c.NotificationListen]; ok {
				errs = append(errs, fmt.Errorf("%s.notificationListen: %s already used by capif[%d]", where,
					c.NotificationListen, j))
			}
			listens[c.NotificationListen] = i
		}
	}
	return errs
}

// checkCapif validates one capif entry; where names it in the errors.
func checkCapif(where string, c *Capif) []error {
	var errs []error
	if !isHostname(c.Domain) {
		errs = append(errs, fmt.Errorf("%s.domain: %q is not a DNS name, the realm of the A-KIDs (TS 33.535 cl. 6.1)",
			where, c.Domain))
	}
	if u, err := url.Parse(c.CcfURI); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, fmt.Errorf("%s.ccfUri: %q is not an https apiRoot (CAPIF-1e is over TLS)", where, c.CcfURI))
	}
	for name, f := range map[string]string{"ccfCa": c.CcfCA, "credential": c.Credential, "state": c.State} {
		if f == "" {
			errs = append(errs, fmt.Errorf("%s.%s: a file is required", where, name))
		}
	}
	if u, err := url.Parse(c.NotificationDestination); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, fmt.Errorf("%s.notificationDestination: %q is not an absolute https URI "+
			"(the CCF notifies over TLS)", where, c.NotificationDestination))
	}
	if c.NotificationListen != "" {
		if _, port, err := net.SplitHostPort(c.NotificationListen); err != nil || port == "" {
			errs = append(errs, fmt.Errorf("%s.notificationListen: %q is not a host:port", where,
				c.NotificationListen))
		}
	}
	switch c.APIScheme {
	case "http":
	case "", "https":
		if c.AefCA == "" {
			errs = append(errs, fmt.Errorf("%s.aefCa: a file is required with https", where))
		}
	default:
		errs = append(errs, fmt.Errorf("%s.apiScheme: %q is neither http nor https", where, c.APIScheme))
	}
	return errs
}

func isAPIRoot(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func parseUaStarID(s string) (afid.UaStarID, error) {
	var id afid.UaStarID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) {
		return id, fmt.Errorf("uaStarId: %q is not ten hexadecimal digits", s)
	}
	copy(id[:], b)
	return id, nil
}

// isHostname reports whether s is an ASCII DNS name: dot-separated labels of
// letters, digits and hyphens, 1 to 63 characters each, not starting or
// ending with a hyphen. The FQDN is compared with the Host header field, so
// it carries no port (TS 33.220 cl. 4.5.2 prerequisite (3)).
func isHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
