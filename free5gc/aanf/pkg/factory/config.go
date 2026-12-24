/*
 * AAnF Configuration Factory
 */

package factory

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/google/uuid"

	"github.com/florianoneto07/akma-free5gc/free5gc/aanf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/shared/akma/afid"
	"github.com/free5gc/openapi/models"
)

const (
	AanfDefaultConfigPath         = "./config/aanfcfg.yaml"
	AanfDefaultNfInstanceIdEnvVar = "AANF_NF_INSTANCE_ID"
	AanfSbiDefaultIPv4            = "127.0.0.1"
	AanfSbiDefaultPort            = 8010
	AanfAkmaResUriPrefix          = "/naanf-akma/v1"
	// AanfApiFullVersion is the version of TS29535_Naanf_AKMA.yaml implemented.
	AanfApiFullVersion = "1.2.0"
	// AanfSupportedFeatures are the optional features of TS 29.535
	// table 5.1.8-1 that the AAnF supports, as a SupportedFeatures string
	// (TS 29.571): feature 1, AKMA_GPSI_Support. RoamingRestriction,
	// feature 2, is not supported.
	AanfSupportedFeatures = "1"
	// AanfDefaultKafLifetime is used when akma.kafLifetime is not configured.
	// The lifetime of K_AF is operator policy (TS 33.535 cl. 4.4.0, 5.2).
	AanfDefaultKafLifetime = time.Hour
	// AanfDefaultHeartBeatTimer is the heart-beat interval, in seconds, that
	// the AAnF proposes when heartBeatTimer is not configured; the interval is
	// deployment-specific (TS 29.510 cl. 5.2.2.3.2).
	AanfDefaultHeartBeatTimer = 60
)

type Config struct {
	Info          *Info          `yaml:"info" valid:"required"`
	Configuration *Configuration `yaml:"configuration" valid:"required"`
	Logger        *Logger        `yaml:"logger" valid:"required"`
	sync.RWMutex
}

func (c *Config) Validate() (bool, error) {
	govalidator.TagMap["scheme"] = func(str string) bool {
		return str == "https" || str == "http"
	}

	if configuration := c.Configuration; configuration != nil {
		if result, err := configuration.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(c)
	return result, appendInvalid(err)
}

type Info struct {
	Version     string `yaml:"version,omitempty" valid:"required,in(1.0.0)"`
	Description string `yaml:"description,omitempty" valid:"type(string)"`
}

type Configuration struct {
	NfInstanceId    string          `yaml:"nfInstanceId,omitempty" valid:"optional,uuidv4"`
	Sbi             *Sbi            `yaml:"sbi,omitempty" valid:"required"`
	ServiceNameList []string        `yaml:"serviceNameList,omitempty" valid:"required"`
	NrfUri          string          `yaml:"nrfUri,omitempty" valid:"url,required"`
	NrfCertPem      string          `yaml:"nrfCertPem,omitempty" valid:"optional"`
	PlmnSupportList []models.PlmnId `yaml:"plmnSupportList,omitempty" valid:"required"`
	// RoutingIndicators published in AanfInfo (TS 29.510). Empty means the
	// AAnF serves any Routing Indicator. Quote them in YAML: each digit is
	// significant ("0000" is not "0", TS 23.003 cl. 2.2B).
	RoutingIndicators []string `yaml:"routingIndicators,omitempty" valid:"optional"`
	// HeartBeatTimer is the heart-beat interval, in seconds, that the AAnF
	// proposes in its registration (TS 29.510 table 6.1.6.2.2-1); the value
	// in the answer of the NRF prevails (cl. 5.2.2.3.2).
	// AanfDefaultHeartBeatTimer when absent.
	HeartBeatTimer int   `yaml:"heartBeatTimer,omitempty" valid:"optional"`
	Akma           *Akma `yaml:"akma,omitempty" valid:"required"`
}

// Akma holds the AKMA-specific settings of the AAnF.
type Akma struct {
	// KafLifetime is the K_AF lifetime as a Go duration ("1h", "30m").
	KafLifetime string `yaml:"kafLifetime,omitempty" valid:"optional"`
	// KakmaRefresh is the local authentication policy of TS 33.535 cl. 6.4.4,
	// as a Go duration: when an AF asks for a K_AF of a K_AKMA registered
	// longer ago, the AAnF asks the UDM for a new primary authentication
	// (Nudm_UECM_AuthTrigger). Empty or "0" disables it.
	KakmaRefresh string `yaml:"kakmaRefresh,omitempty" valid:"optional"`
	// AuthorizedAfs is the local policy that authorizes AFs to obtain K_AF
	// (TS 33.535 cl. 6.2.1 step 2).
	AuthorizedAfs []AuthorizedAf `yaml:"authorizedAfs,omitempty" valid:"optional"`
	// AuthorizedNefs is the local policy for the K_AF requests that a NEF
	// relays for AFs outside the operator network (TS 33.535 cl. 6.3 step 3).
	AuthorizedNefs []AuthorizedNef `yaml:"authorizedNefs,omitempty" valid:"optional"`
	// RoamingStatusSubscription enables the ROAMING_STATUS subscription of
	// TS 33.535 cl. 6.2.1 step 5. Not implemented: it must stay false.
	RoamingStatusSubscription bool `yaml:"roamingStatusSubscription" valid:"optional"`
	// AKid sets the A-KID format; no specification fixes the A-TID encoding.
	AKid *AKidFormat `yaml:"aKid,omitempty" valid:"optional"`
}

// AuthorizedAf binds an AF identifier to the NF instances of the AF, the ones
// of their client certificates (TS 33.501 cl. 13.1.0), so that an AF cannot
// request the K_AF of another AF_ID. UeId is the identity of the UE that the
// AAnF gives to the AF (TS 33.535 cl. 6.2.1 step 8): UeIdSupi, the default,
// or UeIdGpsi, the GPSI from the UDM (steps 3 and 4), sent with the
// AKMA_GPSI_Support feature (TS 29.535 table 5.1.8-1) and never with the SUPI.
type AuthorizedAf struct {
	AfId          string   `yaml:"afId" valid:"required"`
	NfInstanceIds []string `yaml:"nfInstanceIds" valid:"required"`
	UeId          string   `yaml:"ueId,omitempty" valid:"optional"`
}

// The values of AuthorizedAf.UeId.
const (
	UeIdSupi = "supi"
	UeIdGpsi = "gpsi"
)

// AuthorizedNef binds the NF instances of a NEF, the ones of their client
// certificates, to the AF_IDs of the external AFs whose K_AF the NEF may
// request.
type AuthorizedNef struct {
	NfInstanceIds []string `yaml:"nfInstanceIds" valid:"required"`
	AfIds         []string `yaml:"afIds" valid:"required"`
}

// AKidFormat configures the textual form of the A-KID.
type AKidFormat struct {
	AtidEncoding string   `yaml:"atidEncoding,omitempty" valid:"optional,in(base64|base64url|hex)"`
	AtidLabel    string   `yaml:"atidLabel,omitempty" valid:"optional"`
	AcceptLabels []string `yaml:"acceptLabels,omitempty" valid:"optional"`
}

type Logger struct {
	Enable       bool   `yaml:"enable" valid:"type(bool)"`
	Level        string `yaml:"level" valid:"required,in(trace|debug|info|warn|error|fatal|panic)"`
	ReportCaller bool   `yaml:"reportCaller" valid:"type(bool)"`
}

var ridPattern = regexp.MustCompile(`^[0-9]{1,4}$`)

func (c *Configuration) validate() (bool, error) {
	if c.NfInstanceId == "" {
		c.NfInstanceId = uuid.New().String()
	}

	if sbi := c.Sbi; sbi != nil {
		if result, err := sbi.validate(); err != nil {
			return result, err
		}
	}

	// The range that the NRF of free5GC accepts.
	if c.HeartBeatTimer < 0 || c.HeartBeatTimer > 3600 {
		return false, errors.New("invalid heartBeatTimer: 1 to 3600 seconds")
	}

	if len(c.ServiceNameList) != 1 || c.ServiceNameList[0] != string(models.ServiceName_NAANF_AKMA) {
		return false, errors.New("invalid serviceNameList: should be [naanf-akma]")
	}

	for i, plmnId := range c.PlmnSupportList {
		if !govalidator.StringMatches(plmnId.Mcc, "^[0-9]{3}$") ||
			!govalidator.StringMatches(plmnId.Mnc, "^[0-9]{2,3}$") {
			return false, fmt.Errorf("invalid plmnSupportList[%d]: MCC 3 digits, MNC 2 or 3 digits", i)
		}
	}

	for i, rid := range c.RoutingIndicators {
		if !ridPattern.MatchString(rid) {
			return false, fmt.Errorf("invalid routingIndicators[%d]: 1 to 4 decimal digits", i)
		}
	}

	if c.Akma != nil {
		if err := c.Akma.validate(); err != nil {
			return false, err
		}
	}

	result, err := govalidator.ValidateStruct(c)
	return result, appendInvalid(err)
}

func (a *Akma) validate() error {
	if a.RoamingStatusSubscription {
		return errors.New("akma.roamingStatusSubscription: the ROAMING_STATUS subscription " +
			"is not implemented in this version and must be false")
	}
	if _, err := a.GetKafLifetime(); err != nil {
		return err
	}
	if _, err := a.GetKakmaRefresh(); err != nil {
		return err
	}
	for i, af := range a.AuthorizedAfs {
		if _, err := afid.Parse(af.AfId); err != nil {
			return fmt.Errorf("invalid akma.authorizedAfs[%d].afId: expected \"<FQDN>.<10 hex>\"", i)
		}
		if len(af.NfInstanceIds) == 0 {
			return fmt.Errorf("akma.authorizedAfs[%d]: at least one NF instance ID is required", i)
		}
		if af.UeId != "" && af.UeId != UeIdSupi && af.UeId != UeIdGpsi {
			return fmt.Errorf("invalid akma.authorizedAfs[%d].ueId: %q or %q", i, UeIdSupi, UeIdGpsi)
		}
		for j, id := range af.NfInstanceIds {
			if err := uuid.Validate(id); err != nil {
				return fmt.Errorf("invalid akma.authorizedAfs[%d].nfInstanceIds[%d]", i, j)
			}
		}
	}
	for i, nef := range a.AuthorizedNefs {
		if len(nef.NfInstanceIds) == 0 {
			return fmt.Errorf("akma.authorizedNefs[%d]: at least one NF instance ID is required", i)
		}
		for j, id := range nef.NfInstanceIds {
			if err := uuid.Validate(id); err != nil {
				return fmt.Errorf("invalid akma.authorizedNefs[%d].nfInstanceIds[%d]", i, j)
			}
		}
		if len(nef.AfIds) == 0 {
			return fmt.Errorf("akma.authorizedNefs[%d]: at least one AF_ID is required", i)
		}
		for j, id := range nef.AfIds {
			if _, err := afid.Parse(id); err != nil {
				return fmt.Errorf("invalid akma.authorizedNefs[%d].afIds[%d]: expected \"<FQDN>.<10 hex>\"", i, j)
			}
		}
	}
	return nil
}

// GetKakmaRefresh returns the age of K_AKMA after which the AAnF asks for
// its refresh, or 0 when the refresh is disabled.
func (a *Akma) GetKakmaRefresh() (time.Duration, error) {
	if a == nil || a.KakmaRefresh == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(a.KakmaRefresh)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid akma.kakmaRefresh %q: expected a duration, 0 to disable", a.KakmaRefresh)
	}
	return d, nil
}

// GetKafLifetime returns the configured K_AF lifetime.
func (a *Akma) GetKafLifetime() (time.Duration, error) {
	if a == nil || a.KafLifetime == "" {
		return AanfDefaultKafLifetime, nil
	}
	d, err := time.ParseDuration(a.KafLifetime)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid akma.kafLifetime %q: expected a positive duration", a.KafLifetime)
	}
	return d, nil
}

func (c *Config) GetNfInstanceId() string {
	c.RLock()
	defer c.RUnlock()

	nfInstanceId := os.Getenv(AanfDefaultNfInstanceIdEnvVar)
	if nfInstanceId == "" {
		return c.Configuration.NfInstanceId
	}
	if err := uuid.Validate(nfInstanceId); err != nil {
		logger.CfgLog.Errorf("Env var \"%s\" is not a valid uuid, fallback on configuration nfInstanceId",
			AanfDefaultNfInstanceIdEnvVar)
		return c.Configuration.NfInstanceId
	}
	return nfInstanceId
}

type Sbi struct {
	Scheme       string `yaml:"scheme" valid:"scheme"`
	RegisterIPv4 string `yaml:"registerIPv4,omitempty" valid:"host,required"` // IP that is registered at NRF.
	BindingIPv4  string `yaml:"bindingIPv4,omitempty" valid:"host,required"`  // IP used to run the server in the node.
	Port         int    `yaml:"port,omitempty" valid:"port,required"`
	Tls          *Tls   `yaml:"tls,omitempty" valid:"optional"`
	// Fqdn is the FQDN of the AAnF in its NF profile (TS 29.510 cl. 6.1.6.2.2
	// NOTE 1), required with https. Only with http may the URIs go by IP
	// address.
	Fqdn string `yaml:"fqdn,omitempty" valid:"dns,optional"`
}

func (s *Sbi) validate() (bool, error) {
	// With https, the FQDN is in the NF profile and builds the target URIs
	// (TS 29.510 table 6.1.6.2.2-1 NOTE 1): no URIs by IP address.
	if s.Scheme == "https" && s.Fqdn == "" {
		return false, errors.New("sbi.fqdn is required with https (TS 29.510 table 6.1.6.2.2-1 NOTE 1)")
	}
	if tls := s.Tls; tls != nil {
		if result, err := govalidator.ValidateStruct(tls); err != nil {
			return result, err
		}
	}
	result, err := govalidator.ValidateStruct(s)
	return result, appendInvalid(err)
}

type Tls struct {
	Pem string `yaml:"pem,omitempty" valid:"type(string),minstringlength(1),required"`
	Key string `yaml:"key,omitempty" valid:"type(string),minstringlength(1),required"`
	Ca  string `yaml:"ca,omitempty" valid:"optional"` // CA of the peers on the SBI
}

func appendInvalid(err error) error {
	var errs govalidator.Errors

	if err == nil {
		return nil
	}

	es := err.(govalidator.Errors).Errors()
	for _, e := range es {
		errs = append(errs, fmt.Errorf("invalid %w", e))
	}

	return error(errs)
}

func (c *Config) GetSbiScheme() string {
	c.RLock()
	defer c.RUnlock()
	return c.Configuration.Sbi.Scheme
}

func (c *Config) GetSbiBindingAddr() string {
	c.RLock()
	defer c.RUnlock()
	return net.JoinHostPort(c.Configuration.Sbi.BindingIPv4, fmt.Sprint(c.Configuration.Sbi.Port))
}

func (c *Config) GetCertPemPath() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Sbi.Tls == nil {
		return ""
	}
	return c.Configuration.Sbi.Tls.Pem
}

func (c *Config) GetCertKeyPath() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Sbi.Tls == nil {
		return ""
	}
	return c.Configuration.Sbi.Tls.Key
}

// GetCertCaPath returns the file with the CA of the peers on the SBI.
func (c *Config) GetCertCaPath() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Sbi.Tls != nil {
		return c.Configuration.Sbi.Tls.Ca
	}
	return ""
}

func (c *Config) GetLogEnable() bool {
	c.RLock()
	defer c.RUnlock()
	return c.Logger != nil && c.Logger.Enable
}

func (c *Config) GetLogLevel() string {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		return "info"
	}
	return c.Logger.Level
}

func (c *Config) GetLogReportCaller() bool {
	c.RLock()
	defer c.RUnlock()
	return c.Logger != nil && c.Logger.ReportCaller
}

func (c *Config) SetLogEnable(enable bool) {
	c.Lock()
	defer c.Unlock()
	if c.Logger == nil {
		c.Logger = &Logger{Level: "info"}
	}
	c.Logger.Enable = enable
}

func (c *Config) SetLogLevel(level string) {
	c.Lock()
	defer c.Unlock()
	if c.Logger == nil {
		c.Logger = &Logger{Enable: true}
	}
	c.Logger.Level = level
}

func (c *Config) SetLogReportCaller(reportCaller bool) {
	c.Lock()
	defer c.Unlock()
	if c.Logger == nil {
		c.Logger = &Logger{Enable: true, Level: "info"}
	}
	c.Logger.ReportCaller = reportCaller
}
