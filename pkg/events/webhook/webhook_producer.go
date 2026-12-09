package webhook_producer

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	producer_interfaces "github.com/evolution-foundation/evolution-go/pkg/events/interfaces"
	logger_wrapper "github.com/evolution-foundation/evolution-go/pkg/logger"
)

const (
	secretPrefix = "whsec_"

	maxAttempts        = 3
	retryBaseDelay     = 100 * time.Millisecond
	requestTimeout     = 15 * time.Second
	maxConcurrentSends = 8
	maxRequestBytes    = 10 << 20
	maxResponseBytes   = 64 << 10
	maxConfigBytes     = 1 << 20
)

// destination is a signed, explicitly approved webhook endpoint.
type destination struct {
	url         string
	secret      []byte
	previous    []byte
	hasPrevious bool
}

type webhookProducer struct {
	byInstance    map[string]map[string]*destination
	globalURL     string
	client        *http.Client
	sem           chan struct{}
	loggerWrapper *logger_wrapper.LoggerManager
}

type destinationsConfig struct {
	Destinations []destinationConfig `json:"destinations"`
}

type destinationConfig struct {
	URL            string   `json:"url"`
	Instances      []string `json:"instances"`
	Secret         string   `json:"secret"`
	PreviousSecret string   `json:"previous_secret"`
}

// NewWebhookProducer builds a signed webhook producer.
//
// The destinations file authorizes delivery, but does not route events on its
// own. Only the configured global and instance URLs can receive an event.
func NewWebhookProducer(
	globalURL string,
	destinationsFile string,
	caFile string,
	loggerWrapper *logger_wrapper.LoggerManager,
) (producer_interfaces.Producer, error) {
	if globalURL != "" && destinationsFile == "" {
		return nil, errors.New("webhook: global URL requires approved destinations")
	}

	p := &webhookProducer{
		byInstance:    make(map[string]map[string]*destination),
		sem:           make(chan struct{}, maxConcurrentSends),
		loggerWrapper: loggerWrapper,
	}

	if destinationsFile != "" {
		byInstance, err := loadDestinations(destinationsFile)
		if err != nil {
			return nil, err
		}
		p.byInstance = byInstance
	}

	if globalURL != "" {
		parsed, err := parseDestinationURL(globalURL)
		if err != nil {
			return nil, errors.New("webhook: invalid global URL")
		}
		p.globalURL = canonicalURL(parsed)
		approved := false
		for _, targets := range p.byInstance {
			if targets[p.globalURL] != nil {
				approved = true
				break
			}
		}
		if !approved {
			return nil, errors.New("webhook: global URL is not approved")
		}
	}

	tlsConfig, err := buildTLSConfig(caFile)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          maxConcurrentSends,
		MaxIdleConnsPerHost:   maxConcurrentSends,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: requestTimeout,
	}

	p.client = &http.Client{
		Transport: transport,
		Timeout:   requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return p, nil
}

func loadDestinations(path string) (map[string]map[string]*destination, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("webhook: cannot open destinations file")
	}
	defer file.Close()

	input := &io.LimitedReader{R: file, N: maxConfigBytes + 1}
	decoder := json.NewDecoder(input)
	decoder.DisallowUnknownFields()

	var config destinationsConfig
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("webhook: invalid destinations file: %s", describeJSONError(err))
	}
	if err := ensureSingleJSONValue(decoder); err != nil {
		return nil, err
	}
	if input.N == 0 {
		return nil, errors.New("webhook: destinations file exceeds size limit")
	}

	byInstance := make(map[string]map[string]*destination)
	seenURLs := make(map[string]int)
	seenSecrets := make(map[string]int)

	for index, item := range config.Destinations {
		parsed, err := parseDestinationURL(item.URL)
		if err != nil {
			return nil, fmt.Errorf("webhook: destination %d: %s", index, err)
		}

		key := canonicalURL(parsed)
		if previous, exists := seenURLs[key]; exists {
			return nil, fmt.Errorf("webhook: destinations %d and %d share the same URL", previous, index)
		}
		seenURLs[key] = index

		if len(item.Instances) == 0 {
			return nil, fmt.Errorf("webhook: destination %d has no instances", index)
		}

		secret, err := parseSecret(item.Secret)
		if err != nil {
			return nil, fmt.Errorf("webhook: destination %d: %s", index, err)
		}
		if err := registerSecret(seenSecrets, secret, index); err != nil {
			return nil, err
		}

		var previous []byte
		if item.PreviousSecret != "" {
			previous, err = parseSecret(item.PreviousSecret)
			if err != nil {
				return nil, fmt.Errorf("webhook: destination %d: previous secret: %s", index, err)
			}
			if err := registerSecret(seenSecrets, previous, index); err != nil {
				return nil, err
			}
		}

		target := &destination{
			url:         key,
			secret:      secret,
			previous:    previous,
			hasPrevious: item.PreviousSecret != "",
		}

		for _, instance := range item.Instances {
			instance = strings.TrimSpace(instance)
			if instance == "" {
				return nil, fmt.Errorf("webhook: destination %d has an empty instance", index)
			}
			if byInstance[instance] == nil {
				byInstance[instance] = make(map[string]*destination)
			}
			byInstance[instance][key] = target
		}

	}

	return byInstance, nil
}

func ensureSingleJSONValue(decoder *json.Decoder) error {
	var extra json.RawMessage
	err := decoder.Decode(&extra)
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return fmt.Errorf("webhook: invalid destinations file: %s", describeJSONError(err))
	}
	return errors.New("webhook: destinations file contains more than one JSON value")
}

func describeJSONError(err error) string {
	var syntaxError *json.SyntaxError
	if errors.As(err, &syntaxError) {
		return fmt.Sprintf("invalid JSON at offset %d", syntaxError.Offset)
	}

	var typeError *json.UnmarshalTypeError
	if errors.As(err, &typeError) {
		return fmt.Sprintf("invalid JSON type for field %q", typeError.Field)
	}

	const unknownField = "json: unknown field "
	if strings.HasPrefix(err.Error(), unknownField) {
		return "unknown field " + strings.TrimPrefix(err.Error(), unknownField)
	}

	return "invalid JSON structure"
}

func parseDestinationURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("URL is required")
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("URL is not valid")
	}
	if !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.Hostname() == "" {
		return nil, errors.New("URL must be an absolute https URL")
	}
	if parsed.User != nil {
		return nil, errors.New("URL must not contain userinfo")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery {
		return nil, errors.New("URL must not contain a query")
	}
	if parsed.Fragment != "" {
		return nil, errors.New("URL must not contain a fragment")
	}
	if parsed.Opaque != "" {
		return nil, errors.New("URL must not be opaque")
	}

	return parsed, nil
}

func canonicalURL(parsed *url.URL) string {
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host) + path
}

func parseSecret(value string) ([]byte, error) {
	if !strings.HasPrefix(value, secretPrefix) {
		return nil, fmt.Errorf("secret must use the %s prefix", secretPrefix)
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, secretPrefix))
	if err != nil {
		return nil, errors.New("secret is not valid base64")
	}
	if len(decoded) != 32 {
		return nil, errors.New("secret must decode to 32 bytes")
	}

	return decoded, nil
}

func registerSecret(seen map[string]int, secret []byte, destinationIndex int) error {
	key := string(secret)
	if previous, exists := seen[key]; exists && previous != destinationIndex {
		return fmt.Errorf("webhook: destinations %d and %d share a credential", previous, destinationIndex)
	}
	seen[key] = destinationIndex
	return nil
}

func buildTLSConfig(caFile string) (*tls.Config, error) {
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
		},
		VerifyConnection: verifyHybridCurve,
	}

	if caFile == "" {
		return config, nil
	}

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, errors.New("webhook: cannot read CA file")
	}

	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}

	added := false
	for len(caPEM) > 0 {
		block, rest := pem.Decode(caPEM)
		caPEM = rest
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("webhook: CA file contains an invalid certificate")
		}
		pool.AddCert(certificate)
		added = true
	}

	if !added {
		return nil, errors.New("webhook: CA file contains no certificates")
	}

	config.RootCAs = pool
	return config, nil
}

func verifyHybridCurve(state tls.ConnectionState) error {
	switch state.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return nil
	default:
		return fmt.Errorf("webhook: unexpected TLS key exchange group %d", state.CurveID)
	}
}

func (p *webhookProducer) Produce(
	queueName string,
	payload []byte,
	webhookURL string,
	userID string,
) error {
	if !strings.Contains(queueName, ".") || webhookURL == "disabled" {
		return nil
	}

	approved := p.byInstance[userID]
	global := approved[p.globalURL]
	var local *destination
	if webhookURL != "" {
		if parsed, err := parseDestinationURL(webhookURL); err == nil {
			local = approved[canonicalURL(parsed)]
		}
		if local == nil {
			if global == nil {
				return errors.New("webhook: instance destination is not approved")
			}
			p.logWarn(userID, "webhook: unapproved instance destination skipped")
		}
	}
	if local == global {
		local = nil
	}
	if local == nil && global == nil {
		return nil
	}

	if len(payload) > maxRequestBytes {
		p.logWarn(userID, "[%s] webhook payload rejected - size exceeds limit", userID)
		return errors.New("webhook: payload exceeds size limit")
	}

	targets := [2]*destination{global, local}
	reserved := 0
	for _, target := range targets {
		if target == nil {
			continue
		}
		select {
		case p.sem <- struct{}{}:
			reserved++
		default:
			for range reserved {
				<-p.sem
			}
			return errors.New("webhook: delivery capacity exhausted")
		}
	}

	// The caller retains ownership; share a single defensive copy.
	body := bytes.Clone(payload)
	for _, target := range targets {
		if target != nil {
			go func(target *destination) {
				defer func() { <-p.sem }()
				p.deliver(target, body, userID)
			}(target)
		}
	}

	return nil
}

func (p *webhookProducer) deliver(target *destination, body []byte, userID string) {
	webhookID := uuid.NewString()

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		started := time.Now()
		statusCode, curve, retryable, err := p.send(target, webhookID, body)
		elapsed := time.Since(started)

		if err == nil {
			p.logInfo(userID, "[%s] webhook delivered - id: %s, status: %d, duration: %s, tls_group: %s",
				userID, webhookID, statusCode, elapsed, curveName(curve))
			return
		}

		if !retryable || attempt == maxAttempts {
			p.logWarn(userID, "[%s] webhook delivery failed - id: %s, status: %d, attempt: %d, duration: %s, tls_group: %s",
				userID, webhookID, statusCode, attempt, elapsed, curveName(curve))
			return
		}

		p.logWarn(userID, "[%s] webhook delivery retrying - id: %s, status: %d, attempt: %d, duration: %s, tls_group: %s",
			userID, webhookID, statusCode, attempt, elapsed, curveName(curve))
		time.Sleep(backoff(attempt))
	}
}

func (p *webhookProducer) send(target *destination, webhookID string, body []byte) (int, tls.CurveID, bool, error) {
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)

	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target.url, bytes.NewReader(body))
	if err != nil {
		return 0, 0, false, err
	}

	request.Header.Set("content-type", "application/json")
	request.Header.Set("webhook-id", webhookID)
	request.Header.Set("webhook-timestamp", timestamp)
	request.Header.Set("webhook-signature", signatureHeader(target, webhookID, timestamp, body))

	response, err := p.client.Do(request)
	if err != nil {
		return 0, 0, isTransientError(err), err
	}
	defer response.Body.Close()

	var curve tls.CurveID
	if response.TLS != nil {
		curve = response.TLS.CurveID
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseBytes))

	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return response.StatusCode, curve, false, nil
	}

	retryable := response.StatusCode == http.StatusRequestTimeout ||
		response.StatusCode == http.StatusTooManyRequests ||
		response.StatusCode >= 500

	return response.StatusCode, curve, retryable, errors.New("webhook: non-2xx response")
}

func signatureHeader(target *destination, webhookID, timestamp string, body []byte) string {
	signatures := []string{sign(target.secret, webhookID, timestamp, body)}
	if target.hasPrevious {
		signatures = append(signatures, sign(target.previous, webhookID, timestamp, body))
	}
	return strings.Join(signatures, " ")
}

func sign(secret []byte, webhookID, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(webhookID))
	mac.Write([]byte("."))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func isTransientError(err error) bool {
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return false
	}
	var netErr *net.OpError
	if errors.As(err, &netErr) {
		return netErr.Op != "remote error"
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded)
}

func backoff(attempt int) time.Duration {
	delay := retryBaseDelay << (attempt - 1)
	jitter := time.Duration(rand.Int64N(int64(delay/2 + 1)))
	return delay + jitter
}

func curveName(curve tls.CurveID) string {
	switch curve {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	default:
		return "unknown"
	}
}

func (p *webhookProducer) logInfo(userID, format string, args ...interface{}) {
	if p.loggerWrapper == nil {
		return
	}
	p.loggerWrapper.GetLogger(userID).LogInfo(format, args...)
}

func (p *webhookProducer) logWarn(userID, format string, args ...interface{}) {
	if p.loggerWrapper == nil {
		return
	}
	p.loggerWrapper.GetLogger(userID).LogWarn(format, args...)
}

// CreateGlobalQueues não faz nada para webhook producer
func (p *webhookProducer) CreateGlobalQueues() error {
	return nil
}
