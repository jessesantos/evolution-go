package webhook_producer

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

var (
	testSecretBytes = bytes.Repeat([]byte{0x11}, 32)
	testSecret      = "whsec_" + base64.StdEncoding.EncodeToString(testSecretBytes)
	prevSecretBytes = bytes.Repeat([]byte{0x22}, 32)
	prevSecret      = "whsec_" + base64.StdEncoding.EncodeToString(prevSecretBytes)
)

type capturedRequest struct {
	header http.Header
	body   []byte
	curve  tls.CurveID
}

func newHybridServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func writeTempFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
	return path
}

func writeCAFile(t *testing.T, server *httptest.Server) string {
	t.Helper()
	certificate := server.Certificate()
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	return writeTempFile(t, "ca.pem", string(encoded))
}

func destinationsJSON(t *testing.T, destinations ...destinationConfig) string {
	t.Helper()
	encoded, err := json.Marshal(destinationsConfig{Destinations: destinations})
	if err != nil {
		t.Fatalf("marshalling destinations: %v", err)
	}
	return string(encoded)
}

func newTestProducer(t *testing.T, globalURL, destinationsFile, caFile string) *webhookProducer {
	t.Helper()
	producer, err := NewWebhookProducer(globalURL, destinationsFile, caFile, nil)
	if err != nil {
		t.Fatalf("NewWebhookProducer: %v", err)
	}
	concrete, ok := producer.(*webhookProducer)
	if !ok {
		t.Fatalf("unexpected producer type %T", producer)
	}
	return concrete
}

func verifySignature(secret []byte, webhookID, timestamp string, body []byte, signature string) bool {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(webhookID))
	mac.Write([]byte("."))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	expected := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(signature))
}

func TestProduceSignsPreservesBodyAndRotatesSecret(t *testing.T) {
	captured := make(chan capturedRequest, 1)
	server := newHybridServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		select {
		case captured <- capturedRequest{header: request.Header.Clone(), body: body, curve: request.TLS.CurveID}:
		default:
		}
		writer.WriteHeader(http.StatusNoContent)
	}))

	destinationsFile := writeTempFile(t, "destinations.json", destinationsJSON(t, destinationConfig{
		URL:            server.URL + "/hooks",
		Instances:      []string{"inst-1"},
		Secret:         testSecret,
		PreviousSecret: prevSecret,
	}))
	caFile := writeCAFile(t, server)

	producer := newTestProducer(t, "", destinationsFile, caFile)
	payload := []byte("{\n  \"event\": \"connection.update\",\n  \"instanceId\": \"inst-1\"\n}\n")

	if err := producer.Produce("connection.update", payload, server.URL+"/hooks", "inst-1"); err != nil {
		t.Fatalf("Produce: %v", err)
	}

	select {
	case request := <-captured:
		if !bytes.Equal(request.body, payload) {
			t.Fatalf("body changed in transit:\n got: %q\nwant: %q", request.body, payload)
		}

		webhookID := request.header.Get("webhook-id")
		if _, err := uuid.Parse(webhookID); err != nil {
			t.Fatalf("webhook-id %q is not a UUID: %v", webhookID, err)
		}

		timestamp := request.header.Get("webhook-timestamp")
		unix, err := strconv.ParseInt(timestamp, 10, 64)
		if err != nil {
			t.Fatalf("webhook-timestamp %q is not unix seconds: %v", timestamp, err)
		}
		if delta := time.Since(time.Unix(unix, 0)); delta < -5*time.Second || delta > 5*time.Second {
			t.Fatalf("webhook-timestamp is not current: %s", delta)
		}

		signatures := strings.Fields(request.header.Get("webhook-signature"))
		if len(signatures) != 2 {
			t.Fatalf("expected current and previous signatures, got %d", len(signatures))
		}
		if !verifySignature(testSecretBytes, webhookID, timestamp, payload, signatures[0]) {
			t.Fatal("current signature does not verify")
		}
		if !verifySignature(prevSecretBytes, webhookID, timestamp, payload, signatures[1]) {
			t.Fatal("previous signature does not verify")
		}

		switch request.curve {
		case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		default:
			t.Fatalf("unexpected negotiated group %v", request.curve)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("webhook was not delivered")
	}
}

func TestProduceOnlyCallsApprovedInstance(t *testing.T) {
	var calls atomic.Int64
	server := newHybridServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))

	destinationsFile := writeTempFile(t, "destinations.json", destinationsJSON(t, destinationConfig{
		URL:       server.URL,
		Instances: []string{"inst-1"},
		Secret:    testSecret,
	}))
	caFile := writeCAFile(t, server)

	producer := newTestProducer(t, "", destinationsFile, caFile)
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), server.URL, "inst-2"); err == nil {
		t.Fatal("destination assigned to another instance was not refused")
	}

	time.Sleep(300 * time.Millisecond)
	if got := calls.Load(); got != 0 {
		t.Fatalf("unauthorized instance triggered %d calls", got)
	}
}

func TestProduceNeverSendsUnsignedLegacyEndpoint(t *testing.T) {
	var calls atomic.Int64
	server := newHybridServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))

	if _, err := NewWebhookProducer(server.URL, "", "", nil); err == nil {
		t.Fatal("unapproved global destination was not refused")
	}
	producer := newTestProducer(t, "", "", "")
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), server.URL, "inst-1"); err == nil {
		t.Fatal("unapproved instance destination was not refused")
	}

	time.Sleep(300 * time.Millisecond)
	if got := calls.Load(); got != 0 {
		t.Fatalf("legacy endpoint received %d unsigned calls", got)
	}
}

func TestProduceDeduplicatesGlobalAndInstanceURL(t *testing.T) {
	var calls atomic.Int64
	server := newHybridServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))

	destinationsFile := writeTempFile(t, "destinations.json", destinationsJSON(t, destinationConfig{
		URL:       server.URL,
		Instances: []string{"inst-1"},
		Secret:    testSecret,
	}))

	producer := newTestProducer(t, server.URL, destinationsFile, writeCAFile(t, server))
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), server.URL, "inst-1"); err != nil {
		t.Fatalf("Produce: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly one delivery, got %d", got)
	}
}

func TestAllowlistDoesNotActivateAnUnselectedDestination(t *testing.T) {
	paths := make(chan string, 3)
	server := newHybridServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	file := writeTempFile(t, "destinations.json", destinationsJSON(t,
		destinationConfig{URL: server.URL + "/selected", Instances: []string{"inst-1"}, Secret: testSecret},
		destinationConfig{URL: server.URL + "/unselected", Instances: []string{"inst-1"}, Secret: prevSecret},
	))
	producer := newTestProducer(t, server.URL+"/selected", file, writeCAFile(t, server))
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), "", "inst-1"); err != nil {
		t.Fatal(err)
	}
	select {
	case path := <-paths:
		if path != "/selected" {
			t.Fatalf("delivered to %s instead of configured global destination", path)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("global destination did not receive the delivery")
	}
	select {
	case path := <-paths:
		t.Fatalf("extra delivery to %s", path)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var redirectCalls, targetCalls atomic.Int64
	target := newHybridServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		targetCalls.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	redirect := newHybridServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		redirectCalls.Add(1)
		http.Redirect(writer, request, target.URL, http.StatusFound)
	}))

	destinationsFile := writeTempFile(t, "destinations.json", destinationsJSON(t, destinationConfig{
		URL:       redirect.URL,
		Instances: []string{"inst-1"},
		Secret:    testSecret,
	}))

	producer := newTestProducer(t, "", destinationsFile, writeCAFile(t, redirect))
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), redirect.URL, "inst-1"); err != nil {
		t.Fatalf("Produce: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for redirectCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)

	if got := targetCalls.Load(); got != 0 {
		t.Fatalf("redirect was followed: %d target calls", got)
	}
	if got := redirectCalls.Load(); got != 1 {
		t.Fatalf("redirect response should not be retried, got %d calls", got)
	}
}

func TestRetriesOnlyTransientFailures(t *testing.T) {
	var attempts atomic.Int64
	var mu sync.Mutex
	var ids []string
	succeeded := make(chan struct{}, 1)

	server := newHybridServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		current := attempts.Add(1)
		mu.Lock()
		ids = append(ids, request.Header.Get("webhook-id"))
		mu.Unlock()

		if current < 3 {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		succeeded <- struct{}{}
		writer.WriteHeader(http.StatusNoContent)
	}))

	destinationsFile := writeTempFile(t, "destinations.json", destinationsJSON(t, destinationConfig{
		URL:       server.URL,
		Instances: []string{"inst-1"},
		Secret:    testSecret,
	}))

	producer := newTestProducer(t, "", destinationsFile, writeCAFile(t, server))
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), server.URL, "inst-1"); err != nil {
		t.Fatalf("Produce: %v", err)
	}

	select {
	case <-succeeded:
	case <-time.After(5 * time.Second):
		t.Fatal("transient failures were not retried to success")
	}

	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 attempts, got %d", got)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("webhook-id changed between retries: %q vs %q", ids[0], id)
		}
	}
}

func TestClientErrorIsNotRetried(t *testing.T) {
	var attempts atomic.Int64
	server := newHybridServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		attempts.Add(1)
		writer.WriteHeader(http.StatusBadRequest)
	}))

	destinationsFile := writeTempFile(t, "destinations.json", destinationsJSON(t, destinationConfig{
		URL:       server.URL,
		Instances: []string{"inst-1"},
		Secret:    testSecret,
	}))

	producer := newTestProducer(t, "", destinationsFile, writeCAFile(t, server))
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), server.URL, "inst-1"); err != nil {
		t.Fatalf("Produce: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for attempts.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)

	if got := attempts.Load(); got != 1 {
		t.Fatalf("4xx should not be retried, got %d attempts", got)
	}
}

func TestClassicalKeyExchangeIsRejected(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	destinationsFile := writeTempFile(t, "destinations.json", destinationsJSON(t, destinationConfig{
		URL:       server.URL,
		Instances: []string{"inst-1"},
		Secret:    testSecret,
	}))

	producer := newTestProducer(t, "", destinationsFile, writeCAFile(t, server))
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), server.URL, "inst-1"); err != nil {
		t.Fatalf("Produce: %v", err)
	}

	time.Sleep(600 * time.Millisecond)
	if got := calls.Load(); got != 0 {
		t.Fatalf("classical key exchange reached the server %d times", got)
	}
}

func TestUntrustedCertificateIsRejected(t *testing.T) {
	var calls atomic.Int64
	server := newHybridServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))

	destinationsFile := writeTempFile(t, "destinations.json", destinationsJSON(t, destinationConfig{
		URL:       server.URL,
		Instances: []string{"inst-1"},
		Secret:    testSecret,
	}))

	producer := newTestProducer(t, "", destinationsFile, "")
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), server.URL, "inst-1"); err != nil {
		t.Fatalf("Produce: %v", err)
	}

	time.Sleep(600 * time.Millisecond)
	if got := calls.Load(); got != 0 {
		t.Fatalf("untrusted certificate reached the server %d times", got)
	}
}

func TestVerifyHybridCurveFailsClosed(t *testing.T) {
	for _, allowed := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		if err := verifyHybridCurve(tls.ConnectionState{CurveID: allowed}); err != nil {
			t.Fatalf("allowed group %v was rejected: %v", allowed, err)
		}
	}

	for _, rejected := range []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519} {
		if err := verifyHybridCurve(tls.ConnectionState{CurveID: rejected}); err == nil {
			t.Fatalf("classical group %v was accepted", rejected)
		}
	}
}

func TestInvalidDestinationsAreRejectedWithoutLeakingSecrets(t *testing.T) {
	validURL := "https://hooks.example.com/endpoint"
	otherURL := "https://other.example.com/endpoint"

	tests := []struct {
		name string
		file string
		want string
	}{
		{
			name: "malformed json",
			file: `{"destinations":[`,
			want: "invalid JSON",
		},
		{
			name: "unknown field",
			file: `{"destinations":[{"url":"` + validURL + `","instances":["i"],"secret":"` + testSecret + `","extra":true}]}`,
			want: "unknown field",
		},
		{
			name: "query string",
			file: destinationsJSON(t, destinationConfig{URL: validURL + "?token=1", Instances: []string{"i"}, Secret: testSecret}),
			want: "query",
		},
		{
			name: "fragment",
			file: destinationsJSON(t, destinationConfig{URL: validURL + "#fragment", Instances: []string{"i"}, Secret: testSecret}),
			want: "fragment",
		},
		{
			name: "userinfo",
			file: destinationsJSON(t, destinationConfig{URL: "https://user:pass@hooks.example.com/endpoint", Instances: []string{"i"}, Secret: testSecret}),
			want: "userinfo",
		},
		{
			name: "not https",
			file: destinationsJSON(t, destinationConfig{URL: "http://hooks.example.com/endpoint", Instances: []string{"i"}, Secret: testSecret}),
			want: "https",
		},
		{
			name: "duplicate url",
			file: destinationsJSON(t,
				destinationConfig{URL: validURL, Instances: []string{"i"}, Secret: testSecret},
				destinationConfig{URL: validURL, Instances: []string{"j"}, Secret: prevSecret},
			),
			want: "same URL",
		},
		{
			name: "repeated credential",
			file: destinationsJSON(t,
				destinationConfig{URL: validURL, Instances: []string{"i"}, Secret: testSecret},
				destinationConfig{URL: otherURL, Instances: []string{"j"}, Secret: testSecret},
			),
			want: "share a credential",
		},
		{
			name: "no instances",
			file: destinationsJSON(t, destinationConfig{URL: validURL, Secret: testSecret}),
			want: "no instances",
		},
		{
			name: "empty instance",
			file: destinationsJSON(t, destinationConfig{URL: validURL, Instances: []string{" "}, Secret: testSecret}),
			want: "empty instance",
		},
		{
			name: "missing secret",
			file: destinationsJSON(t, destinationConfig{URL: validURL, Instances: []string{"i"}}),
			want: "whsec_",
		},
		{
			name: "secret without prefix",
			file: destinationsJSON(t, destinationConfig{URL: validURL, Instances: []string{"i"}, Secret: "not-a-secret"}),
			want: "whsec_",
		},
		{
			name: "secret with invalid base64",
			file: destinationsJSON(t, destinationConfig{URL: validURL, Instances: []string{"i"}, Secret: "whsec_%%%"}),
			want: "base64",
		},
		{
			name: "secret with wrong length",
			file: destinationsJSON(t, destinationConfig{URL: validURL, Instances: []string{"i"}, Secret: "whsec_" + base64.StdEncoding.EncodeToString([]byte("short"))}),
			want: "32 bytes",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := writeTempFile(t, "destinations.json", test.file)
			_, err := NewWebhookProducer("", path, "", nil)
			if err == nil {
				t.Fatal("expected a configuration error")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %q does not mention %q", err.Error(), test.want)
			}
			if strings.Contains(err.Error(), testSecret) || strings.Contains(err.Error(), prevSecret) {
				t.Fatalf("configuration error leaked a secret: %q", err.Error())
			}
		})
	}
}

func TestInvalidCAFileIsRejected(t *testing.T) {
	path := writeTempFile(t, "ca.pem", "not a certificate")
	if _, err := NewWebhookProducer("", "", path, nil); err == nil {
		t.Fatal("expected an invalid CA error")
	}
}

func TestEmptyDestinationsKeepsWebhookDisabled(t *testing.T) {
	path := writeTempFile(t, "destinations.json", `{"destinations":[]}`)
	producer := newTestProducer(t, "", path, "")
	if err := producer.Produce("connection.update", []byte(`{"a":1}`), "", "inst-1"); err != nil {
		t.Fatalf("Produce: %v", err)
	}
}

func TestDestinationsConfigRejectsDataPastLimit(t *testing.T) {
	path := writeTempFile(t, "oversized.json", `{"destinations":[]}`+strings.Repeat(" ", maxConfigBytes)+`{}`)
	if _, err := NewWebhookProducer("", path, "", nil); err == nil {
		t.Fatal("oversized configuration with a second JSON value was accepted")
	}
}

func TestSaturatedProducerReturnsWithoutWaitingForHTTP(t *testing.T) {
	release := make(chan struct{})
	server := newHybridServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	defer close(release)
	file := writeTempFile(t, "destinations.json", destinationsJSON(t,
		destinationConfig{URL: server.URL, Instances: []string{"inst-1"}, Secret: testSecret},
	))
	producer := newTestProducer(t, server.URL, file, writeCAFile(t, server))
	for range maxConcurrentSends {
		if err := producer.Produce("connection.update", []byte(`{"a":1}`), "", "inst-1"); err != nil {
			t.Fatal(err)
		}
	}
	result := make(chan error, 1)
	go func() { result <- producer.Produce("connection.update", []byte(`{"a":1}`), "", "inst-1") }()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("producer accepted work past the concurrency limit")
		}
	case <-time.After(time.Second):
		t.Fatal("producer blocked when all delivery slots were occupied")
	}
}
