//go:build integration

package local_test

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
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evolution-foundation/evolution-go/pkg/config"
	webhook "github.com/evolution-foundation/evolution-go/pkg/events/webhook"
	logger "github.com/evolution-foundation/evolution-go/pkg/logger"
)

func TestSignedWebhookAcrossDockerNetwork(t *testing.T) {
	secret := os.Getenv("SMOKE_WEBHOOK_SECRET")
	instanceID := os.Getenv("SMOKE_WEBHOOK_INSTANCE_ID")
	if secret == "" || instanceID == "" {
		t.Fatal("run tests/local/webhook-smoke.sh to start the isolated receiver")
	}
	peer, err := url.Parse("http://receiver:8080")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	before := processedCount(t, client, peer.String())

	var calls atomic.Int32
	type ack struct {
		id, signedAt string
		curve        tls.CurveID
		receiverCode int
		bodyHash     [sha256.Size]byte
	}
	acks := make(chan ack, 8)
	proxy := httputil.NewSingleHostReverseProxy(peer)
	proxy.ModifyResponse = func(response *http.Response) error {
		// Make the first successful processing appear to have failed in transit.
		// A retry must reuse the ID and must not apply the effect a second time.
		code := response.StatusCode
		if code >= 200 && code < 300 && calls.Add(1) == 1 {
			response.StatusCode = http.StatusServiceUnavailable
			response.Status = "503 Service Unavailable"
			response.Header.Set("Retry-After", "1")
		}
		return nil
	}
	ingress := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, signedAt, curve := r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), r.TLS.CurveID
		hash := sha256.New()
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.TeeReader(r.Body, hash), r.Body}
		capture := &captureStatus{ResponseWriter: w}
		proxy.ServeHTTP(capture, r)
		delivery := ack{id: id, signedAt: signedAt, curve: curve, receiverCode: capture.code}
		hash.Sum(delivery.bodyHash[:0])
		acks <- delivery
	}))
	ingress.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	ingress.StartTLS()
	t.Cleanup(ingress.Close)

	files := t.TempDir()
	caFile := filepath.Join(files, "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ingress.Certificate().Raw})
	if err := os.WriteFile(caFile, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(files, "webhook.json")
	destination := ingress.URL + "/events"
	doc, err := json.Marshal(map[string]any{"destinations": []map[string]any{{
		"url": destination, "instances": []string{instanceID}, "secret": secret,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	sender, err := webhook.NewWebhookProducer(destination, configFile, caFile, logger.NewLoggerManager(&config.Config{
		LogDirectory: files, LogMaxSize: 1,
	}))
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.MarshalIndent(map[string]string{"instanceId": instanceID, "event": "LOCAL_SMOKE"}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.Produce("local.event", body, destination, instanceID); err != nil {
		t.Fatal(err)
	}
	first, second := await(t, acks), await(t, acks)
	if hash := sha256.Sum256(body); first.bodyHash != hash || second.bodyHash != hash {
		t.Fatal("delivery changed the original JSON bytes")
	}
	if first.id == "" || second.id != first.id || first.signedAt == "" || second.signedAt == "" {
		t.Fatal("retry did not preserve the signed delivery ID and timestamp header")
	}
	if first.curve != tls.X25519MLKEM768 || second.curve != first.curve {
		t.Fatalf("negotiated group: %s / %s", first.curve, second.curve)
	}
	if first.receiverCode != 503 || second.receiverCode < 200 || second.receiverCode >= 300 {
		t.Fatalf("statuses after the forward/ack boundary: %d then %d", first.receiverCode, second.receiverCode)
	}
	if got := processedCount(t, client, peer.String()); got != before+1 {
		t.Fatalf("receiver applied %d effects across the retry; want 1", got-before)
	}
	t.Logf("negotiated %s with TLS 1.3; one effect across two signed deliveries", first.curve)

	// Negative cases exercise only the isolated test receiver and synthetic events.
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		t.Fatal(err)
	}
	const denialID = "dfbe8383-653c-4aa2-9d3a-c49314efd8fd"
	for _, tc := range []struct {
		name         string
		signed, sent []byte
		delta        time.Duration
		omit         bool
		want         int
	}{
		{"unsigned", body, body, 0, true, http.StatusBadRequest},
		{"tampered", body, append(bytes.Clone(body), '\n'), 0, false, 401},
		{"expired", body, body, -10 * time.Minute, false, 401},
		{"different instance", []byte(`{"instanceId":"unconfigured","event":"LOCAL_SMOKE"}`), []byte(`{"instanceId":"unconfigured","event":"LOCAL_SMOKE"}`), 0, false, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, peer.String()+"/events", bytes.NewReader(tc.sent))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if !tc.omit {
				ts := strconv.FormatInt(time.Now().Add(tc.delta).Unix(), 10)
				mac := hmac.New(sha256.New, key)
				_, _ = mac.Write([]byte(denialID + "." + ts + "."))
				_, _ = mac.Write(tc.signed)
				req.Header.Set("webhook-id", denialID)
				req.Header.Set("webhook-timestamp", ts)
				req.Header.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
			}
			response, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.want {
				t.Fatalf("status %d, want %d", response.StatusCode, tc.want)
			}
		})
	}
	if got := processedCount(t, client, peer.String()); got != before+1 {
		t.Fatalf("negative cases caused %d extra effects", got-before-1)
	}
}

func processedCount(t *testing.T, client *http.Client, base string) int {
	t.Helper()
	response, err := client.Get(base + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("receiver readiness status %d", response.StatusCode)
	}
	var health struct{ Processed int }
	if err := json.NewDecoder(response.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	return health.Processed
}

func await[T any](t *testing.T, events <-chan T) T {
	t.Helper()
	select {
	case event := <-events:
		return event
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for the signed delivery")
		var zero T
		return zero
	}
}

type captureStatus struct {
	http.ResponseWriter
	code int
}

func (w *captureStatus) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}
