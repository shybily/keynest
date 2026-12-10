package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shybily/keynest/internal/config"
	"github.com/shybily/keynest/internal/secure"
)

func TestCustomLoggerAdapters(t *testing.T) {
	var receivedLevel LogLevel
	var receivedEvent string
	var receivedFields LogFields
	custom := LoggerFunc(func(level LogLevel, event, message string, fields LogFields) {
		receivedLevel = level
		receivedEvent = event
		receivedFields = fields
	})
	custom.Log(LogLevelWarn, "sdk_test", "test message", LogFields{"status": 503})

	if receivedLevel != LogLevelWarn || receivedEvent != "sdk_test" {
		t.Fatalf("custom logger received level=%q event=%q", receivedLevel, receivedEvent)
	}
	if receivedFields["status"] != 503 {
		t.Fatalf("custom logger fields=%v", receivedFields)
	}

	NewSlogLogger(slog.New(slog.NewTextHandler(io.Discard, nil))).Log(
		LogLevelInfo, "sdk_test", "test message", LogFields{"status": 200},
	)
}

func TestFetchAndGet(t *testing.T) {
	privatePEM, publicPEM, err := secure.GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	address := Address{Project: "project", Environment: "prod", Service: "api"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("Authorization header = %q", r.Header.Get("Authorization"))
		}
		if r.URL.Path != "/api/v1/configs/project/prod/api" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		plain, _ := json.Marshal(Document{
			Address: address, Version: 7,
			Values: map[string]any{"http": map[string]any{"port": float64(8080)}},
		})
		envelope, err := secure.Encrypt(publicPEM, "key-1", config.Address{
			Project: address.Project, Environment: address.Environment,
			Service: address.Service,
		}, 7, plain)
		if err != nil {
			t.Errorf("encrypt test payload: %v", err)
			return
		}
		_ = json.NewEncoder(w).Encode(envelope)
	}))
	defer server.Close()

	client, err := New(server.URL, "test-token", privatePEM, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	var target struct {
		HTTP struct {
			Port int `json:"port"`
		} `json:"http"`
	}
	version, err := client.Get(context.Background(), address, &target)
	if err != nil {
		t.Fatal(err)
	}
	if version != 7 || target.HTTP.Port != 8080 {
		t.Fatalf("Get() = version %d, config %#v", version, target)
	}
}

func TestDefaultHTTPClientUsesKeepAliveTransport(t *testing.T) {
	privatePEM, _, err := secure.GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New("http://127.0.0.1:8080", "test-token", privatePEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("default transport = %T, want *http.Transport", client.http.Transport)
	}
	if transport.DialContext == nil || !transport.ForceAttemptHTTP2 {
		t.Fatalf("keepalive transport is incomplete: %#v", transport)
	}
	if transport.MaxIdleConnsPerHost < 8 || transport.IdleConnTimeout <= 0 {
		t.Fatalf("idle pool too small: max-per-host=%d idle=%s",
			transport.MaxIdleConnsPerHost, transport.IdleConnTimeout)
	}
	if client.http.Timeout != 10*time.Second {
		t.Fatalf("client timeout = %s", client.http.Timeout)
	}
}

func TestProvidedClientIsClonedAndGetsKeepAlive(t *testing.T) {
	privatePEM, _, err := secure.GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	supplied := &http.Client{Timeout: 5 * time.Second}
	client, err := New("http://127.0.0.1:8080", "test-token", privatePEM, supplied)
	if err != nil {
		t.Fatal(err)
	}
	if client.http == supplied {
		t.Fatal("SDK mutated the caller's http.Client")
	}
	if supplied.Transport != nil {
		t.Fatal("caller's Transport was modified")
	}
	if client.http.Timeout != 5*time.Second {
		t.Fatalf("cloned timeout = %s, want 5s", client.http.Timeout)
	}
	if _, ok := client.http.Transport.(*http.Transport); !ok {
		t.Fatalf("cloned transport = %T, want *http.Transport", client.http.Transport)
	}
}

func TestFetchReusesHTTPConnection(t *testing.T) {
	privatePEM, publicPEM, err := secure.GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	address := Address{Project: "project", Environment: "prod", Service: "api"}
	plain, err := json.Marshal(Document{Address: address, Version: 9, Values: map[string]any{"port": 8080}})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := secure.Encrypt(publicPEM, "key-1", config.Address{
		Project: address.Project, Environment: address.Environment, Service: address.Service,
	}, 9, plain)
	if err != nil {
		t.Fatal(err)
	}
	var newConns atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(envelope)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	server.Start()
	defer server.Close()

	client, err := New(server.URL, "test-token", privatePEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := client.Fetch(context.Background(), address); err != nil {
			t.Fatalf("Fetch #%d: %v", i+1, err)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("new TCP connections = %d, want 1 (keepalive reuse)", got)
	}
}

func TestFetchUsesETagCache(t *testing.T) {
	privatePEM, publicPEM, err := secure.GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	address := Address{Project: "project", Environment: "prod", Service: "api"}
	plain, err := json.Marshal(Document{
		Address: address,
		Version: 3,
		Values:  map[string]any{"port": float64(8080)},
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := secure.Encrypt(publicPEM, "key-1", config.Address{
		Project:     address.Project,
		Environment: address.Environment,
		Service:     address.Service,
	}, 3, plain)
	if err != nil {
		t.Fatal(err)
	}

	var ifNoneMatch string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ifNoneMatch = r.Header.Get("If-None-Match")
		if ifNoneMatch == `"3"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_ = json.NewEncoder(w).Encode(envelope)
	}))
	defer server.Close()

	cacheDir := t.TempDir()
	client, err := NewWithOptions(server.URL, "test-token", privatePEM, server.Client(), Options{CacheDir: cacheDir})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	if _, err := client.Fetch(context.Background(), address); err != nil {
		t.Fatalf("initial Fetch: %v", err)
	}
	document, err := client.Fetch(context.Background(), address)
	if err != nil {
		t.Fatalf("conditional Fetch: %v", err)
	}
	if ifNoneMatch != `"3"` {
		t.Fatalf("If-None-Match = %q, want %q", ifNoneMatch, `"3"`)
	}
	if document.Version != 3 {
		t.Fatalf("document version = %d, want 3", document.Version)
	}
}

func TestFetchUsesPersistentCacheWhenCenterUnavailable(t *testing.T) {
	privatePEM, publicPEM, err := secure.GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	address := Address{Project: "project", Environment: "prod", Service: "api"}
	plain, err := json.Marshal(Document{
		Address: address, Version: 7,
		Values: map[string]any{"password": "dont-persist-this-plaintext"},
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := secure.Encrypt(publicPEM, "key-1", config.Address{
		Project: address.Project, Environment: address.Environment,
		Service: address.Service,
	}, 7, plain)
	if err != nil {
		t.Fatal(err)
	}

	var status atomic.Int32
	status.Store(http.StatusOK)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code := int(status.Load()); code != http.StatusOK {
			http.Error(w, http.StatusText(code), code)
			return
		}
		_ = json.NewEncoder(w).Encode(envelope)
	}))
	defer server.Close()

	cacheDir := filepath.Join(t.TempDir(), "cache")
	client, err := NewWithOptions(server.URL, "test-token", privatePEM, server.Client(), Options{
		CacheDir: cacheDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := client.Fetch(context.Background(), address)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Version != 7 {
		t.Fatalf("fresh version = %d, want 7", fresh.Version)
	}
	if _, err := client.Fetch(context.Background(), address); err != nil {
		t.Fatalf("refresh existing cache file: %v", err)
	}

	files, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("cache file count = %d, want 1", len(files))
	}
	cachedBytes, err := os.ReadFile(filepath.Join(cacheDir, files[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cachedBytes), "dont-persist-this-plaintext") {
		t.Fatal("cache contains plaintext configuration")
	}

	status.Store(http.StatusServiceUnavailable)
	var fallbackCalls int
	restarted, err := NewWithOptions(server.URL, "test-token", privatePEM, server.Client(), Options{
		CacheDir: cacheDir,
		OnFallback: func(Address, error) {
			fallbackCalls++
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	stale, err := restarted.Fetch(context.Background(), address)
	if err != nil {
		t.Fatal(err)
	}
	if stale.Version != 7 || stale.Values["password"] != "dont-persist-this-plaintext" {
		t.Fatalf("cached document = %#v", stale)
	}
	if fallbackCalls != 1 {
		t.Fatalf("fallback callback count = %d, want 1", fallbackCalls)
	}

	watchCtx, cancelWatch := context.WithCancel(context.Background())
	watchStarted := make(chan struct{}, 1)
	watchDone := make(chan error, 1)
	go func() {
		watchDone <- restarted.Watch(watchCtx, address, 5*time.Millisecond, func(document Document) error {
			if document.Version != 7 {
				t.Errorf("watch document version = %d, want 7", document.Version)
			}
			watchStarted <- struct{}{}
			return nil
		})
	}()
	select {
	case <-watchStarted:
	case <-time.After(time.Second):
		cancelWatch()
		t.Fatal("Watch() did not deliver the cached configuration")
	}
	time.Sleep(25 * time.Millisecond)
	cancelWatch()
	if err := <-watchDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("Watch() error = %v, want context cancellation", err)
	}

	status.Store(http.StatusUnauthorized)
	if _, err := restarted.Fetch(context.Background(), address); err == nil {
		t.Fatal("Fetch() succeeded with an unauthorized response")
	}
	if fallbackCalls != 1 {
		t.Fatalf("unauthorized response used fallback; callback count = %d", fallbackCalls)
	}
}

func TestWatchSurvivesTransientFailures(t *testing.T) {
	privatePEM, publicPEM, err := secure.GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	address := Address{Project: "project", Environment: "prod", Service: "api"}
	plain, err := json.Marshal(Document{Address: address, Version: 11, Values: map[string]any{"port": float64(8080)}})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := secure.Encrypt(publicPEM, "key-1", config.Address{
		Project: address.Project, Environment: address.Environment, Service: address.Service,
	}, 11, plain)
	if err != nil {
		t.Fatal(err)
	}

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) <= 2 {
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(envelope)
	}))
	defer server.Close()

	client, err := New(server.URL, "test-token", privatePEM, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changed := make(chan int, 1)
	done := make(chan error, 1)
	go func() {
		done <- client.Watch(ctx, address, 5*time.Millisecond, func(document Document) error {
			changed <- document.Version
			return nil
		})
	}()
	select {
	case version := <-changed:
		if version != 11 {
			t.Fatalf("watch version = %d, want 11", version)
		}
	case err := <-done:
		t.Fatalf("Watch() exited before recovery: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("Watch() did not recover after transient failures")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Watch() error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Watch() did not stop after cancellation")
	}
}

func TestWatchRetriesFailedCallback(t *testing.T) {
	privatePEM, publicPEM, err := secure.GenerateKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	address := Address{Project: "project", Environment: "prod", Service: "api"}
	plain, err := json.Marshal(Document{Address: address, Version: 4, Values: map[string]any{"port": float64(8080)}})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := secure.Encrypt(publicPEM, "key-1", config.Address{
		Project: address.Project, Environment: address.Environment, Service: address.Service,
	}, 4, plain)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(envelope)
	}))
	defer server.Close()

	client, err := New(server.URL, "test-token", privatePEM, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	succeeded := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- client.Watch(ctx, address, 5*time.Millisecond, func(Document) error {
			if calls.Add(1) == 1 {
				return errors.New("temporary callback failure")
			}
			select {
			case succeeded <- struct{}{}:
			default:
			}
			return nil
		})
	}()
	select {
	case <-succeeded:
	case err := <-done:
		t.Fatalf("Watch() exited after callback failure: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("Watch() did not retry a failed callback")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Watch() error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Watch() did not stop after cancellation")
	}
}
