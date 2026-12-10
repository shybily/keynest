package store

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/shybily/keynest/internal/config"
)

const (
	keyA       = "01234567890123456789012345678901"
	keyB       = "abcdefghijklmnopqrstuvwxyz012345"
	authA      = "auth-secret-aaaaaaaaaaaaaaaaaaaaaaaa"
	authB      = "auth-secret-bbbbbbbbbbbbbbbbbbbbbbbb"
	databaseOf = "test"
)

func newDatabase(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "keynest.db")
}

func saveSampleDraft(t *testing.T, repository *Store) {
	t.Helper()
	address := config.Address{Project: "sample", Environment: "test", Service: "api"}
	draft := config.Draft{
		Schema: []config.Field{{Path: "server.port", Label: "Port", Type: "integer"}},
		Values: map[string]any{"server": map[string]any{"port": float64(8080)}},
	}
	if err := repository.SaveDraft(address, draft); err != nil {
		t.Fatal(err)
	}
}

func TestVerificationRecordsAreWrittenOnCreate(t *testing.T) {
	path := newDatabase(t)
	repository, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authA})
	if err != nil {
		t.Fatal(err)
	}
	if !repository.KeyCheckInitialized() {
		t.Fatal("expected verification records to be initialized")
	}
	if repository.AuthSecretRotated() {
		t.Fatal("auth secret must not be reported as rotated on a new database")
	}
	for _, key := range []string{metaEncryptionCheckKey, metaAuthSecretCheckKey} {
		if _, found, err := repository.metaGet(key); err != nil || !found {
			t.Fatalf("missing verification record %q: %v", key, err)
		}
	}
	var version int
	if err := repository.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 3 {
		t.Fatalf("user_version = %d, want 3", version)
	}
	if err := repository.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReopenWithMatchingSecrets(t *testing.T) {
	path := newDatabase(t)
	first, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authA})
	if err != nil {
		t.Fatal(err)
	}
	saveSampleDraft(t, first)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authA})
	if err != nil {
		t.Fatalf("reopen with the same secrets failed: %v", err)
	}
	defer second.Close()
	if second.KeyCheckInitialized() || second.AuthSecretRotated() {
		t.Fatal("matching secrets must not rewrite verification records")
	}
}

func TestWrongEncryptionKeyIsRejected(t *testing.T) {
	path := newDatabase(t)
	first, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authA})
	if err != nil {
		t.Fatal(err)
	}
	saveSampleDraft(t, first)
	var before []byte
	if err := first.db.QueryRow(`SELECT draft_values FROM configs`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyB, AuthSecret: authA}); !errors.Is(err, ErrEncryptionKeyMismatch) {
		t.Fatalf("expected ErrEncryptionKeyMismatch, got %v", err)
	}

	reopened, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authA})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var after []byte
	if err := reopened.db.QueryRow(`SELECT draft_values FROM configs`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("rejected startup modified stored configuration")
	}
}

func TestAuthSecretMismatchAndRotation(t *testing.T) {
	path := newDatabase(t)
	first, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authA})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authB}); !errors.Is(err, ErrAuthSecretMismatch) {
		t.Fatalf("expected ErrAuthSecretMismatch, got %v", err)
	}

	rotated, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authB, RotateAuthSecret: true})
	if err != nil {
		t.Fatalf("rotation should be accepted: %v", err)
	}
	if !rotated.AuthSecretRotated() {
		t.Fatal("rotation was not reported")
	}
	if err := rotated.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authB})
	if err != nil {
		t.Fatalf("rotated secret should now match: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyDatabaseBackfill(t *testing.T) {
	path := newDatabase(t)
	legacy, err := Open(path, keyA)
	if err != nil {
		t.Fatal(err)
	}
	saveSampleDraft(t, legacy)
	if _, err := legacy.db.Exec(`DELETE FROM meta`); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	upgraded, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyA, AuthSecret: authA})
	if err != nil {
		t.Fatalf("backfill with the correct key failed: %v", err)
	}
	if !upgraded.KeyCheckInitialized() {
		t.Fatal("backfill was not reported")
	}
	if err := upgraded.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyB, AuthSecret: authA}); !errors.Is(err, ErrEncryptionKeyMismatch) {
		t.Fatalf("expected ErrEncryptionKeyMismatch after backfill, got %v", err)
	}
}

func TestLegacyDatabaseWithoutDataAcceptsAnyKey(t *testing.T) {
	path := newDatabase(t)
	legacy, err := Open(path, keyA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.db.Exec(`DELETE FROM meta`); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	repository, err := OpenWithOptions(OpenOptions{Path: path, EncryptionSecret: keyB, AuthSecret: authA})
	if err != nil {
		t.Fatalf("empty legacy database should accept the provided key: %v", err)
	}
	if err := repository.Close(); err != nil {
		t.Fatal(err)
	}
}
