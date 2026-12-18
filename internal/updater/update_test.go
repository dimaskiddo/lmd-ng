package updater

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func TestDownloadClamAVRejectsInvalidCVDKeepsOld(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>captive portal</html>"))
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	local := filepath.Join(dir, "daily.cvd")
	good := "ClamAV-VDB:good-database"
	if err := os.WriteFile(local, []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	u := NewUpdater(cfg)

	updated, err := u.downloadClamAVDatabase(t.Context(), srv.URL+"/daily.cvd", local, "1.0")
	if err == nil || updated {
		t.Fatalf("updated=%v err=%v, want error for invalid CVD", updated, err)
	}

	if got, _ := os.ReadFile(local); string(got) != good {
		t.Fatalf("good database was replaced by invalid download: %q", got)
	}

	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestUpdateReportsFailureAndChange(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)

	cfg := &config.Config{}
	cfg.App.SignaturesDir = t.TempDir()
	cfg.Updater.AutoUpdateSignatures = true
	cfg.Updater.SignatureVersionURL = srv.URL + "/maldet.sigs.ver"
	cfg.Updater.SignaturePackURL = srv.URL + "/pack.tgz"
	cfg.Updater.RemoteURITimeout = "5s"

	changed, err := NewUpdater(cfg).Update(t.Context())
	if err == nil {
		t.Fatal("Update must report an error when every source fails")
	}
	if changed {
		t.Fatal("changed must be false when nothing was updated")
	}
	if !strings.Contains(err.Error(), "LMD") {
		t.Fatalf("error should name the failing source: %v", err)
	}
}

func TestUpdateNothingEnabledIsNotAnError(t *testing.T) {
	changed, err := NewUpdater(&config.Config{}).Update(t.Context())
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v, want false/nil", changed, err)
	}
}
