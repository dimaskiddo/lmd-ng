package scanner

import (
	"os"
	"path/filepath"

	"github.com/dimaskiddo/lmd-ng/pkg/clamav"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// loadYARA reads the rules LMD ships (rfxn/rfxn.yara) and the operator's own
// (custom.yara and custom.yara.d/*.yar|*.yara), the same places LMD looks.
func loadYARA(cfg *config.Config) *clamav.YARAStore {
	sigs := cfg.App.SignaturesDir

	files := []string{filepath.Join(sigs, "rfxn", "rfxn.yara"), filepath.Join(sigs, "custom.yara")}

	for _, pattern := range []string{"*.yar", "*.yara"} {
		extra, _ := filepath.Glob(filepath.Join(sigs, "custom.yara.d", pattern))
		files = append(files, extra...)
	}

	store := clamav.NewYARAStore()

	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Warn("Failed to open YARA rules", "file", path, "error", err)
			}

			continue
		}

		if err := store.LoadYARA(f, path); err != nil {
			log.Warn("Failed to read YARA rules", "file", path, "error", err)
		}

		f.Close()
	}

	if store.TotalCount() == 0 {
		log.Debug("No YARA rules found", "dir", sigs)
		return nil
	}

	log.Info("YARA rules loaded", "rules", store.TotalCount(), "skipped", store.SkippedTotal(), "skipped_reasons", store.Skipped)

	return store
}
