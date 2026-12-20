package scanner

import (
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/dimaskiddo/lmd-ng/pkg/yara"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// loadYARA reads the rules LMD ships (rfxn/rfxn.yara) and the operator's own
// (custom.yara and custom.yara.d/*.yar|*.yara), the same places LMD looks.
func loadYARA(cfg *config.Config) *yara.Store {
	sigs := cfg.App.SignaturesDir

	files := []string{filepath.Join(sigs, "rfxn", "rfxn.yara"), filepath.Join(sigs, "custom.yara")}

	for _, pattern := range []string{"*.yar", "*.yara"} {
		extra, _ := filepath.Glob(filepath.Join(sigs, "custom.yara.d", pattern))
		files = append(files, extra...)
	}

	store := yara.New()

	for _, path := range files {
		// An include in a rule file may only reach files inside the signatures folder.
		if err := store.LoadFile(path, sigs); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Warn("Failed to read YARA rules", "file", path, "error", err)
		}
	}

	if store.TotalCount() == 0 {
		log.Debug("No YARA rules found", "dir", sigs)
		return nil
	}

	log.Info("YARA rules loaded", "rules", store.TotalCount(), "skipped", store.SkippedTotal(), "skipped_reasons", store.Skipped)

	return store
}
