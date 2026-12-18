//go:build windows

package scanner

import (
	"os"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

// ownerFilter is a no-op on Windows (no Unix UID/GID semantics).
type ownerFilter struct{}

func newOwnerFilter(*config.Config) ownerFilter { return ownerFilter{} }

func (ownerFilter) skip(string, os.FileInfo) bool { return false }
