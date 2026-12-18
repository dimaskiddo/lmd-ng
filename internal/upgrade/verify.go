package upgrade

import (
	"fmt"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// verifyFileHash asserts that the file at path hashes to expectedHexSha256.
func verifyFileHash(path, expectedHexSha256 string) error {
	actual, err := util.FileDigest(path, 64)
	if err != nil {
		return err
	}

	if actual != expectedHexSha256 {
		return fmt.Errorf("checksum mismatch for %s: expected %s, got %s",
			path, expectedHexSha256, actual)
	}

	return nil
}
