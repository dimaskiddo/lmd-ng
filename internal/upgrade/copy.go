package upgrade

import (
	"fmt"
	"io"
	"os"
)

// copyFile copies a file from src to dst using streaming I/O, preserving the
// source file mode. Data is never loaded entirely into memory.
func copyFile(src, dst string) error {
	srcFile, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("failed to open source %s: %w", src, err)
	}
	defer srcFile.Close()

	srcInfo, err := srcFile.Stat()
	if err != nil {
		return fmt.Errorf("failed to stat source %s: %w", src, err)
	}

	dstFile, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, srcInfo.Mode())
	if err != nil {
		return fmt.Errorf("failed to create destination %s: %w", dst, err)
	}

	_, err = io.Copy(dstFile, srcFile)
	if err == nil {
		err = dstFile.Sync()
	}

	// A failed close can mean the last bytes never reached the disk.
	if closeErr := dstFile.Close(); err == nil {
		err = closeErr
	}

	if err != nil {
		return fmt.Errorf("failed to copy %s to %s: %w", src, dst, err)
	}

	return nil
}
