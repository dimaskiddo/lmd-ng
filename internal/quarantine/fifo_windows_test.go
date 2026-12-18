//go:build windows

package quarantine

import "errors"

func mkfifo(path string) error { return errors.New("fifo unsupported on windows") }
