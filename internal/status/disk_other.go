//go:build !unix

package status

func freeBytes(string) (uint64, bool) { return 0, false }
