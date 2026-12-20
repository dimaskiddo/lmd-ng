package archive_test

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"time"

	"github.com/dimaskiddo/lmd-ng/pkg/archive"
)

func ExampleSession_Walk() {
	var buf bytes.Buffer

	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("a.txt")
	_, _ = w.Write([]byte("hello"))
	_ = zw.Close()

	sess := archive.NewSession(archive.Limits{
		MaxDepth: 2, MaxEntries: 100, MaxEntrySize: 1 << 20, MaxTotalSize: 1 << 20,
		MaxRatio: 100, Timeout: time.Second, MemoryLimit: 1 << 20,
	}, int64(buf.Len()))

	err := sess.Walk(context.Background(), bytes.NewReader(buf.Bytes()), int64(buf.Len()),
		func(name string, c archive.Content, size int64) bool {
			body, _ := io.ReadAll(c)
			fmt.Printf("%s: %s\n", name, body)

			return false
		})
	fmt.Println(err)

	// Output:
	// a.txt: hello
	// <nil>
}
