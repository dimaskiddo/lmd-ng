package yara_test

import (
	"context"
	"fmt"
	"strings"

	"github.com/dimaskiddo/lmd-ng/pkg/yara"
)

func ExampleStore_Match() {
	store := yara.New()

	rules := `rule demo { strings: $a = "evil" nocase condition: $a }`
	if err := store.Load(strings.NewReader(rules), "example"); err != nil {
		fmt.Println(err)
		return
	}

	content := []byte("some EVIL bytes")
	fmt.Println(store.Match(context.Background(), content, int64(len(content))))

	// Output: [demo]
}
