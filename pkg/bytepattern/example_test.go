package bytepattern_test

import (
	"fmt"

	"github.com/dimaskiddo/lmd-ng/pkg/bytepattern"
)

func ExamplePattern_Match() {
	p, err := bytepattern.Parse("4d5a??00{2-4}5045")
	if err != nil {
		fmt.Println(err)
		return
	}

	fmt.Println(p.Match([]byte{0x4d, 0x5a, 0x90, 0x00, 1, 2, 3, 0x50, 0x45}, -1))

	// Output: true
}
