package disinfect_test

import (
	"fmt"
	"strings"

	"github.com/dimaskiddo/lmd-ng/pkg/disinfect"
)

func ExampleScript_Apply() {
	script, err := disinfect.ParseScript([]string{`s/BAD//g`})
	if err != nil {
		fmt.Println(err)
		return
	}

	var out strings.Builder

	changed, err := script.Apply(strings.NewReader("a BAD b\nclean\n"), &out)
	fmt.Printf("%v %v %q\n", changed, err, out.String())

	// Output: true <nil> "a  b\nclean\n"
}
