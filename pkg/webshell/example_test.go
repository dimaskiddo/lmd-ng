package webshell_test

import (
	"fmt"

	"github.com/dimaskiddo/lmd-ng/pkg/webshell"
)

func ExampleCandidate() {
	fmt.Println(webshell.Candidate([]byte("hello"), "notes.txt"), webshell.Candidate([]byte("hello"), "a.php"))

	// Output: false true
}

func ExampleScore() {
	name, score := webshell.Score([]byte(`<?php @eval($_POST['x']); ?>`), "a.php")
	fmt.Println(name, score >= webshell.Threshold)

	// Output: Score.PHP.WebShell true
}
