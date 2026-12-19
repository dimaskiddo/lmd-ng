package status

import (
	"fmt"
	"os"
	"sync"
	"time"
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// Spinner shows that a long step is running. A nil Spinner does nothing, which
// is what StartSpinner returns when f is not a terminal.
type Spinner struct {
	f    *os.File
	stop chan struct{}
	done chan struct{}
	once sync.Once

	mu   sync.Mutex
	text string
}

// StartSpinner draws a spinner with text on f until Stop is called.
func StartSpinner(f *os.File, text string) *Spinner {
	if !isTerminal(f) {
		return nil
	}

	s := &Spinner{f: f, text: text, stop: make(chan struct{}), done: make(chan struct{})}

	go s.run()

	return s
}

// Set changes the text next to the spinner.
func (s *Spinner) Set(text string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	s.text = text
	s.mu.Unlock()
}

// Stop removes the spinner from the screen. It is safe to call more than once.
func (s *Spinner) Stop() {
	if s == nil {
		return
	}

	s.once.Do(func() { close(s.stop) })

	<-s.done
}

func (s *Spinner) run() {
	defer close(s.done)

	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()

	for i := 0; ; i++ {
		s.mu.Lock()
		text := s.text
		s.mu.Unlock()

		fmt.Fprintf(s.f, "\r\x1b[K%s %s", spinnerFrames[i%len(spinnerFrames)], text)

		select {
		case <-s.stop:
			fmt.Fprint(s.f, "\r\x1b[K")
			return
		case <-tick.C:
		}
	}
}
