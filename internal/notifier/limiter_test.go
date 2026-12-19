package notifier

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type sink struct {
	mu  sync.Mutex
	got []Detection
}

func (s *sink) SendDetection(_ context.Context, d Detection) error {
	s.mu.Lock()
	s.got = append(s.got, d)
	s.mu.Unlock()

	return nil
}

func (s *sink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.got)
}

func newTestLimiter(s *sink, clock *time.Time) *Limiter {
	l := NewLimiter(s)
	l.now = func() time.Time { return *clock }

	return l
}

func TestLimiterReportsAFindingThatStaysOnDiskOnlyOnce(t *testing.T) {
	s, clock := &sink{}, time.Now()
	l := newTestLimiter(s, &clock)

	d := Detection{FilePath: "/up/a.php", Signature: "Sig", Heuristic: true}
	for i := 0; i < 5; i++ {
		l.SendDetection(context.Background(), d)
	}

	if s.count() != 1 {
		t.Fatalf("a repeated finding was sent %d times, want 1", s.count())
	}

	clock = clock.Add(25 * time.Hour)
	l.SendDetection(context.Background(), d)
	if s.count() != 2 {
		t.Fatalf("a finding still present after a day must be reported again, sent %d", s.count())
	}
}

func TestLimiterNeverHidesRepeatedQuarantines(t *testing.T) {
	s, clock := &sink{}, time.Now()
	l := newTestLimiter(s, &clock)

	d := Detection{FilePath: "/up/a.php", Signature: "Sig", Quarantined: true}
	l.SendDetection(context.Background(), d)
	l.SendDetection(context.Background(), d)

	if s.count() != 2 {
		t.Fatalf("a re-uploaded quarantined file was suppressed: %d sent", s.count())
	}
}

func TestLimiterGroupsABurstIntoOneSummary(t *testing.T) {
	s, clock := &sink{}, time.Now()
	l := newTestLimiter(s, &clock)

	for i := 0; i < 25; i++ {
		l.SendDetection(context.Background(), Detection{FilePath: fmt.Sprintf("/up/%d.php", i), Signature: "Sig", Quarantined: true})
	}

	if s.count() != burstLimit {
		t.Fatalf("%d messages went out during the burst, want %d", s.count(), burstLimit)
	}

	l.mu.Lock()
	l.timer.Stop()
	l.mu.Unlock()
	l.flush()

	if s.count() != burstLimit+1 {
		t.Fatalf("expected exactly one summary, %d messages in total", s.count())
	}

	sum := s.got[len(s.got)-1]
	if sum.Count != 20 || len(sum.Samples) != maxSamples {
		t.Errorf("summary = count %d samples %d, want 20 and %d", sum.Count, len(sum.Samples), maxSamples)
	}
	if sum.Title() != "LMD-NG: 20 More Files Need Attention" {
		t.Errorf("summary title %q", sum.Title())
	}

	clock = clock.Add(2 * time.Minute)
	l.SendDetection(context.Background(), Detection{FilePath: "/up/later.php", Quarantined: true})
	if s.count() != burstLimit+2 {
		t.Error("sending must resume once the window has passed")
	}
}

func TestLimiterDoesNotHideASecondBurstNoticeOnTheSameFolder(t *testing.T) {
	s, clock := &sink{}, time.Now()
	l := newTestLimiter(s, &clock)

	d := Detection{Burst: "content", FilePath: "/home/u", Count: 60}
	l.SendDetection(context.Background(), d)
	l.SendDetection(context.Background(), d)

	if s.count() != 2 {
		t.Errorf("%d notices sent; the detector's own cooldown decides, not the repeat filter", s.count())
	}
}

func TestFlushSendsTheHeldSummaryBeforeAProcessExits(t *testing.T) {
	s, clock := &sink{}, time.Now()
	l := newTestLimiter(s, &clock)

	for i := 0; i < burstLimit+4; i++ {
		l.SendDetection(context.Background(), Detection{FilePath: fmt.Sprintf("/up/%d.php", i), Quarantined: true})
	}

	Flush(context.Background(), l)

	if s.count() != burstLimit+1 || s.got[len(s.got)-1].Count != 4 {
		t.Fatalf("sent %d messages, last %+v; want the held 4 in one summary", s.count(), s.got[len(s.got)-1])
	}

	Flush(context.Background(), l)
	if s.count() != burstLimit+1 {
		t.Error("a second flush must send nothing")
	}

	Flush(context.Background(), &sink{}) // a notifier without Flush is fine
}

func TestBurstNoticesAreNeverHeldBackByTheMessageLimit(t *testing.T) {
	s, clock := &sink{}, time.Now()
	l := newTestLimiter(s, &clock)

	for i := 0; i < burstLimit+3; i++ {
		l.SendDetection(context.Background(), Detection{FilePath: fmt.Sprintf("/up/%d.php", i), Quarantined: true})
	}

	l.SendDetection(context.Background(), Detection{Burst: "content", FilePath: "/home/u", Count: 60})

	if last := s.got[len(s.got)-1]; last.Burst == "" {
		t.Errorf("the unusual-changes notice was swallowed into a summary: %+v", last)
	}
}

type flaky struct{ fail bool }

func (f *flaky) SendDetection(context.Context, Detection) error {
	if f.fail {
		return io.ErrUnexpectedEOF
	}

	return nil
}

func TestAFailedSendIsRetriedOnTheNextScan(t *testing.T) {
	inner, clock := &flaky{fail: true}, time.Now()
	l := NewLimiter(inner)
	l.now = func() time.Time { return clock }

	d := Detection{FilePath: "/up/a.php", Signature: "Sig"}

	if err := l.SendDetection(context.Background(), d); err == nil {
		t.Fatal("expected the send error")
	}

	inner.fail = false

	counter := &sink{}
	l.inner = counter

	l.SendDetection(context.Background(), d)

	if counter.count() != 1 {
		t.Error("a finding whose alert was never delivered must not be muted for a day")
	}
}

func TestASummaryOfOneFileStillReadsAsASummary(t *testing.T) {
	d := Detection{Count: 1, Samples: []string{"/up/6.php"}}

	if got := d.Title(); got != "LMD-NG: 1 More File Needs Attention" {
		t.Errorf("title = %q", got)
	}

	if strings.Contains(d.Summary("h"), "threat") || strings.Contains(d.Advice(), "quarantine add ''") {
		t.Errorf("a one-file summary was rendered as a detection: %q / %q", d.Summary("h"), d.Advice())
	}

	if fields := d.Fields(); len(fields) != 1 || fields[0].Label != "Files" {
		t.Errorf("fields = %v", fields)
	}
}

func TestAFailedSummaryDoesNotMuteTheFindingsItHeld(t *testing.T) {
	inner, clock := &sink{}, time.Now()
	l := newTestLimiter(inner, &clock)

	for i := 0; i < burstLimit+2; i++ {
		l.SendDetection(context.Background(), Detection{FilePath: fmt.Sprintf("/up/%d.php", i), Signature: "Sig"})
	}

	l.inner = &flaky{fail: true}
	l.Flush(context.Background())

	l.inner = inner
	clock = clock.Add(2 * time.Minute)
	before := inner.count()

	l.SendDetection(context.Background(), Detection{FilePath: fmt.Sprintf("/up/%d.php", burstLimit), Signature: "Sig"})

	if inner.count() != before+1 {
		t.Error("a finding whose summary never arrived stayed muted")
	}
}

func TestLimiterNeverHidesRepeatedCleanings(t *testing.T) {
	s, clock := &sink{}, time.Now()
	l := newTestLimiter(s, &clock)

	d := Detection{FilePath: "/up/a.php", Signature: "Sig", Cleaned: true}
	for range 3 {
		l.SendDetection(context.Background(), d)
	}

	if s.count() != 3 {
		t.Fatalf("a cleaned file is infected again each time, got %d of 3 notices", s.count())
	}
}

func TestACleanedFileReadsAsHandledAndCalm(t *testing.T) {
	d := Detection{FilePath: "/up/a.php", Signature: "php.inject.n1zb.1", Cleaned: true}

	if got := d.Title(); got != "LMD-NG: Threat Cleaned" {
		t.Errorf("title = %q", got)
	}

	if s := d.Summary("web1"); !strings.Contains(s, "removed") || strings.Contains(s, "quarantine.") {
		t.Errorf("summary = %q", s)
	}

	if a := d.Advice(); !strings.Contains(a, "lmd-ng quarantine list") {
		t.Errorf("advice = %q", a)
	}

	if d.tone() != toneRemoved {
		t.Errorf("tone = %v", d.tone())
	}
}
