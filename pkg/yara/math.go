package yara

import (
	"math"
	"strconv"
)

// ystat accumulates one statistic over bytes fed to it in order.
type ystat func(extra float64) (feed func([]byte), done func() yval)

// yhist counts the byte values of a range, which is all that entropy, mean,
// deviation, count, percentage and mode need.
type yhist struct {
	counts [256]int64
	total  int64
}

func newHist(b []byte) *yhist {
	h := &yhist{}
	h.add(b)

	return h
}

func (h *yhist) add(b []byte) {
	for _, x := range b {
		h.counts[x]++
	}

	h.total += int64(len(b))
}

// hist counts the bytes of [off, off+n) of the file once for all the functions
// that ask for the same range.
func (c *yctx) hist(off, n int64) (*yhist, ystate) {
	key := [2]int64{off, n}

	if h, ok := c.hists[key]; ok {
		return h, yOK
	}

	if len(c.hists) >= maxCachedRanges {
		c.spare = yhist{}

		if st := c.stream(off, n, c.spare.add); st != yOK {
			return nil, st
		}

		return &c.spare, yOK
	}

	h := &yhist{}

	if st := c.stream(off, n, h.add); st != yOK {
		return nil, st
	}

	if c.hists == nil {
		c.hists = map[[2]int64]*yhist{}
	}

	c.hists[key] = h

	return h, yOK
}

func histEntropy(h *yhist, _ float64) yval {
	e := 0.0

	for _, n := range h.counts {
		if n > 0 {
			p := float64(n) / float64(h.total)
			e -= p * math.Log2(p)
		}
	}

	return vflt(e)
}

func histMean(h *yhist, _ float64) yval {
	if h.total == 0 {
		return vundef
	}

	var sum float64

	for x, n := range h.counts {
		sum += float64(x) * float64(n)
	}

	return vflt(sum / float64(h.total))
}

// histDeviation is the mean absolute deviation from the given mean.
func histDeviation(h *yhist, mean float64) yval {
	if h.total == 0 {
		return vundef
	}

	var sum float64

	for x, n := range h.counts {
		sum += math.Abs(float64(x)-mean) * float64(n)
	}

	return vflt(sum / float64(h.total))
}

// statSerialCorrelation is the serial correlation coefficient of ent(1).
func statSerialCorrelation(float64) (func([]byte), func() yval) {
	var (
		first          = true
		first0, last   float64
		t1, t2, t3, tn float64
	)

	return func(b []byte) {
			for _, x := range b {
				c := float64(x)

				if first {
					first = false
					first0 = c
				} else {
					t1 += last * c
				}

				t2 += c
				t3 += c * c
				last = c
				tn++
			}
		}, func() yval {
			if tn == 0 {
				return vundef
			}

			t1 += last * first0
			t2 *= t2

			scc := tn*t3 - t2
			if scc == 0 {
				return vflt(-100000)
			}

			return vflt((tn*t1 - t2) / scc)
		}
}

// statMonteCarloPi is how far from pi the Monte Carlo estimate of ent(1) is, as a ratio.
func statMonteCarloPi(float64) (func([]byte), func() yval) {
	const samples = 6

	var (
		window        [samples]byte
		fill          int
		inside, count float64
	)

	limit := math.Pow(math.Pow(256, samples/2)-1, 2)

	return func(b []byte) {
			for _, x := range b {
				window[fill] = x

				if fill++; fill < samples {
					continue
				}

				fill = 0
				count++

				var mx, my float64

				for j := 0; j < samples/2; j++ {
					mx = mx*256 + float64(window[j])
					my = my*256 + float64(window[j+samples/2])
				}

				if mx*mx+my*my <= limit {
					inside++
				}
			}
		}, func() yval {
			if count == 0 {
				return vundef
			}

			pi := 4 * inside / count

			return vflt(math.Abs((math.Pi - pi) / math.Pi))
		}
}

// addHistStat registers a statistic of the byte counts over (offset, size) and
// over a string; with hasExtra both take a final number.
func addHistStat(funcs map[string][]*yfunc, name string, stat func(h *yhist, extra float64) yval, hasExtra bool) {
	rangeArgs, strArgs := []ytype{tInt, tInt}, []ytype{tStr}
	if hasExtra {
		rangeArgs, strArgs = append(rangeArgs, tFloat), append(strArgs, tFloat)
	}

	extraOf := func(a []yval, i int) float64 {
		if hasExtra {
			return a[i].f
		}

		return 0
	}

	funcs[name] = []*yfunc{
		{args: rangeArgs, ret: tFloat, call: func(c *yctx, a []yval) yval {
			h, st := c.hist(a[0].i, a[1].i)
			if st != yOK {
				return yval{st: st}
			}

			return stat(h, extraOf(a, 2))
		}},
		{args: strArgs, ret: tFloat, call: func(_ *yctx, a []yval) yval {
			return stat(newHist([]byte(a[0].s)), extraOf(a, 1))
		}},
	}
}

// addStat registers a statistic that depends on the order of the bytes, over
// (offset, size) and over a string.
func addStat(funcs map[string][]*yfunc, name string, mk ystat) {
	funcs[name] = []*yfunc{
		{args: []ytype{tInt, tInt}, ret: tFloat, call: func(c *yctx, a []yval) yval {
			return c.streamed(name, a[0].i, a[1].i, func() (func([]byte), func() yval) { return mk(0) })
		}},
		{args: []ytype{tStr}, ret: tFloat, call: func(_ *yctx, a []yval) yval {
			feed, done := mk(0)
			feed([]byte(a[0].s))

			return done()
		}},
	}
}

// byteCount counts one byte value over a range of the file, or all of it.
func byteCount(c *yctx, b, off, n int64) yval {
	if b < 0 || b > 255 {
		return vundef
	}

	h, st := c.hist(off, n)
	if st != yOK {
		return yval{st: st}
	}

	return yval{i: h.counts[b], f: float64(h.counts[b]) / float64(max(h.total, 1))}
}

func init() {
	funcs := map[string][]*yfunc{}

	addHistStat(funcs, "entropy", histEntropy, false)
	addHistStat(funcs, "mean", histMean, false)
	addHistStat(funcs, "deviation", histDeviation, true)
	addStat(funcs, "serial_correlation", statSerialCorrelation)
	addStat(funcs, "monte_carlo_pi", statMonteCarloPi)

	whole := int64(math.MaxInt64)

	funcs["count"] = []*yfunc{
		{args: []ytype{tInt, tInt, tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
			v := byteCount(c, a[0].i, a[1].i, a[2].i)
			if v.st != yOK {
				return v
			}

			return vint(v.i)
		}},
		{args: []ytype{tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
			v := byteCount(c, a[0].i, 0, whole)
			if v.st != yOK {
				return v
			}

			return vint(v.i)
		}},
	}

	pct := func(v yval) yval {
		if v.st != yOK {
			return v
		}

		return vflt(v.f)
	}

	funcs["percentage"] = []*yfunc{
		{args: []ytype{tInt, tInt, tInt}, ret: tFloat, call: func(c *yctx, a []yval) yval {
			return pct(byteCount(c, a[0].i, a[1].i, a[2].i))
		}},
		{args: []ytype{tInt}, ret: tFloat, call: func(c *yctx, a []yval) yval {
			return pct(byteCount(c, a[0].i, 0, whole))
		}},
	}

	mode := func(c *yctx, off, n int64) yval {
		h, st := c.hist(off, n)
		if st != yOK {
			return yval{st: st}
		}

		best, bestN := 0, int64(0)

		for i, k := range h.counts {
			if k > bestN {
				best, bestN = i, k
			}
		}

		if bestN == 0 {
			return vundef
		}

		return vint(int64(best))
	}

	funcs["mode"] = []*yfunc{
		{args: []ytype{tInt, tInt}, ret: tInt, call: func(c *yctx, a []yval) yval { return mode(c, a[0].i, a[1].i) }},
		{args: nil, ret: tInt, call: func(c *yctx, _ []yval) yval { return mode(c, 0, whole) }},
	}

	funcs["in_range"] = []*yfunc{{args: []ytype{tFloat, tFloat, tFloat}, ret: tInt, call: func(_ *yctx, a []yval) yval {
		return vbool(a[0].f >= a[1].f && a[0].f <= a[2].f)
	}}}

	// YARA compares the two numbers as unsigned.
	funcs["min"] = []*yfunc{{args: []ytype{tInt, tInt}, ret: tInt, call: func(_ *yctx, a []yval) yval {
		if uint64(a[0].i) < uint64(a[1].i) {
			return vint(a[0].i)
		}

		return vint(a[1].i)
	}}}
	funcs["max"] = []*yfunc{{args: []ytype{tInt, tInt}, ret: tInt, call: func(_ *yctx, a []yval) yval {
		if uint64(a[0].i) > uint64(a[1].i) {
			return vint(a[0].i)
		}

		return vint(a[1].i)
	}}}

	funcs["abs"] = []*yfunc{{args: []ytype{tInt}, ret: tInt, call: func(_ *yctx, a []yval) yval {
		if a[0].i == math.MinInt64 {
			return vundef
		}

		return vint(max(a[0].i, -a[0].i))
	}}}

	funcs["to_number"] = []*yfunc{{args: []ytype{tInt}, ret: tInt, call: func(_ *yctx, a []yval) yval { return vbool(a[0].i != 0) }}}

	funcs["to_string"] = []*yfunc{
		{args: []ytype{tInt}, ret: tStr, call: func(_ *yctx, a []yval) yval { return vstr(strconv.FormatInt(a[0].i, 10)) }},
		{args: []ytype{tInt, tInt}, ret: tStr, call: func(_ *yctx, a []yval) yval {
			switch a[1].i {
			case 10:
				return vstr(strconv.FormatInt(a[0].i, 10))
			case 8, 16:
				return vstr(strconv.FormatUint(uint64(a[0].i), int(a[1].i)))
			}

			return vundef
		}},
	}

	registerModule(&ymodule{
		name:   "math",
		floats: map[string]float64{"MEAN_BYTES": 127.5},
		funcs:  funcs,
	})
}
