package yara

// ystate says whether a value is known. YARA has its own "undefined" (a match
// offset that does not exist, a missing module field, a division by zero);
// yUnk is ours: the answer lies beyond the part of the file that was read.
type ystate uint8

const (
	yOK ystate = iota
	yUndef
	yUnk
)

type ytype uint8

const (
	tInt ytype = iota
	tFloat
	tStr
	tRegex
	tStruct
	tArr
	tDict
)

// yval is a condition value. The zero value is the defined integer 0.
type yval struct {
	st ystate
	i  int64
	f  float64
	s  string
	re *yregex
}

var (
	vundef = yval{st: yUndef}
	vunk   = yval{st: yUnk}
)

func vint(n int64) yval     { return yval{i: n} }
func vflt(f float64) yval   { return yval{f: f} }
func vstr(s string) yval    { return yval{s: s} }
func vregex(r *yregex) yval { return yval{re: r} }

func vbool(b bool) yval {
	if b {
		return yval{i: 1}
	}

	return yval{}
}

// hole returns the value that stops a computation on a and b: unknown wins over
// undefined. The bool is true when there is such a value, false when both are defined.
func hole(a, b yval) (yval, bool) {
	if a.st == yUnk || b.st == yUnk {
		return vunk, true
	}

	if a.st == yUndef || b.st == yUndef {
		return vundef, true
	}

	return yval{}, false
}

// truth reads v as a condition. Like YARA's "and" and "or", undefined counts as
// false; known is false only for a value that is unknown.
func truth(v yval, t ytype) (val, known bool) {
	switch v.st {
	case yUnk:
		return false, false
	case yUndef:
		return false, true
	}

	switch t {
	case tStr:
		return v.s != "", true
	case tFloat:
		return v.f != 0, true
	}

	return v.i != 0, true
}
