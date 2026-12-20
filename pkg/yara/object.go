package yara

import (
	"io"
	"log/slog"
	"math"
)

// ysch is the shape of a module's data: what a rule may name and the type it
// finds there. Rules are checked against it when they load.
type ysch struct {
	t    ytype
	kids map[string]*ysch // struct fields
	elem *ysch            // array element or dictionary value
}

func sInt() *ysch { return &ysch{t: tInt} }
func sStr() *ysch { return &ysch{t: tStr} }

func sStruct(kids map[string]*ysch) *ysch { return &ysch{t: tStruct, kids: kids} }
func sArr(e *ysch) *ysch                  { return &ysch{t: tArr, elem: e} }
func sDict(e *ysch) *ysch                 { return &ysch{t: tDict, elem: e} }

// yobj is a module's data for one file, in the shape of its ysch.
type yobj struct {
	v    yval
	kids map[string]*yobj
	arr  []*yobj
	keys []string // dictionary keys, in insertion order

	// ext carries what a module's functions need besides the fields.
	ext any
}

func newStruct() *yobj { return &yobj{kids: map[string]*yobj{}} }

// newArr is an array of module objects: it has elements, no named fields.
func newArr() *yobj { return &yobj{} }

// unkObj stands for a module whose data could not be read in full or whose
// reader failed: every value under it is unknown, not undefined.
var unkObj = &yobj{v: vunk}

func objInt(n int64) *yobj  { return &yobj{v: vint(n)} }
func objStr(s string) *yobj { return &yobj{v: vstr(s)} }

func (o *yobj) setInt(name string, n int64) { o.kids[name] = objInt(n) }
func (o *yobj) setStr(name, s string)       { o.kids[name] = objStr(s) }
func (o *yobj) setObj(name string, c *yobj) { o.kids[name] = c }
func (o *yobj) add(c *yobj)                 { o.arr = append(o.arr, c) }

// put stores a dictionary entry.
func (o *yobj) put(key string, c *yobj) {
	if _, ok := o.kids[key]; !ok {
		o.keys = append(o.keys, key)
	}

	o.kids[key] = c
}

// yfunc is one overload of a module function.
type yfunc struct {
	args []ytype
	ret  ytype
	call func(c *yctx, a []yval) yval

	// self is set instead of call for a function that belongs to a struct of the
	// module's data, such as signatures[0].valid_on(t); o is that struct.
	self func(c *yctx, o *yobj, a []yval) yval
}

// ymodule is a YARA module: its data shape, constants, functions and the loader
// that reads a file into that shape.
type ymodule struct {
	name   string
	schema *ysch
	consts map[string]int64
	floats map[string]float64
	funcs  map[string][]*yfunc

	// load returns nil when the file is not something the module reads.
	load func(c *yctx) *yobj
}

var ymodules = map[string]*ymodule{}

// registerModule makes a module known. A module with no data of its own, only
// functions, needs neither a schema nor a loader.
func registerModule(m *ymodule) {
	if m.schema == nil {
		m.schema = sStruct(map[string]*ysch{})
	}

	if m.load == nil {
		m.load = func(*yctx) *yobj { return newStruct() }
	}

	ymodules[m.name] = m
}

// yrange names the result of a function over a range of the file, for the
// per-file cache.
type yrange struct {
	name   string
	off, n int64
}

// module returns the module's data for the file, reading it once.
func (c *yctx) module(m *ymodule) *yobj {
	if o, ok := c.mods[m.name]; ok {
		return o
	}

	if c.mods == nil {
		c.mods = map[string]*yobj{}
	}

	var o *yobj

	c.short = false

	func() {
		// A module reads hostile files; a bug in it must cost this one answer.
		defer func() {
			if r := recover(); r != nil {
				slog.Debug("YARA module failed on a file", "module", m.name, "path", c.path, "panic", r)

				o = unkObj
			}
		}()

		o = m.load(c)
	}()

	// A table that lies past the head, with no file to read it from, is unknown.
	if c.short {
		o = unkObj
	}

	c.mods[m.name] = o

	return o
}

// maxModuleRead bounds one range a module function hashes or measures.
const maxModuleRead = 256 << 20

// readAt fills p from offset off of the file. It is false when any of the
// bytes cannot be read.
func (c *yctx) readAt(p []byte, off int64) bool {
	n := int64(len(p))
	if off < 0 || off > math.MaxInt64-n {
		return false
	}

	end := off + n
	if c.size >= 0 && end > c.size {
		return false
	}

	if end <= int64(len(c.data)) {
		copy(p, c.data[off:end])
		return true
	}

	if c.file == nil {
		c.short = c.short || c.trunc

		return false
	}

	got, err := c.file.ReadAt(p, off)
	if got == len(p) && (err == nil || err == io.EOF) {
		return true
	}

	c.short = c.short || err != io.EOF && err != nil

	return false
}

// readPartial fills as much of p as the file has at off, and says how much. A
// read cut off before need bytes, with nothing behind the head to read the rest
// from, makes the module's answer unknown.
func (c *yctx) readPartial(p []byte, off int64, need int) int {
	if off < 0 {
		return 0
	}

	n := 0
	if off < int64(len(c.data)) {
		n = copy(p, c.data[off:])
	}

	if n < len(p) {
		switch {
		case c.file != nil:
			m, err := c.file.ReadAt(p[n:], off+int64(n))
			n += m

			c.short = c.short || err != nil && err != io.EOF && n < need

		case c.trunc && n < need:
			c.short = true
		}
	}

	return n
}

// stream feeds [off, off+n) of the file to fn in chunks, clamped to the file
// size like YARA's hash and math functions. The state is yUndef for a range
// that starts outside the file and yUnk when part of it cannot be read.
func (c *yctx) stream(off, n int64, fn func([]byte)) ystate {
	if off < 0 || n < 0 {
		return yUndef
	}

	if c.size >= 0 {
		if off >= c.size {
			return yUndef
		}

		n = min(n, c.size-off)
	}

	if n > maxModuleRead {
		return yUnk
	}

	if c.file == nil {
		head := int64(len(c.data))
		if off >= head {
			return yUnk
		}

		end := min(off+n, head)
		fn(c.data[off:end])

		if end < off+n {
			return yUnk
		}

		return yOK
	}

	// Most ranges lie in the head, which a loop over the file would otherwise
	// read again from disk at every step.
	if head := int64(len(c.data)); off <= head && n <= head-off {
		fn(c.data[off : off+n])

		return yOK
	}

	if c.streamBuf == nil {
		c.streamBuf = make([]byte, 64<<10)
	}

	buf := c.streamBuf
	r := io.NewSectionReader(c.file, off, n)

	for {
		if c.ctx != nil && c.ctx.Err() != nil {
			return yUnk
		}

		m, err := r.Read(buf)
		if m > 0 {
			fn(buf[:m])
		}

		if err == io.EOF {
			return yOK
		}

		if err != nil {
			return yUnk
		}
	}
}

// ystream starts the computation of a result over the bytes of a range: the
// bytes are fed in order, and done gives the result.
type ystream func() (feed func([]byte), done func() yval)

// streamed computes a result over a range of the file once, and keeps it while
// there is room.
func (c *yctx) streamed(name string, off, n int64, start ystream) yval {
	return c.cached(yrange{name, off, n}, func() yval {
		feed, done := start()

		if st := c.stream(off, n, feed); st != yOK {
			return yval{st: st}
		}

		return done()
	})
}

// maxCachedRanges bounds what one file keeps of the ranges a rule asked about.
// A loop that walks a window over the file asks about a new range at every
// step, and each one is worth a few kilobytes.
const maxCachedRanges = 64

// cached returns a value computed once per file for a key, while there is room
// to keep it.
func (c *yctx) cached(key yrange, compute func() yval) yval {
	if v, ok := c.memo[key]; ok {
		return v
	}

	v := compute()

	if len(c.memo) < maxCachedRanges {
		if c.memo == nil {
			c.memo = map[yrange]yval{}
		}

		c.memo[key] = v
	}

	return v
}

// yInts makes the integer fields of a struct, named by names.
func yInts(names ...string) map[string]*ysch {
	m := make(map[string]*ysch, len(names))
	for _, n := range names {
		m[n] = sInt()
	}

	return m
}

// yMerge joins the fields of several structs.
func yMerge(parts ...map[string]*ysch) map[string]*ysch {
	out := map[string]*ysch{}

	for _, p := range parts {
		for k, v := range p {
			out[k] = v
		}
	}

	return out
}

// yStrs makes the string fields of a struct, named by names.
func yStrs(names ...string) map[string]*ysch {
	m := make(map[string]*ysch, len(names))
	for _, n := range names {
		m[n] = sStr()
	}

	return m
}
