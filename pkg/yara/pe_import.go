package yara

import (
	"crypto/md5" //nolint:gosec // imphash is defined as an MD5
	"encoding/binary"
	"encoding/hex"
	"strings"
)

const (
	peMaxImports  = 16384
	peMaxFuncName = 512
	peMaxDLLName  = 256

	// peMaxImportReads bounds every descriptor and thunk the import tables make
	// us read: thousands of descriptors may share one table of junk entries,
	// which the per-table limit alone would read again for each of them.
	peMaxImportReads = 1 << 20

	peImportStandard = 1
	peImportDelayed  = 2
	peImportAny      = -1
)

type peFunc struct {
	name    string
	ordinal int64
	hasOrd  bool
	rva     int64 // 0 when unknown
}

type peDLL struct {
	name  string
	funcs []peFunc
}

// validDLLName follows libyara: printable ASCII without the characters a file
// name cannot hold, and shorter than limit.
func validDLLName(name string, terminated bool) bool {
	if name == "" || !terminated {
		return false
	}

	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c < ' ' || c > 0x7e, c == '"', c == '*', c == '<', c == '>', c == '?', c == '|':
			return false
		}
	}

	return true
}

func validFuncName(name string) bool {
	if name == "" {
		return false
	}

	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') && !strings.ContainsRune("._?@$()<>", rune(c)) {
			return false
		}
	}

	return true
}

// spend counts one read of an import table. It is false once the budget is used
// up or the scan was cancelled, which is polled every 4096 reads.
func (pi *peInfo) spend() bool {
	pi.reads++

	if pi.reads > peMaxImportReads {
		return false
	}

	if pi.reads&4095 == 0 {
		if ctx := pi.r.c.ctx; ctx != nil && ctx.Err() != nil {
			return false
		}
	}

	return true
}

// thunk reads the pointer at off: 4 bytes, or 8 on a PE32+.
func (pi *peInfo) thunk(off int64) (uint64, bool) {
	if pi.is64 {
		return pi.r.u64(off)
	}

	v, ok := pi.r.u32(off)

	return uint64(v), ok
}

// ordinalFlag is the top bit of a thunk, set when it holds an ordinal.
func (pi *peInfo) ordinalFlag() uint64 {
	if pi.is64 {
		return 1 << 63
	}

	return 1 << 31
}

func (pi *peInfo) ptrSize() int64 {
	if pi.is64 {
		return 8
	}

	return 4
}

// setImportDetails publishes a list of imported libraries as the array key.
func setImportDetails(root *yobj, key string, list []peDLL) {
	arr := newArr()

	for _, d := range list {
		o := newStruct()
		o.setStr("library_name", d.name)
		o.setInt("number_of_functions", int64(len(d.funcs)))

		fs := newArr()

		for _, f := range d.funcs {
			fo := newStruct()
			fo.setStr("name", f.name)

			if f.hasOrd {
				fo.setInt("ordinal", f.ordinal)
			}

			if f.rva != 0 {
				fo.setInt("rva", f.rva)
			}

			fs.add(fo)
		}

		o.setObj("functions", fs)
		arr.add(o)
	}

	root.setObj(key, arr)
}

// readImports reads the import directory, as libyara does.
func (pi *peInfo) readImports(root *yobj, rva int64) {
	var ndll, nfn int64

	defer func() {
		root.setInt("number_of_imports", ndll)
		root.setInt("number_of_imported_functions", nfn)
		setImportDetails(root, "import_details", pi.imports)
	}()

	if rva == 0 {
		return
	}

	off := pi.rvaToOffset(rva)
	if off < 0 {
		return
	}

	for i := int64(0); i < peMaxImports && pi.spend(); i++ {
		d := pi.r.at(off+20*i, 20)
		if d == nil {
			return
		}

		nameRVA := le32(d, 12)
		if nameRVA == 0 {
			return
		}

		nameOff := pi.rvaToOffset(nameRVA)
		if nameOff < 0 {
			continue
		}

		name, terminated := pi.r.cstrN(nameOff, peMaxDLLName)
		if !validDLLName(name, terminated) {
			continue
		}

		first, thunkRVA := le32(d, 0), le32(d, 16)

		funcs := pi.importThunks(name, first, thunkRVA, &nfn)
		if len(funcs) > 0 {
			pi.imports = append(pi.imports, peDLL{name: name, funcs: funcs})
			ndll++
		}
	}
}

// importThunks lists what one import descriptor names.
func (pi *peInfo) importThunks(dll string, original, first int64, total *int64) []peFunc {
	off := pi.rvaToOffset(original)
	if off <= 0 {
		off = pi.rvaToOffset(first)
	}

	if off < 0 {
		return nil
	}

	var (
		funcs   []peFunc
		flag    = pi.ordinalFlag()
		maxOrd  = flag | 0xffff
		ptrSize = pi.ptrSize()
	)

	for idx := int64(0); idx < peMaxImports && *total < peMaxImports && pi.spend(); idx++ {
		v, ok := pi.thunk(off + ptrSize*idx)
		if !ok || v == 0 {
			break
		}

		var (
			name   string
			ord    int64
			hasOrd bool
		)

		if v&flag == 0 {
			if nOff := pi.rvaToOffset(int64(v)); nOff >= 0 && pi.r.at(nOff, 3) != nil {
				name, _ = pi.r.cstrN(nOff+2, peMaxFuncName)
			}
		} else if v <= maxOrd {
			ord, hasOrd = int64(v&0xFFFF), true
			name = peOrdinalName(dll, uint16(ord))
		}

		if name != "" && !validFuncName(name) || name == "" && !hasOrd {
			continue
		}

		funcs = append(funcs, peFunc{name: name, ordinal: ord, hasOrd: hasOrd, rva: first + ptrSize*idx})
		*total++
	}

	return funcs
}

// readDelayImports reads the delay-load directory, as libyara does.
func (pi *peInfo) readDelayImports(root *yobj, rva int64) {
	var ndll, nfn int64

	defer func() {
		root.setInt("number_of_delayed_imports", ndll)
		root.setInt("number_of_delayed_imported_functions", nfn)
		setImportDetails(root, "delayed_import_details", pi.delay)
	}()

	if rva == 0 {
		return
	}

	off := pi.rvaToOffset(rva)
	if off < 0 {
		return
	}

	// A table written by an old linker holds virtual addresses; they are made
	// relative to the image.
	normalize := func(v uint64) uint64 {
		if v != 0 && v > pi.imageBase {
			return v - pi.imageBase
		}

		return v
	}

	sizeOfImage := pi.sizeOfImage

	for i := int64(0); i < peMaxImports && pi.spend(); i++ {
		d := pi.r.at(off+32*i, 32)
		if d == nil {
			return
		}

		var w [8]uint64

		allZero := true

		for k := range w {
			w[k] = uint64(binary.LittleEndian.Uint32(d[4*k:]))
			allZero = allZero && w[k] == 0
		}

		if allZero {
			return
		}

		attrs := w[0]
		if attrs > 1 {
			return
		}

		nameRVA, nameTable, addrTable := w[1], w[4], w[3]

		if !pi.is64 && attrs == 0 {
			nameRVA, nameTable, addrTable = normalize(nameRVA), normalize(nameTable), normalize(addrTable)
		}

		if int64(nameTable) >= sizeOfImage || int64(addrTable) >= sizeOfImage || nameRVA < 64 || nameTable < 64 {
			return
		}

		nameOff := pi.rvaToOffset(int64(nameRVA))
		if nameOff < 0 {
			continue
		}

		name, terminated := pi.r.cstrN(nameOff, peMaxDLLName)
		if !validDLLName(name, terminated) {
			continue
		}

		dll := peDLL{name: name}

		ordFlag := pi.ordinalFlag()

		for nr, fr, tries := int64(nameTable), int64(addrTable), 0; tries < peMaxImports && nfn < peMaxImports && pi.spend(); nr, fr, tries = nr+pi.ptrSize(), fr+pi.ptrSize(), tries+1 {
			nAt, fAt := pi.rvaToOffset(nr), pi.rvaToOffset(fr)
			if nAt < 0 || fAt < 0 {
				break
			}

			nv, ok1 := pi.thunk(nAt)
			fv, ok2 := pi.thunk(fAt)

			if !ok1 || !ok2 || nv == 0 || fv == 0 {
				break
			}

			f := peFunc{rva: fr}

			if nv&ordFlag == 0 {
				if attrs == 0 {
					nv = normalize(nv)
				}

				nOff := pi.rvaToOffset(int64(nv + 2))
				if nOff < 0 {
					continue
				}

				f.name, _ = pi.r.cstrN(nOff, peMaxFuncName)
			} else {
				f.ordinal, f.hasOrd = int64(nv&0xFFFF), true
				f.name = peOrdinalName(name, uint16(f.ordinal))
			}

			dll.funcs = append(dll.funcs, f)
			nfn++
		}

		pi.delay = append(pi.delay, dll)
		ndll++
	}
}

// imphash is the MD5 of "dll.function" pairs, lower-cased and joined by commas,
// with the extension of the library cut as libyara does.
func (pi *peInfo) imphash() string {
	var sb strings.Builder

	for _, d := range pi.imports {
		name := d.name

		if dot := strings.LastIndexByte(name, '.'); dot >= 0 && len(name)-dot >= 4 {
			switch strings.ToLower(name[dot : dot+4]) {
			case ".ocx", ".sys", ".dll":
				name = name[:dot]
			}
		}

		for _, f := range d.funcs {
			if sb.Len() > 0 {
				sb.WriteByte(',')
			}

			sb.WriteString(strings.ToLower(name + "." + f.name))
		}
	}

	sum := md5.Sum([]byte(sb.String())) //nolint:gosec // defined by imphash

	return hex.EncodeToString(sum[:])
}

// importLists picks what imports() answers from: the libraries of the standard
// table, the delay-load table, or both, picked by flags.
func importLists(pi *peInfo, flags int64) [][]peDLL {
	var out [][]peDLL

	if flags&peImportStandard != 0 {
		out = append(out, pi.imports)
	}

	if flags&peImportDelayed != 0 {
		out = append(out, pi.delay)
	}

	return out
}

// importsNamed counts 1 when a library of the lists imports the function by
// that name, comparing names the way libyara does, ignoring case.
func importsNamed(lists [][]peDLL, dll, fn string) int64 {
	for _, list := range lists {
		for _, d := range list {
			if !strings.EqualFold(d.name, dll) {
				continue
			}

			for _, f := range d.funcs {
				if strings.EqualFold(f.name, fn) {
					return 1
				}
			}
		}
	}

	return 0
}

func importsOrdinal(lists [][]peDLL, dll string, ord int64) int64 {
	for _, list := range lists {
		for _, d := range list {
			if !strings.EqualFold(d.name, dll) {
				continue
			}

			for _, f := range d.funcs {
				if f.hasOrd && f.ordinal == ord {
					return 1
				}
			}
		}
	}

	return 0
}

// importsFrom counts the functions imported from a library, over all of its entries.
func importsFrom(lists [][]peDLL, dll string) int64 {
	var n int64

	for _, list := range lists {
		for _, d := range list {
			if strings.EqualFold(d.name, dll) {
				n += int64(len(d.funcs))
			}
		}
	}

	return n
}

func importsMatching(lists [][]peDLL, dll, fn *yregex) int64 {
	var n int64

	for _, list := range lists {
		for _, d := range list {
			if !dll.matchesSome(d.name) {
				continue
			}

			for _, f := range d.funcs {
				if fn.matchesSome(f.name) {
					n++
				}
			}
		}
	}

	return n
}

// importRVA is the address of the thunk of an import, undefined when the file
// lacks it.
func importRVA(list []peDLL, dll string, match func(f peFunc) bool) yval {
	for _, d := range list {
		if !strings.EqualFold(d.name, dll) {
			continue
		}

		for _, f := range d.funcs {
			if match(f) {
				if f.rva == 0 {
					return vundef
				}

				return vint(f.rva)
			}
		}
	}

	return vundef
}

// peImportFuncs are the overloads of imports(), with and without the flags
// that choose the standard and the delay-load table.
func peImportFuncs() []*yfunc {
	with := func(args []ytype, call func(lists [][]peDLL, a []yval) yval) []*yfunc {
		std := func(c *yctx, a []yval) yval {
			pi := peOf(c)

			return call(importLists(pi, peImportStandard), a)
		}

		flagged := func(c *yctx, a []yval) yval {
			pi := peOf(c)

			return call(importLists(pi, a[0].i), a[1:])
		}

		return []*yfunc{
			{args: args, ret: tInt, call: std},
			{args: append([]ytype{tInt}, args...), ret: tInt, call: flagged},
		}
	}

	var fs []*yfunc

	fs = append(fs, with([]ytype{tStr, tStr}, func(l [][]peDLL, a []yval) yval { return vint(importsNamed(l, a[0].s, a[1].s)) })...)
	fs = append(fs, with([]ytype{tStr, tInt}, func(l [][]peDLL, a []yval) yval { return vint(importsOrdinal(l, a[0].s, a[1].i)) })...)
	fs = append(fs, with([]ytype{tStr}, func(l [][]peDLL, a []yval) yval { return vint(importsFrom(l, a[0].s)) })...)
	fs = append(fs, with([]ytype{tRegex, tRegex}, func(l [][]peDLL, a []yval) yval { return vint(importsMatching(l, a[0].re, a[1].re)) })...)

	return fs
}

// peRVAFuncs are import_rva() and delayed_import_rva().
func peRVAFuncs(delayed bool) []*yfunc {
	pick := func(pi *peInfo) []peDLL {
		if delayed {
			return pi.delay
		}

		return pi.imports
	}

	return []*yfunc{
		{args: []ytype{tStr, tStr}, ret: tInt, call: func(c *yctx, a []yval) yval {
			pi := peOf(c)

			return importRVA(pick(pi), a[0].s, func(f peFunc) bool { return f.name != "" && strings.EqualFold(f.name, a[1].s) })
		}},
		{args: []ytype{tStr, tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
			pi := peOf(c)

			return importRVA(pick(pi), a[0].s, func(f peFunc) bool { return f.hasOrd && f.ordinal == a[1].i })
		}},
	}
}
