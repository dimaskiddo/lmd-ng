package yara

import (
	"strings"
)

// readExports reads the export directory, as libyara does. Every entry of the
// address table is listed; one with a name in the name table carries it.
func (pi *peInfo) readExports(root *yobj, rva, size int64) {
	r := pi.r

	root.setInt("number_of_exports", 0)

	details := newArr()
	root.setObj("export_details", details)

	if rva == 0 {
		return
	}

	start := pi.rvaToOffset(rva)
	if start < 0 {
		return
	}

	d := r.at(start, 40)
	if d == nil {
		return
	}

	u32 := func(o int) int64 { return le32(d, o) }

	nfn := min(u32(20), peMaxExports)
	base := u32(16)

	root.setInt("export_timestamp", u32(4))

	if off := pi.rvaToOffset(u32(12)); off > 0 {
		n, _ := r.cstrN(off, peMaxFuncName)
		root.setStr("dll_name", n)
	}

	if pi.dataSize >= 0 && nfn*4 > pi.dataSize-start {
		return
	}

	numNames := u32(24)
	names := int64(-1)

	if numNames > 0 {
		if names = pi.rvaToOffset(u32(32)); names < 0 || pi.dataSize >= 0 && numNames*4 > pi.dataSize-names {
			return
		}
	}

	ords, funcs := pi.rvaToOffset(u32(36)), pi.rvaToOffset(u32(28))
	if ords < 0 || funcs < 0 {
		return
	}

	numNames = min(numNames, nfn)

	// The first entry of the ordinal table that points at an index names it.
	nameOf := map[int64]int64{}

	for j := int64(0); j < numNames && names >= 0; j++ {
		o, ok := r.u16(ords + 2*j)
		if !ok {
			break
		}

		if _, seen := nameOf[o]; !seen {
			nameOf[o] = j
		}
	}

	for i := int64(0); i < nfn; i++ {
		frva, ok := r.u32(funcs + 4*i)
		if !ok {
			break
		}

		e := peExport{ordinal: base + i}
		o := newStruct()
		o.setInt("ordinal", e.ordinal)
		o.setInt("rva", frva)

		off := pi.rvaToOffset(frva)
		if off > start && off < start+size {
			forward, _ := r.cstrN(off, peMaxFuncName)
			o.setStr("forward_name", forward)
		} else if off >= 0 {
			o.setInt("offset", off)
		}

		if j, ok := nameOf[i]; ok {
			if nrva, ok := r.u32(names + 4*j); ok {
				if nOff := pi.rvaToOffset(nrva); nOff > 0 {
					e.name, _ = r.cstrN(nOff, peMaxFuncName)
					o.setStr("name", e.name)
					e.named = true
				}
			}
		}

		pi.exports = append(pi.exports, e)
		details.add(o)
	}

	root.setInt("number_of_exports", int64(len(pi.exports)))
}

// peExportFuncs are exports() (index false) and exports_index().
func peExportFuncs(index bool) []*yfunc {
	find := func(c *yctx, match func(e peExport, n int64) bool) yval {
		pi := peOf(c)

		n := int64(len(pi.exports))

		for i, e := range pi.exports {
			if match(e, n) {
				if index {
					return vint(int64(i))
				}

				return vint(1)
			}
		}

		if index {
			return vundef
		}

		return vint(0)
	}

	return []*yfunc{
		{args: []ytype{tStr}, ret: tInt, call: func(c *yctx, a []yval) yval {
			return find(c, func(e peExport, _ int64) bool { return e.named && strings.EqualFold(e.name, a[0].s) })
		}},
		{args: []ytype{tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
			return find(c, func(e peExport, n int64) bool { return a[0].i != 0 && a[0].i <= n && e.ordinal == a[0].i })
		}},
		{args: []ytype{tRegex}, ret: tInt, call: func(c *yctx, a []yval) yval {
			return find(c, func(e peExport, _ int64) bool { return e.named && a[0].re.matchString(e.name) })
		}},
	}
}
