package yara

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
)

type elfSym struct {
	name        string
	info        byte
	shndx       uint16
	value, size uint64
}

type elfTable struct {
	syms []elfSym
	// rawSize overrides the section size written in the header.
	rawSize uint64
}

// buildELFWithSymbols writes an ET_DYN file with the sections .symtab, .strtab,
// .dynsym, .dynstr, .text and .shstrtab. Entry 0 of each table is the null symbol.
func buildELFWithSymbols(class64 bool, order binary.ByteOrder, symtab, dynsym elfTable) []byte {
	var (
		ehsize, symsize, shsize = 52, 16, 40
		classByte, dataByte     = byte(1), byte(1)
	)

	if class64 {
		ehsize, symsize, shsize, classByte = 64, 24, 64, 2
	}

	if order == binary.BigEndian {
		dataByte = 2
	}

	var body bytes.Buffer

	place := func(b []byte) (off int) {
		off = ehsize + body.Len()
		body.Write(b)

		return off
	}

	strtab := func(syms []elfSym) (raw []byte, idx []uint32) {
		raw = []byte{0}

		for _, s := range syms {
			idx = append(idx, uint32(len(raw)))
			raw = append(append(raw, s.name...), 0)
		}

		return raw, idx
	}

	symbols := func(syms []elfSym, idx []uint32) []byte {
		out := make([]byte, symsize*(len(syms)+1))

		for i, s := range syms {
			e := out[symsize*(i+1):]
			order.PutUint32(e, idx[i])

			if class64 {
				e[4], e[5] = s.info, 0
				order.PutUint16(e[6:], s.shndx)
				order.PutUint64(e[8:], s.value)
				order.PutUint64(e[16:], s.size)
			} else {
				order.PutUint32(e[4:], uint32(s.value))
				order.PutUint32(e[8:], uint32(s.size))
				e[12], e[13] = s.info, 0
				order.PutUint16(e[14:], s.shndx)
			}
		}

		return out
	}

	strRaw, strIdx := strtab(symtab.syms)
	dynRaw, dynIdx := strtab(dynsym.syms)

	symOff := place(symbols(symtab.syms, strIdx))
	strOff := place(strRaw)
	dsymOff := place(symbols(dynsym.syms, dynIdx))
	dstrOff := place(dynRaw)
	textOff := place([]byte{1, 2, 3, 4, 5, 6, 7, 8})

	names := []byte("\x00.symtab\x00.strtab\x00.dynsym\x00.dynstr\x00.text\x00.shstrtab\x00")
	nameAt := func(n string) uint32 { return uint32(bytes.Index(names, append([]byte(n), 0))) }
	shstrOff := place(names)

	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}

	shOff := ehsize + body.Len()

	type section struct {
		name              string
		typ               uint32
		addr, off, size   uint64
		link, info, entsz uint32
	}

	size := func(t elfTable) uint64 {
		if t.rawSize != 0 {
			return t.rawSize
		}

		return uint64(symsize * (len(t.syms) + 1))
	}

	sections := []section{
		{},
		{".symtab", 2, 0, uint64(symOff), size(symtab), 2, 1, uint32(symsize)},
		{".strtab", 3, 0, uint64(strOff), uint64(len(strRaw)), 0, 0, 0},
		{".dynsym", 11, 0, uint64(dsymOff), size(dynsym), 4, 1, uint32(symsize)},
		{".dynstr", 3, 0, uint64(dstrOff), uint64(len(dynRaw)), 0, 0, 0},
		{".text", 1, 0x4000, uint64(textOff), 8, 0, 0, 0},
		{".shstrtab", 3, 0, uint64(shstrOff), uint64(len(names)), 0, 0, 0},
	}

	for _, s := range sections {
		sh := make([]byte, shsize)
		order.PutUint32(sh[0:], nameAt(s.name))

		if s.name == "" {
			order.PutUint32(sh[0:], 0)
		}

		order.PutUint32(sh[4:], s.typ)

		if class64 {
			order.PutUint64(sh[16:], s.addr)
			order.PutUint64(sh[24:], s.off)
			order.PutUint64(sh[32:], s.size)
			order.PutUint32(sh[40:], s.link)
			order.PutUint32(sh[44:], s.info)
			order.PutUint64(sh[56:], uint64(s.entsz))
		} else {
			order.PutUint32(sh[12:], uint32(s.addr))
			order.PutUint32(sh[16:], uint32(s.off))
			order.PutUint32(sh[20:], uint32(s.size))
			order.PutUint32(sh[24:], s.link)
			order.PutUint32(sh[28:], s.info)
			order.PutUint32(sh[36:], s.entsz)
		}

		body.Write(sh)
	}

	h := make([]byte, ehsize)
	copy(h, "\x7fELF")
	h[4], h[5], h[6] = classByte, dataByte, 1
	order.PutUint16(h[16:], 3) // ET_DYN
	order.PutUint32(h[20:], 1)

	if class64 {
		order.PutUint16(h[18:], 62)
		order.PutUint64(h[24:], 0x4004) // entry, inside .text
		order.PutUint64(h[40:], uint64(shOff))
		order.PutUint16(h[52:], 64)
		order.PutUint16(h[58:], 64)
		order.PutUint16(h[60:], uint16(len(sections)))
		order.PutUint16(h[62:], 6)
	} else {
		order.PutUint16(h[18:], 3)
		order.PutUint32(h[24:], 0x4004)
		order.PutUint32(h[32:], uint32(shOff))
		order.PutUint16(h[40:], 52)
		order.PutUint16(h[46:], 40)
		order.PutUint16(h[48:], uint16(len(sections)))
		order.PutUint16(h[50:], 6)
	}

	return append(h, body.Bytes()...)
}

var testSymtab = elfTable{syms: []elfSym{
	{"main", 0x12, 5, 0x4000, 8},         // global function in .text
	{"counter", 0x01, 0xfff1, 0x2000, 4}, // local object, absolute
}}

var testDynsym = elfTable{syms: []elfSym{{"puts", 0x12, 0, 0, 0}}}

func TestYARAELFSymbolTables(t *testing.T) {
	const rule = `import "elf" rule r { condition: %s }`

	conds := []string{
		`elf.symtab_entries == 3 and elf.dynsym_entries == 2`,
		`elf.symtab[0].name == "" and elf.symtab[0].value == 0 and elf.symtab[0].type == 0 and elf.symtab[0].shndx == 0`,
		`elf.symtab[1].name == "main" and elf.symtab[1].type == 2 and elf.symtab[1].bind == 1`,
		`elf.symtab[1].value == 0x4000 and elf.symtab[1].size == 8 and elf.symtab[1].shndx == 5`,
		`elf.symtab[2].name == "counter" and elf.symtab[2].type == 1 and elf.symtab[2].bind == 0 and elf.symtab[2].shndx == 0xfff1`,
		`elf.dynsym[1].name == "puts" and elf.dynsym[1].shndx == 0`,
		`for any s in elf.symtab : ( s.name == "counter" )`,
		`not for any s in elf.dynsym : ( s.name == "main" )`,
		`elf.number_of_sections == 7 and elf.sections[1].name == ".symtab" and elf.sections[5].name == ".text"`,
		`elf.entry_point == elf.sections[5].offset + 4`,
	}

	for _, tc := range []struct {
		name    string
		class64 bool
		order   binary.ByteOrder
	}{
		{"64-bit little endian", true, binary.LittleEndian},
		{"32-bit little endian", false, binary.LittleEndian},
		{"64-bit big endian", true, binary.BigEndian},
		{"32-bit big endian", false, binary.BigEndian},
	} {
		b := buildELFWithSymbols(tc.class64, tc.order, testSymtab, testDynsym)

		for _, cond := range conds {
			if !fires(t, fmt.Sprintf(rule, cond), b) {
				t.Errorf("%s: %s did not hold", tc.name, cond)
			}
		}
	}
}

func TestYARAELFSymbolTableThatCannotBeUsedStaysUndefined(t *testing.T) {
	for name, tc := range map[string]struct {
		symtab, dynsym elfTable
		cond           string
	}{
		"size past the limit": {
			elfTable{syms: testSymtab.syms, rawSize: elfMaxSymbolBytes + 1}, testDynsym,
			`not defined elf.symtab_entries and elf.dynsym_entries == 2`,
		},
		"size not a whole number of entries": {
			testSymtab, elfTable{syms: testDynsym.syms, rawSize: 25},
			`elf.symtab_entries == 3 and not defined elf.dynsym_entries`,
		},
	} {
		b := buildELFWithSymbols(true, binary.LittleEndian, tc.symtab, tc.dynsym)

		if !fires(t, `import "elf" rule r { condition: `+tc.cond+` }`, b) {
			t.Errorf("%s: %s did not hold", name, tc.cond)
		}
	}
}

func TestYARAELFSymbolsBeyondTheHeadAreRead(t *testing.T) {
	b := buildELFWithSymbols(true, binary.LittleEndian, testSymtab, testDynsym)
	s := loadYARA(t, `import "elf" rule r { condition: elf.symtab[1].name == "main" }`)

	in := Input{Head: b[:64], Size: int64(len(b)), File: bytes.NewReader(b)}
	if got := s.MatchInput(context.Background(), in); !slices.Equal(got, []string{"r"}) {
		t.Errorf("symbols read from the file past the head: %v", got)
	}
}

func TestYARAELFSymbolTableNamesAreCapped(t *testing.T) {
	// Only the 32-bit layout is small enough to fit 70000 entries under the size limit.
	syms := make([]elfSym, elfMaxSymbols+4000)
	for i := range syms {
		syms[i] = elfSym{name: "s", info: 0x12}
	}

	b := buildELFWithSymbols(false, binary.LittleEndian, elfTable{syms: syms}, testDynsym)
	if !fires(t, `import "elf" rule r { condition: elf.symtab_entries == 65536 }`, b) {
		t.Error("a table of more than 65536 symbols must be cut at 65536")
	}
}
