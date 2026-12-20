package yara

import (
	"debug/elf"
	"encoding/binary"
	"io"
)

const (
	elfMaxSections = 4096
	elfMaxSegments = 1024
	elfMaxSymbols  = 65536

	// elfMaxSymbolBytes is a symbol table the size of elfMaxSymbols entries of
	// the larger layout; a bigger one is not read.
	elfMaxSymbolBytes = elfMaxSymbols * 24
	elfMaxDynamic     = 4096
)

func elfSymSchema() *ysch {
	return sArr(sStruct(yMerge(yInts("value", "size", "type", "bind", "shndx"), yStrs("name"))))
}

func elfSchema() *ysch {
	return sStruct(yMerge(
		yInts("type", "machine", "entry_point", "number_of_sections", "number_of_segments", "sh_offset", "sh_entry_size",
			"ph_offset", "ph_entry_size", "dynamic_section_entries", "symtab_entries", "dynsym_entries"),
		map[string]*ysch{
			"sections": sArr(sStruct(yMerge(yInts("type", "flags", "address", "size", "offset"), yStrs("name")))),
			"segments": sArr(sStruct(yInts("type", "flags", "offset", "virtual_address", "physical_address",
				"file_size", "memory_size", "alignment"))),
			"dynamic": sArr(sStruct(yInts("type", "val"))),
			"symtab":  elfSymSchema(),
			"dynsym":  elfSymSchema(),
		},
	))
}

func symObjects(syms []elf.Symbol) *yobj {
	arr := newArr()

	// debug/elf leaves out the first entry of a table, the null symbol, which
	// YARA counts and indexes.
	null := newStruct()
	null.setStr("name", "")

	for _, k := range []string{"value", "size", "type", "bind", "shndx"} {
		null.setInt(k, 0)
	}

	arr.add(null)

	for i, s := range syms {
		if i+1 >= elfMaxSymbols {
			break
		}

		o := newStruct()
		o.setStr("name", s.Name)
		o.setInt("value", int64(s.Value))
		o.setInt("size", int64(s.Size))
		o.setInt("type", int64(s.Info&0xF))
		o.setInt("bind", int64(s.Info>>4))
		o.setInt("shndx", int64(s.Section))
		arr.add(o)
	}

	return arr
}

// elfSource lets debug/elf read through the module's reader, so that a read cut
// off by the end of the head makes the answer unknown instead of an error.
type elfSource struct{ c *yctx }

func (s elfSource) ReadAt(p []byte, off int64) (int, error) {
	n := s.c.readPartial(p, off, len(p))
	if n < len(p) {
		return n, io.EOF
	}

	return n, nil
}

// elfHeader is the part of the file header the module shows, read from the
// bytes because debug/elf keeps only some of it.
type elfHeader struct {
	class                              elf.Class
	order                              binary.ByteOrder
	typ, machine                       uint16
	entry, phOff, shOff                uint64
	phEntSize, phNum, shEntSize, shNum uint16
}

// readELFHeader reads the file header. A 32-bit file is complete at 52 bytes.
func readELFHeader(c *yctx) (elfHeader, bool) {
	var (
		h   elfHeader
		buf [64]byte
	)

	if !c.readAt(buf[:16], 0) || string(buf[:4]) != "\x7fELF" {
		return h, false
	}

	switch elf.Data(buf[5]) {
	case elf.ELFDATA2LSB:
		h.order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		h.order = binary.BigEndian
	default:
		return h, false
	}

	n := 0

	switch h.class = elf.Class(buf[4]); h.class {
	case elf.ELFCLASS32:
		n = 52
	case elf.ELFCLASS64:
		n = 64
	default:
		return h, false
	}

	if !c.readAt(buf[:n], 0) {
		return h, false
	}

	o := h.order
	h.typ, h.machine = o.Uint16(buf[16:]), o.Uint16(buf[18:])

	if h.class == elf.ELFCLASS64 {
		h.entry, h.phOff, h.shOff = o.Uint64(buf[24:]), o.Uint64(buf[32:]), o.Uint64(buf[40:])
		h.phEntSize, h.phNum = o.Uint16(buf[54:]), o.Uint16(buf[56:])
		h.shEntSize, h.shNum = o.Uint16(buf[58:]), o.Uint16(buf[60:])
	} else {
		h.entry, h.phOff, h.shOff = uint64(o.Uint32(buf[24:])), uint64(o.Uint32(buf[28:])), uint64(o.Uint32(buf[32:]))
		h.phEntSize, h.phNum = o.Uint16(buf[42:]), o.Uint16(buf[44:])
		h.shEntSize, h.shNum = o.Uint16(buf[46:]), o.Uint16(buf[48:])
	}

	return h, true
}

// setFields publishes the header fields that need no table.
func (h elfHeader) setFields(root *yobj) {
	root.setInt("type", int64(h.typ))
	root.setInt("machine", int64(h.machine))
	root.setInt("sh_offset", int64(h.shOff))
	root.setInt("sh_entry_size", int64(h.shEntSize))
	root.setInt("ph_offset", int64(h.phOff))
	root.setInt("ph_entry_size", int64(h.phEntSize))
}

// loadELF reads an ELF file into the module's data; nil when it is not one.
func loadELF(c *yctx) *yobj {
	h, ok := readELFHeader(c)
	if !ok {
		return nil
	}

	size := c.size
	if size < 0 {
		size = 1 << 40
	}

	f, err := elf.NewFile(io.NewSectionReader(elfSource{c}, 0, size))
	if err != nil {
		return elfWithoutSections(c, h, size)
	}

	root := newStruct()
	h.setFields(root)

	if off, ok := elfEntry(f); ok {
		root.setInt("entry_point", off)
	}

	secs := newArr()

	for i, s := range f.Sections {
		if i >= elfMaxSections {
			break
		}

		o := newStruct()
		o.setStr("name", s.Name)
		o.setInt("type", int64(s.Type))
		o.setInt("flags", int64(s.Flags))
		o.setInt("address", int64(s.Addr))
		o.setInt("size", int64(s.Size))
		o.setInt("offset", int64(s.Offset))
		secs.add(o)
	}

	root.setObj("sections", secs)
	root.setInt("number_of_sections", int64(len(secs.arr)))

	segs := newArr()

	for i, p := range f.Progs {
		if i >= elfMaxSegments {
			break
		}

		o := newStruct()
		o.setInt("type", int64(p.Type))
		o.setInt("flags", int64(p.Flags))
		o.setInt("offset", int64(p.Off))
		o.setInt("virtual_address", int64(p.Vaddr))
		o.setInt("physical_address", int64(p.Paddr))
		o.setInt("file_size", int64(p.Filesz))
		o.setInt("memory_size", int64(p.Memsz))
		o.setInt("alignment", int64(p.Align))
		segs.add(o)
	}

	root.setObj("segments", segs)
	root.setInt("number_of_segments", int64(len(segs.arr)))

	dyn := elfDynamic(f)

	if dyn != nil {
		root.setObj("dynamic", dyn)
		root.setInt("dynamic_section_entries", int64(len(dyn.arr)))
	}

	// A file with no table, or one too big or damaged to read, leaves the
	// fields undefined, as YARA does for a table it cannot use.
	if st, ok := elfSymbols(f, elf.SHT_SYMTAB); ok {
		root.setObj("symtab", st)
		root.setInt("symtab_entries", int64(len(st.arr)))
	}

	if ds, ok := elfSymbols(f, elf.SHT_DYNSYM); ok {
		root.setObj("dynsym", ds)
		root.setInt("dynsym_entries", int64(len(ds.arr)))
	}

	return root
}

// elfSegment is a program header read by hand.
type elfSegment struct {
	typ, flags                       uint32
	off, vaddr, paddr, filesz, memsz uint64
	align                            uint64
}

// elfWithoutSections is what libyara still shows of a file whose section table
// debug/elf refuses, as one with a bad name table index or a table past the end
// of the file: the header, the program headers and the dynamic segment. The
// section fields stay undefined.
func elfWithoutSections(c *yctx, h elfHeader, size int64) *yobj {
	root := newStruct()
	h.setFields(root)
	root.setInt("number_of_sections", int64(h.shNum))
	root.setInt("number_of_segments", int64(h.phNum))

	segs := elfSegments(c, h, size)
	arr := newArr()

	for i, p := range segs {
		if i >= elfMaxSegments {
			break
		}

		o := newStruct()
		o.setInt("type", int64(p.typ))
		o.setInt("flags", int64(p.flags))
		o.setInt("offset", int64(p.off))
		o.setInt("virtual_address", int64(p.vaddr))
		o.setInt("physical_address", int64(p.paddr))
		o.setInt("file_size", int64(p.filesz))
		o.setInt("memory_size", int64(p.memsz))
		o.setInt("alignment", int64(p.align))
		arr.add(o)
	}

	root.setObj("segments", arr)

	if h.entry != 0 && elf.Type(h.typ) == elf.ET_EXEC {
		for _, p := range segs {
			if h.entry >= p.vaddr && h.entry-p.vaddr < p.memsz {
				root.setInt("entry_point", int64(p.off+h.entry-p.vaddr))

				break
			}
		}
	}

	if dyn := elfDynamicOf(c, h, segs); dyn != nil {
		root.setObj("dynamic", dyn)
		root.setInt("dynamic_section_entries", int64(len(dyn.arr)))
	}

	return root
}

// elfSegments reads the program headers, none when the table does not fit in
// the file. libyara takes the size of a header from the format, not from the
// file.
func elfSegments(c *yctx, h elfHeader, size int64) []elfSegment {
	width := uint64(32)
	if h.class == elf.ELFCLASS64 {
		width = 56
	}

	if h.phNum == 0 || h.phNum == 0xffff || h.phOff >= uint64(size) || h.phOff+uint64(h.phNum)*width > uint64(size) {
		return nil
	}

	var (
		segs []elfSegment
		raw  = make([]byte, width)
		o    = h.order
	)

	for i := 0; i < int(h.phNum) && i < elfMaxSegments; i++ {
		if !c.readAt(raw, int64(h.phOff)+int64(i)*int64(width)) {
			break
		}

		var p elfSegment

		if h.class == elf.ELFCLASS64 {
			p = elfSegment{o.Uint32(raw[0:]), o.Uint32(raw[4:]), o.Uint64(raw[8:]), o.Uint64(raw[16:]), o.Uint64(raw[24:]),
				o.Uint64(raw[32:]), o.Uint64(raw[40:]), o.Uint64(raw[48:])}
		} else {
			p = elfSegment{o.Uint32(raw[0:]), o.Uint32(raw[24:]), uint64(o.Uint32(raw[4:])), uint64(o.Uint32(raw[8:])), uint64(o.Uint32(raw[12:])),
				uint64(o.Uint32(raw[16:])), uint64(o.Uint32(raw[20:])), uint64(o.Uint32(raw[28:]))}
		}

		segs = append(segs, p)
	}

	return segs
}

// elfDynamicOf reads the entries of the first dynamic segment of a file whose
// sections were not read.
func elfDynamicOf(c *yctx, h elfHeader, segs []elfSegment) *yobj {
	width := 8
	if h.class == elf.ELFCLASS64 {
		width = 16
	}

	for _, p := range segs {
		if p.typ != uint32(elf.PT_DYNAMIC) {
			continue
		}

		data := make([]byte, min(p.filesz, uint64(elfMaxDynamic*width)))
		if n := c.readPartial(data, int64(p.off), len(data)); n < len(data) {
			data = data[:n]
		}

		return elfDynamicEntries(data, width, h.order)
	}

	return nil
}

// elfSymbols reads the symbol table of the given type.
func elfSymbols(f *elf.File, typ elf.SectionType) (*yobj, bool) {
	for _, s := range f.Sections {
		if s.Type != typ {
			continue
		}

		if s.Size > elfMaxSymbolBytes {
			return nil, false
		}

		var (
			syms []elf.Symbol
			err  error
		)

		if typ == elf.SHT_SYMTAB {
			syms, err = f.Symbols()
		} else {
			syms, err = f.DynamicSymbols()
		}

		if err != nil {
			return nil, false
		}

		return symObjects(syms), true
	}

	return nil, false
}

// elfEntry is the entry point as a file offset. YARA maps it through the
// program headers for an executable and through the sections for anything else,
// so a file the loader would run but the sections do not cover has none.
func elfEntry(f *elf.File) (int64, bool) {
	if f.Entry == 0 {
		return 0, false
	}

	if f.Type == elf.ET_EXEC {
		for _, p := range f.Progs {
			if f.Entry >= p.Vaddr && f.Entry-p.Vaddr < p.Memsz {
				return int64(p.Off + f.Entry - p.Vaddr), true
			}
		}

		return 0, false
	}

	for _, s := range f.Sections {
		if s.Type != elf.SHT_NULL && s.Type != elf.SHT_NOBITS && f.Entry >= s.Addr && f.Entry-s.Addr < s.Size {
			return int64(s.Offset + f.Entry - s.Addr), true
		}
	}

	return 0, false
}

// elfDynamic reads the entries of the dynamic segment, up to and including the
// first DT_NULL, as YARA counts them.
func elfDynamic(f *elf.File) *yobj {
	for _, p := range f.Progs {
		if p.Type != elf.PT_DYNAMIC {
			continue
		}

		width := 8
		if f.Class == elf.ELFCLASS64 {
			width = 16
		}

		data := make([]byte, min(p.Filesz, uint64(elfMaxDynamic*width)))

		if n, _ := p.ReadAt(data, 0); n < len(data) {
			data = data[:n]
		}

		return elfDynamicEntries(data, width, f.ByteOrder)
	}

	return nil
}

// elfDynamicEntries lists the entries of a dynamic segment, ending with the
// first DT_NULL.
func elfDynamicEntries(data []byte, width int, order binary.ByteOrder) *yobj {
	dyn := newArr()

	for off := 0; off+width <= len(data); off += width {
		var tag, val uint64

		if width == 16 {
			tag, val = order.Uint64(data[off:]), order.Uint64(data[off+8:])
		} else {
			tag, val = uint64(order.Uint32(data[off:])), uint64(order.Uint32(data[off+4:]))
		}

		o := newStruct()
		o.setInt("type", int64(tag))
		o.setInt("val", int64(val))
		dyn.add(o)

		if tag == uint64(elf.DT_NULL) {
			break
		}
	}

	return dyn
}

func elfConsts() map[string]int64 {
	return map[string]int64{
		"ET_NONE": 0, "ET_REL": 1, "ET_EXEC": 2, "ET_DYN": 3, "ET_CORE": 4,

		"EM_NONE": 0, "EM_M32": 1, "EM_SPARC": 2, "EM_386": 3, "EM_68K": 4, "EM_88K": 5, "EM_860": 7, "EM_MIPS": 8,
		"EM_MIPS_RS3_LE": 10, "EM_PPC": 20, "EM_PPC64": 21, "EM_S390": 22, "EM_ARM": 40, "EM_SH": 42,
		"EM_SPARCV9": 43, "EM_IA_64": 50, "EM_X86_64": 62, "EM_AVR": 83, "EM_AARCH64": 183, "EM_RISCV": 243,

		"SHT_NULL": 0, "SHT_PROGBITS": 1, "SHT_SYMTAB": 2, "SHT_STRTAB": 3, "SHT_RELA": 4, "SHT_HASH": 5,
		"SHT_DYNAMIC": 6, "SHT_NOTE": 7, "SHT_NOBITS": 8, "SHT_REL": 9, "SHT_SHLIB": 10, "SHT_DYNSYM": 11,
		"SHT_INIT_ARRAY": 14, "SHT_FINI_ARRAY": 15, "SHT_PREINIT_ARRAY": 16, "SHT_GROUP": 17, "SHT_SYMTAB_SHNDX": 18,

		"SHF_WRITE": 0x1, "SHF_ALLOC": 0x2, "SHF_EXECINSTR": 0x4, "SHF_MERGE": 0x10, "SHF_STRINGS": 0x20,
		"SHF_INFO_LINK": 0x40, "SHF_LINK_ORDER": 0x80, "SHF_OS_NONCONFORMING": 0x100, "SHF_GROUP": 0x200,
		"SHF_TLS": 0x400,

		"PT_NULL": 0, "PT_LOAD": 1, "PT_DYNAMIC": 2, "PT_INTERP": 3, "PT_NOTE": 4, "PT_SHLIB": 5, "PT_PHDR": 6,
		"PT_TLS": 7, "PT_GNU_EH_FRAME": 0x6474e550, "PT_GNU_STACK": 0x6474e551, "PT_GNU_RELRO": 0x6474e552,

		"PF_X": 0x1, "PF_W": 0x2, "PF_R": 0x4,

		"STT_NOTYPE": 0, "STT_OBJECT": 1, "STT_FUNC": 2, "STT_SECTION": 3, "STT_FILE": 4, "STT_COMMON": 5, "STT_TLS": 6,
		"STB_LOCAL": 0, "STB_GLOBAL": 1, "STB_WEAK": 2,

		"DT_NULL": 0, "DT_NEEDED": 1, "DT_PLTRELSZ": 2, "DT_PLTGOT": 3, "DT_HASH": 4, "DT_STRTAB": 5, "DT_SYMTAB": 6,
		"DT_RELA": 7, "DT_RELASZ": 8, "DT_RELAENT": 9, "DT_STRSZ": 10, "DT_SYMENT": 11, "DT_INIT": 12, "DT_FINI": 13,
		"DT_SONAME": 14, "DT_RPATH": 15, "DT_SYMBOLIC": 16, "DT_REL": 17, "DT_RELSZ": 18, "DT_RELENT": 19,
		"DT_PLTREL": 20, "DT_DEBUG": 21, "DT_TEXTREL": 22, "DT_JMPREL": 23, "DT_BIND_NOW": 24, "DT_INIT_ARRAY": 25,
		"DT_FINI_ARRAY": 26, "DT_INIT_ARRAYSZ": 27, "DT_FINI_ARRAYSZ": 28, "DT_RUNPATH": 29, "DT_FLAGS": 30,
	}
}

func init() {
	registerModule(&ymodule{name: "elf", schema: elfSchema(), consts: elfConsts(), load: loadELF})
}
