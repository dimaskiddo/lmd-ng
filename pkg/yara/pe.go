package yara

import (
	"encoding/binary"
	"math"
	"strings"
)

// Limits on what one PE file may make the parser read: the file is hostile.
const (
	peMaxSections  = 96
	peMaxExports   = 16384
	peMaxResources = 65536
	pePDBPath      = 4096
	peMaxStub      = 64 << 10
	peWindow       = 4096
)

// peReader reads a PE file through a window, so the many small reads of an
// import table do not each reach the disk.
type peReader struct {
	c    *yctx
	base int64
	win  []byte
}

// at returns n bytes (n <= peWindow/2) at off, or nil when the file has no such bytes.
func (r *peReader) at(off int64, n int) []byte {
	if off < 0 || n <= 0 || n > peWindow/2 {
		return nil
	}

	if off >= r.base && off+int64(n) <= r.base+int64(len(r.win)) && r.win != nil {
		return r.win[off-r.base : off-r.base+int64(n)]
	}

	buf := make([]byte, peWindow)
	m := r.c.readPartial(buf, off, n)
	r.base, r.win = off, buf[:m]

	if m < n {
		return nil
	}

	return r.win[:n]
}

func (r *peReader) u16(off int64) (int64, bool) {
	b := r.at(off, 2)
	if b == nil {
		return 0, false
	}

	return int64(binary.LittleEndian.Uint16(b)), true
}

func (r *peReader) u32(off int64) (int64, bool) {
	b := r.at(off, 4)
	if b == nil {
		return 0, false
	}

	return int64(binary.LittleEndian.Uint32(b)), true
}

func (r *peReader) u64(off int64) (uint64, bool) {
	b := r.at(off, 8)
	if b == nil {
		return 0, false
	}

	return binary.LittleEndian.Uint64(b), true
}

// cstrN reads a string of at most n bytes, up to a NUL. terminated says the
// NUL was found; a string cut off by n or by the end of the data is not.
func (r *peReader) cstrN(off int64, n int) (s string, terminated bool) {
	var sb strings.Builder

	for i := 0; i < n; i++ {
		b := r.at(off+int64(i), 1)
		if b == nil {
			return sb.String(), false
		}

		if b[0] == 0 {
			return sb.String(), true
		}

		sb.WriteByte(b[0])
	}

	return sb.String(), false
}

func le16(b []byte, o int) int64 { return int64(binary.LittleEndian.Uint16(b[o:])) }
func le32(b []byte, o int) int64 { return int64(binary.LittleEndian.Uint32(b[o:])) }

type peSection struct {
	name                                 string
	vsize, va, rawSize, rawPtr           int64
	relocPtr, linePtr, nreloc, nline, ch int64
}

type peExport struct {
	name    string
	named   bool
	ordinal int64
}

type peResource struct {
	rva, offset, length int64
	typ, lang           int64
	hasLang             bool // the language is a number
}

type peRich struct{ build, prod, count int64 }

// peInfo is what the module's functions need beyond the plain fields.
type peInfo struct {
	r         *peReader
	is64      bool
	imageBase uint64
	chars     int64
	sections  []peSection
	imports   []peDLL
	delay     []peDLL
	exports   []peExport
	resources []peResource
	rich      []peRich
	hasRich   bool

	fileAlign, sectAlign int64
	checksumOff          int64
	sizeOfImage          int64
	dataSize             int64 // the size of the file, -1 when unknown
	reads                int64 // import table reads so far, see spend
	coffPtr, coffNum     int64
}

// rvaToOffset maps a virtual address to a file offset, or -1. It follows
// libyara: the last section that holds the address wins, the raw pointer is
// aligned the way the loader does, and an address in the part of a section that
// has no bytes on disk, or past the end of the file, has no offset.
func (pi *peInfo) rvaToOffset(rva int64) int64 {
	if rva < 0 {
		return -1
	}

	lowest := int64(math.MaxUint32)

	var secRVA, secOff, secRaw int64

	for _, s := range pi.sections {
		lowest = min(lowest, s.va)

		if rva >= s.va && rva-s.va < max(s.vsize, s.rawSize) && secRVA <= s.va {
			secRVA, secOff, secRaw = s.va, s.rawPtr, s.rawSize

			if align := min(pi.fileAlign, 0x200); align != 0 {
				secOff -= secOff % align
			}

			if pi.sectAlign >= 0x1000 {
				secOff &^= 0x1ff
			}
		}
	}

	if rva < lowest {
		secRVA, secOff, secRaw = 0, 0, max(pi.dataSize, 0)

		if pi.dataSize < 0 {
			secRaw = math.MaxInt64
		}
	}

	if rva-secRVA >= secRaw {
		return -1
	}

	off := secOff + (rva - secRVA)
	if pi.dataSize >= 0 && off >= pi.dataSize {
		return -1
	}

	return off
}

// loadPE reads a PE file into the module's data; nil when it is not one.
func loadPE(c *yctx) *yobj {
	r := &peReader{c: c}

	dos := r.at(0, 64)
	if dos == nil || dos[0] != 'M' || dos[1] != 'Z' {
		return nil
	}

	lfanew := le32(dos, 60)

	hdr := r.at(lfanew, 24)
	if hdr == nil || string(hdr[:4]) != "PE\x00\x00" {
		return nil
	}

	machine, nsec := le16(hdr, 4), le16(hdr, 6)
	optSize := le16(hdr, 20)
	optOff := lfanew + 24

	// The size field only places the section table; the header fields sit at fixed
	// offsets whatever it says.
	opt := r.at(optOff, 240)
	if opt == nil {
		opt = r.at(optOff, 224)
	}

	if opt == nil {
		return nil
	}

	magic := le16(opt, 0)
	if magic != 0x10b && magic != 0x20b || magic == 0x20b && len(opt) < 240 {
		return nil
	}

	pi := &peInfo{
		r: r, is64: magic == 0x20b, chars: le16(hdr, 22), dataSize: c.size,
		coffPtr: le32(hdr, 12), coffNum: le32(hdr, 16),
	}
	root := newStruct()
	root.ext = pi

	root.setInt("is_pe", 1)
	root.setInt("machine", machine)
	root.setInt("number_of_sections", nsec)
	root.setInt("timestamp", le32(hdr, 8))
	root.setInt("pointer_to_symbol_table", le32(hdr, 12))
	root.setInt("number_of_symbols", le32(hdr, 16))
	root.setInt("size_of_optional_header", optSize)
	root.setInt("characteristics", pi.chars)
	root.setInt("opthdr_magic", magic)

	// field sets a header field when the optional header is long enough to hold it.
	field := func(name string, off, width int) {
		if off+width > len(opt) {
			return
		}

		switch width {
		case 1:
			root.setInt(name, int64(opt[off]))
		case 2:
			root.setInt(name, le16(opt, off))
		default:
			root.setInt(name, le32(opt, off))
		}
	}

	version := func(name string, off int) {
		if off+4 > len(opt) {
			return
		}

		v := newStruct()
		v.setInt("major", le16(opt, off))
		v.setInt("minor", le16(opt, off+2))
		root.setObj(name, v)
	}

	if len(opt) >= 4 {
		lv := newStruct()
		lv.setInt("major", int64(opt[2]))
		lv.setInt("minor", int64(opt[3]))
		root.setObj("linker_version", lv)
	}

	field("size_of_code", 4, 4)
	field("size_of_initialized_data", 8, 4)
	field("size_of_uninitialized_data", 12, 4)
	field("entry_point_raw", 16, 4)
	field("base_of_code", 20, 4)

	var ddOff, nrva int

	if pi.is64 {
		if 32 <= len(opt) {
			pi.imageBase = binary.LittleEndian.Uint64(opt[24:])
			root.setInt("image_base", int64(pi.imageBase))
		}

		ddOff = 112
	} else {
		field("base_of_data", 24, 4)

		if 32 <= len(opt) {
			pi.imageBase = uint64(le32(opt, 28))
			root.setInt("image_base", int64(pi.imageBase))
		}

		ddOff = 96
	}

	field("section_alignment", 32, 4)
	field("file_alignment", 36, 4)
	version("os_version", 40)
	version("image_version", 44)
	version("subsystem_version", 48)
	field("win32_version_value", 52, 4)
	field("size_of_image", 56, 4)
	field("size_of_headers", 60, 4)
	field("checksum", 64, 4)
	field("subsystem", 68, 2)
	field("dll_characteristics", 70, 2)

	if pi.is64 {
		for i, name := range []string{"size_of_stack_reserve", "size_of_stack_commit", "size_of_heap_reserve", "size_of_heap_commit"} {
			if off := 72 + 8*i; off+8 <= len(opt) {
				root.setInt(name, int64(binary.LittleEndian.Uint64(opt[off:])))
			}
		}

		field("loader_flags", 104, 4)
		nrva = 108
	} else {
		field("size_of_stack_reserve", 72, 4)
		field("size_of_stack_commit", 76, 4)
		field("size_of_heap_reserve", 80, 4)
		field("size_of_heap_commit", 84, 4)
		field("loader_flags", 88, 4)
		nrva = 92
	}

	if nrva+4 <= len(opt) {
		root.setInt("number_of_rva_and_sizes", le32(opt, nrva))
	}

	pi.checksumOff = optOff + 64

	if 60 <= len(opt) {
		pi.sectAlign, pi.fileAlign, pi.sizeOfImage = le32(opt, 32), le32(opt, 36), le32(opt, 56)
	}

	dirs := newArr()
	dirVA := make([]int64, 16)
	dirSz := make([]int64, 16)

	if nrva+4 <= len(opt) {
		n := int(min(le32(opt, nrva), 16))
		for i := 0; i < n && ddOff+8*(i+1) <= len(opt); i++ {
			dirVA[i], dirSz[i] = le32(opt, ddOff+8*i), le32(opt, ddOff+8*i+4)

			d := newStruct()
			d.setInt("virtual_address", dirVA[i])
			d.setInt("size", dirSz[i])
			dirs.add(d)
		}
	}

	root.setObj("data_directories", dirs)

	secs := newArr()
	secOff := optOff + optSize

	for i := int64(0); i < min(nsec, peMaxSections); i++ {
		b := r.at(secOff+i*40, 40)
		if b == nil {
			break
		}

		name := strings.TrimRight(string(b[:8]), "\x00")

		s := peSection{
			name: name, vsize: le32(b, 8), va: le32(b, 12), rawSize: le32(b, 16), rawPtr: le32(b, 20),
			relocPtr: le32(b, 24), linePtr: le32(b, 28), nreloc: le16(b, 32), nline: le16(b, 34), ch: le32(b, 36),
		}
		pi.sections = append(pi.sections, s)

		o := newStruct()
		o.setStr("name", s.name)

		if full, ok := pi.sectionFullName(s.name); ok {
			o.setStr("full_name", full)
		}

		o.setInt("characteristics", s.ch)
		o.setInt("virtual_address", s.va)
		o.setInt("virtual_size", s.vsize)
		o.setInt("raw_data_offset", s.rawPtr)
		o.setInt("raw_data_size", s.rawSize)
		o.setInt("pointer_to_relocations", s.relocPtr)
		o.setInt("pointer_to_line_numbers", s.linePtr)
		o.setInt("number_of_relocations", s.nreloc)
		o.setInt("number_of_line_numbers", s.nline)
		secs.add(o)
	}

	root.setObj("sections", secs)

	// An address with no file offset reads -1, as in YARA, not undefined.
	if ep, ok := root.kids["entry_point_raw"]; ok {
		root.setInt("entry_point", pi.rvaToOffset(ep.v.i))
	}

	// The overlay starts after the section whose raw data ends last.
	var secEnd int64

	for _, s := range pi.sections {
		if s.rawPtr+s.rawSize > secEnd {
			secEnd = s.rawPtr + s.rawSize
		}
	}

	ov := newStruct()
	if c.size >= 0 {
		ov.setInt("offset", 0)
		ov.setInt("size", 0)

		if secEnd > 0 && c.size > secEnd {
			ov.setInt("offset", secEnd)
			ov.setInt("size", c.size-secEnd)
		}
	}

	root.setObj("overlay", ov)

	pi.readImports(root, dirVA[1])
	pi.readDelayImports(root, dirVA[13])
	pi.readExports(root, dirVA[0], dirSz[0])
	pi.readResources(root, dirVA[2])
	pi.readDebug(root, dirVA[6], dirSz[6])
	pi.readRich(root, lfanew)
	pi.readSignatures(root, dirVA[4], dirSz[4])

	return root
}

// peMaxDebugEntries bounds the debug directory, whose size field may promise
// far more entries than any file holds.
const peMaxDebugEntries = 1 << 16

// readDebug finds the path of the PDB in the CodeView entry of the debug
// directory, as libyara does: from the entry's address or else its file
// pointer, in a PDB 2.0, PDB 7.0 or Mach-O style record.
func (pi *peInfo) readDebug(root *yobj, rva, size int64) {
	r := pi.r
	off := pi.rvaToOffset(rva)

	if rva == 0 || size == 0 || off < 0 {
		return
	}

	for i := int64(0); i < min(size/28, peMaxDebugEntries); i++ {
		d := r.at(off+28*i, 28)
		if d == nil {
			return
		}

		if binary.LittleEndian.Uint32(d[12:]) != 2 {
			continue
		}

		var cv int64

		if addr := le32(d, 20); addr != 0 {
			cv = pi.rvaToOffset(addr)
		}

		if cv <= 0 {
			cv = le32(d, 24)
		}

		if cv <= 0 {
			continue
		}

		hdr := r.at(cv, 8)
		if hdr == nil {
			continue
		}

		// The name follows a header of this many bytes, which has to fit too.
		var nameAt int64

		switch binary.LittleEndian.Uint32(hdr) {
		case 0x3031424e: // NB10
			nameAt = 16
		case 0x53445352: // RSDS
			nameAt = 24
		case 0x434f544d: // MTOC
			nameAt = 20
		default:
			continue
		}

		if r.at(cv, int(nameAt)+1) == nil {
			continue
		}

		// A path cut by the end of the data is kept; one that fills the limit is not a path.
		if p, done := r.cstrN(cv+nameAt, pePDBPath); done || len(p) < pePDBPath {
			root.setStr("pdb_path", p)
			return
		}
	}
}

// sectionFullName gives the name of a section stored in the COFF string table:
// "/12" names the string at offset 12. Any other name is its own full name.
func (pi *peInfo) sectionFullName(name string) (string, bool) {
	if pi.coffPtr == 0 || !strings.HasPrefix(name, "/") {
		return name, true
	}

	var index int64

	for i := 1; i < len(name) && name[i] >= '0' && name[i] <= '9'; i++ {
		index = index*10 + int64(name[i]-'0')
	}

	s, terminated := pi.r.cstrN(pi.coffPtr+pi.coffNum*18+index, peMaxFuncName)
	if !terminated || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
		return "", false
	}

	return s, true
}

// readRich decodes the Rich header hidden between the DOS header and the NT header.
func (pi *peInfo) readRich(root *yobj, lfanew int64) {
	if lfanew <= 0x40 || lfanew > peMaxStub {
		return
	}

	stub := make([]byte, lfanew-0x40)
	if !pi.r.c.readAt(stub, 0x40) {
		return
	}

	end := -1

	for i := len(stub) - 4; i >= 0; i -= 4 {
		if i+8 <= len(stub) && string(stub[i:i+4]) == "Rich" {
			end = i
			break
		}
	}

	if end < 0 {
		return
	}

	key := binary.LittleEndian.Uint32(stub[end+4:])
	if key == 0 {
		return
	}

	start := -1

	for i := end - 4; i >= 0; i -= 4 {
		if binary.LittleEndian.Uint32(stub[i:])^key == 0x536e6144 { // "DanS"
			start = i
			break
		}
	}

	if start < 0 {
		return
	}

	raw := stub[start:end]
	dec := make([]byte, len(raw))

	for i := 0; i+4 <= len(dec); i += 4 {
		binary.LittleEndian.PutUint32(dec[i:], binary.LittleEndian.Uint32(raw[i:])^key)
	}

	pi.hasRich = len(raw) >= 16

	var versions []byte

	for i := 16; i+8 <= len(dec); i += 8 {
		id := binary.LittleEndian.Uint32(dec[i:])
		pi.rich = append(pi.rich, peRich{build: int64(id & 0xFFFF), prod: int64(id >> 16), count: int64(binary.LittleEndian.Uint32(dec[i+4:]))})
		versions = append(versions, dec[i:i+4]...)
	}

	o := newStruct()
	o.setInt("offset", int64(0x40+start))
	o.setInt("length", int64(len(raw)))
	o.setInt("key", int64(key))
	o.setStr("raw_data", string(raw))
	o.setStr("clear_data", string(dec))
	o.setStr("version_data", string(versions))
	root.setObj("rich_signature", o)
}
