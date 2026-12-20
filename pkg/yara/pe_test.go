package yara

import (
	"encoding/binary"
	"testing"
)

// buildPE64 returns a PE32+ image with three sections, the first named through
// the COFF string table, and an import table of one library that imports by
// ordinal and by name, and one that is known only by ordinal.
//
// Layout: section .text maps rva 0x1000 to file 0x200. The import directory is
// at rva 0x1100, the thunks of WS2_32.dll at 0x1140 and of OLEAUT32.dll at
// 0x1170. The string table starts at file 0x5C0.
func buildPE64() []byte {
	b := make([]byte, 0x600)
	le := binary.LittleEndian

	copy(b, "MZ")
	le.PutUint32(b[0x3C:], 0x80)
	copy(b[0x80:], "PE\x00\x00")

	fh := b[0x84:]
	le.PutUint16(fh[0:], 0x8664)  // machine
	le.PutUint16(fh[2:], 3)       // sections
	le.PutUint32(fh[8:], 0x5C0)   // pointer to the COFF symbol table
	le.PutUint16(fh[16:], 0xF0)   // optional header size
	le.PutUint16(fh[18:], 0x2022) // dll, executable, large address aware

	opt := b[0x98:]
	le.PutUint16(opt[0:], 0x20b)
	le.PutUint32(opt[16:], 0x1000)
	le.PutUint64(opt[24:], 0x140000000)
	le.PutUint32(opt[32:], 0x1000)
	le.PutUint32(opt[36:], 0x200)
	le.PutUint32(opt[56:], 0x2000)
	le.PutUint32(opt[60:], 0x200)
	le.PutUint16(opt[68:], 2)
	le.PutUint64(opt[72:], 0x100000) // stack reserve
	le.PutUint32(opt[108:], 16)
	le.PutUint32(opt[112+8:], 0x1100) // import directory
	le.PutUint32(opt[112+12:], 0x3C)

	sec := b[0x98+0xF0:]
	copy(sec, "/4")
	le.PutUint32(sec[8:], 0x1000)
	le.PutUint32(sec[12:], 0x1000)
	le.PutUint32(sec[16:], 0x400)
	le.PutUint32(sec[20:], 0x200)
	le.PutUint32(sec[36:], 0x60000020)
	copy(sec[40:], "/32")
	copy(sec[80:], "/60")

	copy(b[0x5C4:], "long_section_name\x00")
	copy(b[0x5E0:], "bad\x01name\x00")
	copy(b[0x5FC:], "abcd") // no terminator before the end of the file

	imp := b[0x300:]
	le.PutUint32(imp[0:], 0x1140)
	le.PutUint32(imp[12:], 0x1180)
	le.PutUint32(imp[16:], 0x1140)
	le.PutUint32(imp[20+0:], 0x1170)
	le.PutUint32(imp[20+12:], 0x11C0)
	le.PutUint32(imp[20+16:], 0x1170)

	const flag = 1 << 63

	le.PutUint64(b[0x340:], flag|3)       // WS2_32 ordinal 3, closesocket
	le.PutUint64(b[0x348:], flag|9999)    // an ordinal the table does not name
	le.PutUint64(b[0x350:], 0x11E0)       // by name
	le.PutUint64(b[0x358:], flag|0x10000) // not an ordinal, not a name: ignored
	le.PutUint64(b[0x370:], flag|2)       // OLEAUT32 ordinal 2, SysAllocString

	copy(b[0x380:], "WS2_32.dll")
	copy(b[0x3C0:], "OLEAUT32.dll")
	copy(b[0x3E2:], "MyFunc")

	return b
}

func TestYARAPE64HeadersAndImports(t *testing.T) {
	b := buildPE64()

	for name, cond := range map[string]string{
		"64-bit":                 `pe.is_64bit() and not pe.is_32bit() and pe.machine == pe.MACHINE_AMD64 and pe.opthdr_magic == 0x20b`,
		"64-bit fields":          `pe.image_base == 0x140000000 and pe.size_of_stack_reserve == 0x100000 and pe.number_of_rva_and_sizes == 16`,
		"data directory":         `pe.data_directories[1].virtual_address == 0x1100 and pe.data_directories[1].size == 0x3C`,
		"counts":                 `pe.number_of_imports == 2 and pe.number_of_imported_functions == 4`,
		"ordinal named":          `pe.imports("ws2_32.dll", "closesocket") == 1 and pe.imports("WS2_32.DLL", 3) == 1`,
		"ordinal unnamed":        `pe.imports("ws2_32.dll", "ord9999") == 1 and pe.imports("ws2_32.dll", 9999) == 1`,
		"ordinal by name":        `pe.imports("ws2_32.dll", "MyFunc") == 1 and pe.imports("ws2_32.dll", 4) == 0`,
		"other library":          `pe.imports("oleaut32.dll", "SysAllocString") == 1 and pe.imports("oleaut32.dll", 2) == 1 and pe.imports("ws2_32.dll", 2) == 0`,
		"ordinal in flagged":     `pe.imports(pe.IMPORT_STANDARD, "ws2_32.dll", 3) == 1 and pe.imports(pe.IMPORT_DELAYED, "ws2_32.dll", 3) == 0`,
		"rva by ordinal":         `pe.import_rva("ws2_32.dll", 3) == 0x1140 and pe.import_rva("ws2_32.dll", 9999) == 0x1148 and not defined pe.import_rva("ws2_32.dll", 4)`,
		"rva by name":            `pe.import_rva("ws2_32.dll", "MyFunc") == 0x1150 and pe.import_rva("oleaut32.dll", "SysAllocString") == 0x1170`,
		"details":                `pe.import_details[0].functions[0].ordinal == 3 and pe.import_details[0].functions[2].name == "MyFunc" and not defined pe.import_details[0].functions[2].ordinal`,
		"imports by regex":       `pe.imports(/^ws2/i, /^ord/) == 1`,
		"imports of a library":   `pe.imports("ws2_32.dll") == 3`,
		"loop over libraries":    `for any d in pe.import_details : ( d.library_name == "OLEAUT32.dll" and d.number_of_functions == 1 )`,
		"loop over a dictionary": `not for any k, v in pe.version_info : ( k == "x" )`,
	} {
		if !fires(t, `import "pe" rule r { condition: `+cond+` }`, b) {
			t.Errorf("%s: %s did not hold", name, cond)
		}
	}
}

func TestYARAPESectionNamesInTheCOFFStringTable(t *testing.T) {
	b := buildPE64()

	for name, cond := range map[string]string{
		"short name kept":     `pe.sections[0].name == "/4"`,
		"long name resolved":  `pe.sections[0].full_name == "long_section_name"`,
		"unprintable name":    `pe.sections[1].name == "/32" and not defined pe.sections[1].full_name`,
		"unterminated name":   `pe.sections[2].name == "/60" and not defined pe.sections[2].full_name`,
		"full name in a loop": `for any s in pe.sections : ( s.full_name == "long_section_name" )`,
		"number of sections":  `pe.number_of_sections == 3 and pe.pointer_to_symbol_table == 0x5C0`,
	} {
		if !fires(t, `import "pe" rule r { condition: `+cond+` }`, b) {
			t.Errorf("%s: %s did not hold", name, cond)
		}
	}

	// A name that is not "/N" is its own full name, and with no symbol table
	// there is nothing to look up.
	plain := buildPE64()
	binary.LittleEndian.PutUint32(plain[0x84+8:], 0)

	if !fires(t, `import "pe" rule r { condition: pe.sections[0].full_name == "/4" }`, plain) {
		t.Error("without a COFF table a name stays as it is")
	}
}

func TestPEOrdinalNames(t *testing.T) {
	for _, tc := range []struct {
		dll  string
		ord  uint16
		want string
	}{
		{"WS2_32.dll", 3, "closesocket"},
		{"wsock32.dll", 3, "closesocket"},
		{"OLEAUT32.DLL", 2, "SysAllocString"},
		{"ws2_32.dll", 9999, "ord9999"},
		{"oleaut32.dll", 9999, "ord9999"},
		{"kernel32.dll", 3, "ord3"},
	} {
		if got := peOrdinalName(tc.dll, tc.ord); got != tc.want {
			t.Errorf("peOrdinalName(%q, %d) = %q, want %q", tc.dll, tc.ord, got, tc.want)
		}
	}
}
