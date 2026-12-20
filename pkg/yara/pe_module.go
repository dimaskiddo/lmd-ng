package yara

import "strings"

var peModule *ymodule

// peOf returns the parsed PE of the file, or nil.
func peOf(c *yctx) *peInfo {
	o := c.module(peModule)
	if o == nil {
		return nil
	}

	pi, _ := o.ext.(*peInfo)

	return pi
}

func peSchema() *ysch {
	version := sStruct(yInts("major", "minor"))
	imports := sArr(sStruct(yMerge(yInts("number_of_functions"), yStrs("library_name"), map[string]*ysch{
		"functions": sArr(sStruct(yMerge(yInts("ordinal", "rva"), yStrs("name")))),
	})))

	cert := yMerge(yInts("version", "not_before", "not_after"),
		yStrs("thumbprint", "issuer", "subject", "serial", "algorithm", "algorithm_oid"))
	signature := yMerge(cert, yInts("number_of_certificates"), yStrs("digest_alg", "digest"),
		map[string]*ysch{"certificates": sArr(sStruct(cert))})

	return sStruct(yMerge(
		yInts("is_pe", "machine", "number_of_sections", "timestamp", "pointer_to_symbol_table", "number_of_symbols",
			"size_of_optional_header", "characteristics", "opthdr_magic", "size_of_code", "size_of_initialized_data",
			"size_of_uninitialized_data", "entry_point_raw", "entry_point", "base_of_code", "base_of_data", "image_base",
			"section_alignment", "file_alignment", "win32_version_value", "size_of_image", "size_of_headers", "checksum",
			"subsystem", "dll_characteristics", "size_of_stack_reserve", "size_of_stack_commit", "size_of_heap_reserve",
			"size_of_heap_commit", "loader_flags", "number_of_rva_and_sizes", "number_of_imports",
			"number_of_imported_functions", "number_of_delayed_imports", "number_of_delayed_imported_functions",
			"number_of_exports", "export_timestamp", "number_of_resources", "resource_timestamp",
			"number_of_version_infos", "number_of_signatures", "is_signed"),
		yStrs("dll_name", "pdb_path"),
		map[string]*ysch{
			"linker_version":    version,
			"os_version":        version,
			"image_version":     version,
			"subsystem_version": version,
			"resource_version":  version,
			"data_directories":  sArr(sStruct(yInts("virtual_address", "size"))),
			"sections": sArr(sStruct(yMerge(yInts("characteristics", "virtual_address", "virtual_size", "raw_data_offset",
				"raw_data_size", "pointer_to_relocations", "pointer_to_line_numbers", "number_of_relocations",
				"number_of_line_numbers"), yStrs("name", "full_name")))),
			"overlay":                sStruct(yInts("offset", "size")),
			"export_details":         sArr(sStruct(yMerge(yInts("ordinal", "offset", "rva"), yStrs("name", "forward_name")))),
			"import_details":         imports,
			"delayed_import_details": imports,
			"resources": sArr(sStruct(yMerge(yInts("rva", "offset", "length", "type", "id", "language"),
				yStrs("type_string", "name_string", "language_string")))),
			"version_info":      sDict(sStr()),
			"version_info_list": sArr(sStruct(yStrs("key", "value"))),
			"rich_signature":    sStruct(yMerge(yInts("offset", "length", "key"), yStrs("raw_data", "clear_data", "version_data"))),
			"signatures":        sArr(sStruct(signature)),
		},
	))
}

// peConsts are the names rules use for header flags and tables.
func peConsts() map[string]int64 {
	c := map[string]int64{
		"MACHINE_UNKNOWN": 0, "MACHINE_I386": 0x14c, "MACHINE_R3000": 0x162, "MACHINE_R4000": 0x166,
		"MACHINE_R10000": 0x168, "MACHINE_WCEMIPSV2": 0x169, "MACHINE_ALPHA": 0x184, "MACHINE_SH3": 0x1a2,
		"MACHINE_SH3DSP": 0x1a3, "MACHINE_SH3E": 0x1a4, "MACHINE_SH4": 0x1a6, "MACHINE_SH5": 0x1a8,
		"MACHINE_ARM": 0x1c0, "MACHINE_THUMB": 0x1c2, "MACHINE_ARMNT": 0x1c4, "MACHINE_AM33": 0x1d3,
		"MACHINE_POWERPC": 0x1f0, "MACHINE_POWERPCFP": 0x1f1, "MACHINE_IA64": 0x200, "MACHINE_MIPS16": 0x266,
		"MACHINE_ALPHA64": 0x284, "MACHINE_AXP64": 0x284, "MACHINE_TARGET_HOST": 0x1, "MACHINE_MIPSFPU": 0x366, "MACHINE_MIPSFPU16": 0x466, "MACHINE_TRICORE": 0x520,
		"MACHINE_CEF": 0xcef, "MACHINE_EBC": 0xebc, "MACHINE_AMD64": 0x8664, "MACHINE_M32R": 0x9041,
		"MACHINE_ARM64": 0xaa64, "MACHINE_CEE": 0xc0ee,

		"SUBSYSTEM_UNKNOWN": 0, "SUBSYSTEM_NATIVE": 1, "SUBSYSTEM_WINDOWS_GUI": 2, "SUBSYSTEM_WINDOWS_CUI": 3,
		"SUBSYSTEM_OS2_CUI": 5, "SUBSYSTEM_POSIX_CUI": 7, "SUBSYSTEM_NATIVE_WINDOWS": 8,
		"SUBSYSTEM_WINDOWS_CE_GUI": 9, "SUBSYSTEM_EFI_APPLICATION": 10, "SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER": 11,
		"SUBSYSTEM_EFI_RUNTIME_DRIVER": 12, "SUBSYSTEM_EFI_ROM_IMAGE": 13, "SUBSYSTEM_XBOX": 14,
		"SUBSYSTEM_WINDOWS_BOOT_APPLICATION": 16,

		"RELOCS_STRIPPED": 0x1, "EXECUTABLE_IMAGE": 0x2, "LINE_NUMS_STRIPPED": 0x4, "LOCAL_SYMS_STRIPPED": 0x8,
		"AGGRESIVE_WS_TRIM": 0x10, "LARGE_ADDRESS_AWARE": 0x20, "BYTES_REVERSED_LO": 0x80, "MACHINE_32BIT": 0x100,
		"DEBUG_STRIPPED": 0x200, "REMOVABLE_RUN_FROM_SWAP": 0x400, "NET_RUN_FROM_SWAP": 0x800, "SYSTEM": 0x1000,
		"DLL": 0x2000, "UP_SYSTEM_ONLY": 0x4000, "BYTES_REVERSED_HI": 0x8000,

		"IMAGE_NT_OPTIONAL_HDR32_MAGIC": 0x10b, "IMAGE_NT_OPTIONAL_HDR64_MAGIC": 0x20b, "IMAGE_ROM_OPTIONAL_HDR_MAGIC": 0x107,

		"HIGH_ENTROPY_VA": 0x20, "DYNAMIC_BASE": 0x40, "FORCE_INTEGRITY": 0x80, "NX_COMPAT": 0x100,
		"NO_ISOLATION": 0x200, "NO_SEH": 0x400, "NO_BIND": 0x800, "APPCONTAINER": 0x1000, "WDM_DRIVER": 0x2000,
		"GUARD_CF": 0x4000, "TERMINAL_SERVER_AWARE": 0x8000,

		"IMAGE_DEBUG_TYPE_UNKNOWN": 0, "IMAGE_DEBUG_TYPE_COFF": 1, "IMAGE_DEBUG_TYPE_CODEVIEW": 2, "IMAGE_DEBUG_TYPE_FPO": 3,
		"IMAGE_DEBUG_TYPE_MISC": 4, "IMAGE_DEBUG_TYPE_EXCEPTION": 5, "IMAGE_DEBUG_TYPE_FIXUP": 6,
		"IMAGE_DEBUG_TYPE_OMAP_TO_SRC": 7, "IMAGE_DEBUG_TYPE_OMAP_FROM_SRC": 8, "IMAGE_DEBUG_TYPE_BORLAND": 9,
		"IMAGE_DEBUG_TYPE_RESERVED10": 10, "IMAGE_DEBUG_TYPE_CLSID": 11, "IMAGE_DEBUG_TYPE_VC_FEATURE": 12,
		"IMAGE_DEBUG_TYPE_POGO": 13, "IMAGE_DEBUG_TYPE_ILTCG": 14, "IMAGE_DEBUG_TYPE_MPX": 15, "IMAGE_DEBUG_TYPE_REPRO": 16,

		"IMPORT_STANDARD": peImportStandard, "IMPORT_DELAYED": peImportDelayed, "IMPORT_ANY": peImportAny,

		"IMAGE_DIRECTORY_ENTRY_EXPORT": 0, "IMAGE_DIRECTORY_ENTRY_IMPORT": 1, "IMAGE_DIRECTORY_ENTRY_RESOURCE": 2,
		"IMAGE_DIRECTORY_ENTRY_EXCEPTION": 3, "IMAGE_DIRECTORY_ENTRY_SECURITY": 4, "IMAGE_DIRECTORY_ENTRY_BASERELOC": 5,
		"IMAGE_DIRECTORY_ENTRY_DEBUG": 6, "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE": 7, "IMAGE_DIRECTORY_ENTRY_COPYRIGHT": 7,
		"IMAGE_DIRECTORY_ENTRY_GLOBALPTR": 8, "IMAGE_DIRECTORY_ENTRY_TLS": 9, "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG": 10,
		"IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT": 11, "IMAGE_DIRECTORY_ENTRY_IAT": 12,
		"IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT": 13, "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR": 14,

		"SECTION_NO_PAD": 0x8, "SECTION_CNT_CODE": 0x20, "SECTION_CNT_INITIALIZED_DATA": 0x40,
		"SECTION_CNT_UNINITIALIZED_DATA": 0x80, "SECTION_LNK_OTHER": 0x100, "SECTION_LNK_INFO": 0x200,
		"SECTION_LNK_REMOVE": 0x800, "SECTION_LNK_COMDAT": 0x1000, "SECTION_NO_DEFER_SPEC_EXC": 0x4000,
		"SECTION_GPREL": 0x8000, "SECTION_MEM_FARDATA": 0x8000, "SECTION_MEM_PURGEABLE": 0x20000,
		"SECTION_MEM_16BIT": 0x20000, "SECTION_MEM_LOCKED": 0x40000, "SECTION_MEM_PRELOAD": 0x80000,
		"SECTION_ALIGN_1BYTES": 0x100000, "SECTION_ALIGN_2BYTES": 0x200000, "SECTION_ALIGN_4BYTES": 0x300000,
		"SECTION_ALIGN_8BYTES": 0x400000, "SECTION_ALIGN_16BYTES": 0x500000, "SECTION_ALIGN_32BYTES": 0x600000,
		"SECTION_ALIGN_64BYTES": 0x700000, "SECTION_ALIGN_128BYTES": 0x800000, "SECTION_ALIGN_256BYTES": 0x900000,
		"SECTION_ALIGN_512BYTES": 0xA00000, "SECTION_ALIGN_1024BYTES": 0xB00000, "SECTION_ALIGN_2048BYTES": 0xC00000,
		"SECTION_ALIGN_4096BYTES": 0xD00000, "SECTION_ALIGN_8192BYTES": 0xE00000, "SECTION_ALIGN_MASK": 0xF00000,
		"SECTION_LNK_NRELOC_OVFL": 0x1000000, "SECTION_MEM_DISCARDABLE": 0x2000000, "SECTION_MEM_NOT_CACHED": 0x4000000,
		"SECTION_MEM_NOT_PAGED": 0x8000000, "SECTION_MEM_SHARED": 0x10000000, "SECTION_MEM_EXECUTE": 0x20000000,
		"SECTION_MEM_READ": 0x40000000, "SECTION_MEM_WRITE": 0x80000000, "SECTION_SCALE_INDEX": 0x1,

		"RESOURCE_TYPE_CURSOR": 1, "RESOURCE_TYPE_BITMAP": 2, "RESOURCE_TYPE_ICON": 3, "RESOURCE_TYPE_MENU": 4,
		"RESOURCE_TYPE_DIALOG": 5, "RESOURCE_TYPE_STRING": 6, "RESOURCE_TYPE_FONTDIR": 7, "RESOURCE_TYPE_FONT": 8,
		"RESOURCE_TYPE_ACCELERATOR": 9, "RESOURCE_TYPE_RCDATA": 10, "RESOURCE_TYPE_MESSAGETABLE": 11,
		"RESOURCE_TYPE_GROUP_CURSOR": 12, "RESOURCE_TYPE_GROUP_ICON": 14, "RESOURCE_TYPE_VERSION": 16,
		"RESOURCE_TYPE_DLGINCLUDE": 17, "RESOURCE_TYPE_PLUGPLAY": 19, "RESOURCE_TYPE_VXD": 20,
		"RESOURCE_TYPE_ANICURSOR": 21, "RESOURCE_TYPE_ANIICON": 22, "RESOURCE_TYPE_HTML": 23, "RESOURCE_TYPE_MANIFEST": 24,
	}

	return c
}

// richFuncs are rich_signature.version() and toolid(): how many times the
// tool and version the arguments name were used, summed over the Rich entries.
func richFuncs(byVersion bool) []*yfunc {
	count := func(c *yctx, want int64, other int64, hasOther bool) yval {
		pi := peOf(c)
		if !pi.hasRich {
			return vundef
		}

		var n int64

		for _, e := range pi.rich {
			key, second := e.prod, e.build

			if byVersion {
				key, second = e.build, e.prod
			}

			if key == want && (!hasOther || second == other) {
				n += e.count
			}
		}

		return vint(n)
	}

	return []*yfunc{
		{args: []ytype{tInt}, ret: tInt, call: func(c *yctx, a []yval) yval { return count(c, a[0].i, 0, false) }},
		{args: []ytype{tInt, tInt}, ret: tInt, call: func(c *yctx, a []yval) yval { return count(c, a[0].i, a[1].i, true) }},
	}
}

func init() {
	funcs := map[string][]*yfunc{
		"imports":            peImportFuncs(),
		"import_rva":         peRVAFuncs(false),
		"delayed_import_rva": peRVAFuncs(true),
		"exports":            peExportFuncs(false),
		"exports_index":      peExportFuncs(true),
		"calculate_checksum": peChecksumFuncs(),

		"rich_signature.version": richFuncs(true),
		"rich_signature.toolid":  richFuncs(false),

		"signatures.[].valid_on": {{args: []ytype{tInt}, ret: tInt, self: func(_ *yctx, o *yobj, a []yval) yval {
			from, to := o.kids["not_before"], o.kids["not_after"]
			if from == nil || to == nil {
				return vundef
			}

			return vbool(a[0].i >= from.v.i && a[0].i <= to.v.i)
		}}},
	}

	flag := func(test func(pi *peInfo) bool) []*yfunc {
		return []*yfunc{{ret: tInt, call: func(c *yctx, _ []yval) yval {
			pi := peOf(c)

			return vbool(test(pi))
		}}}
	}

	funcs["is_dll"] = flag(func(pi *peInfo) bool { return pi.chars&0x2000 != 0 })
	funcs["is_32bit"] = flag(func(pi *peInfo) bool { return !pi.is64 })
	funcs["is_64bit"] = flag(func(pi *peInfo) bool { return pi.is64 })

	funcs["imphash"] = []*yfunc{{ret: tStr, call: func(c *yctx, _ []yval) yval {
		pi := peOf(c)

		return vstr(pi.imphash())
	}}}

	funcs["rva_to_offset"] = []*yfunc{{args: []ytype{tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
		pi := peOf(c)

		if off := pi.rvaToOffset(a[0].i); off >= 0 {
			return vint(off)
		}

		return vundef
	}}}

	sectionIndex := func(match func(s peSection) bool) func(c *yctx) yval {
		return func(c *yctx) yval {
			pi := peOf(c)

			for i, s := range pi.sections {
				if match(s) {
					return vint(int64(i))
				}
			}

			return vundef
		}
	}

	funcs["section_index"] = []*yfunc{
		{args: []ytype{tStr}, ret: tInt, call: func(c *yctx, a []yval) yval {
			return sectionIndex(func(s peSection) bool { name, _, _ := strings.Cut(s.name, "\x00"); return name == a[0].s })(c)
		}},
		{args: []ytype{tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
			return sectionIndex(func(s peSection) bool { return a[0].i >= s.rawPtr && a[0].i < s.rawPtr+s.rawSize })(c)
		}},
	}

	funcs["locale"] = []*yfunc{{args: []ytype{tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
		pi := peOf(c)

		for _, r := range pi.resources {
			if r.hasLang && r.lang == a[0].i {
				return vint(1)
			}
		}

		return vint(0)
	}}}

	funcs["language"] = []*yfunc{{args: []ytype{tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
		pi := peOf(c)

		for _, r := range pi.resources {
			if r.hasLang && r.lang&0xFF == a[0].i {
				return vint(1)
			}
		}

		return vint(0)
	}}}

	peModule = &ymodule{name: "pe", schema: peSchema(), consts: peConsts(), funcs: funcs, load: loadPE}
	registerModule(peModule)
}
