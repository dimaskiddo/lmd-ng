package yara

import "testing"

func TestYARAForOverADictionaryAndArrays(t *testing.T) {
	info := versionBlock("VS_VERSION_INFO", 52, 0, make([]byte, 52),
		versionBlock("StringFileInfo", 0, 1, nil,
			versionBlock("040904B0", 0, 1, nil,
				versionBlock("CompanyName", 5, 1, wide("Acme")),
				versionBlock("ProductName", 7, 1, wide("Widget")))))

	b := resourcePE(16, uint32(len(info)), info)

	for name, tc := range map[string]struct {
		cond string
		want bool
	}{
		"any key and value":      {`for any k, v in pe.version_info : ( k == "CompanyName" and v == "Acme" )`, true},
		"no pair holds":          {`for any k, v in pe.version_info : ( k == "CompanyName" and v == "Other" )`, false},
		"all pairs":              {`for all k, v in pe.version_info : ( v != "" )`, true},
		"none":                   {`for none k, v in pe.version_info : ( k == "Missing" )`, true},
		"exactly two":            {`for 2 k, v in pe.version_info : ( k contains "Name" or k == "CompanyName" )`, true},
		"over an array":          {`for all s in pe.sections : ( s.raw_data_size >= 0 )`, true},
		"array index and filter": {`for 1 e in pe.version_info_list : ( e.key == "ProductName" )`, true},
		"nested":                 {`for any s in pe.sections : ( for any k, v in pe.version_info : ( v == "Widget" ) )`, true},
	} {
		if got := fires(t, `import "pe" rule r { condition: `+tc.cond+` }`, b); got != tc.want {
			t.Errorf("%s: fired = %v, want %v", name, got, tc.want)
		}
	}
}

func TestYARAForOverAModuleOfAFileThatIsNotThatFormatHasNoItems(t *testing.T) {
	text := []byte("plain text, not a program")

	for cond, want := range map[string]bool{
		`for any s in pe.sections : ( true )`:            false,
		`not for any s in pe.sections : ( true )`:        true,
		`for any k, v in pe.version_info : ( true )`:     false,
		`not for any k, v in pe.version_info : ( true )`: true,

		// libyara: a loop with no iterations is false whatever the quantifier.
		`for all s in pe.sections : ( true )`:                    false,
		`for none s in pe.sections : ( false )`:                  false,
		`not for all s in pe.sections : ( true )`:                true,
		`for all k, v in pe.version_info : ( true )`:             false,
		`for none k, v in pe.version_info : ( false )`:           false,
		`for all i in (0..pe.number_of_sections - 1) : ( true )`: false,
	} {
		if got := fires(t, `import "pe" rule r { condition: `+cond+` }`, text); got != want {
			t.Errorf("%s: fired = %v, want %v", cond, got, want)
		}
	}
}

func TestYARAForOverTheWrongKindOfThingIsSkipped(t *testing.T) {
	for name, rule := range map[string]string{
		"two names over an array":    `import "pe" rule r { condition: for any a, b in pe.sections : ( true ) }`,
		"one name over a dictionary": `import "pe" rule r { condition: for any k in pe.version_info : ( true ) }`,
		"a scalar":                   `import "pe" rule r { condition: for any k in pe.machine : ( true ) }`,
	} {
		if s := loadYARA(t, rule); s.TotalCount() != 0 {
			t.Errorf("%s: the rule was loaded", name)
		}
	}
}
