package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

var (
	// ErrUnknownKey means no setting has that name.
	ErrUnknownKey = errors.New("unknown setting")

	// ErrSection means the name is a group of settings, not one setting.
	ErrSection = errors.New("this is a group of settings, not one setting")

	// ErrInvalidValue means the value was refused; nothing was written.
	ErrInvalidValue = errors.New("invalid value")
)

// Setting is one configuration value as shown to the user.
type Setting struct {
	Key    string
	Value  string
	Secret bool
}

// Change is the result of SetValue.
type Change struct {
	Key      string
	Old, New string
	Secret   bool
	Changed  bool
}

// leaf is one settable value of Config, found through the yaml tags.
type leaf struct {
	key    string
	index  []int
	kind   reflect.Kind
	secret bool
}

// leaves is every setting in struct order. It panics on a field type it cannot
// edit, so a new kind of field fails the tests instead of going unnoticed.
var leaves = sync.OnceValue(func() []leaf {
	var out []leaf

	var walk func(t reflect.Type, prefix string, index []int)

	walk = func(t reflect.Type, prefix string, index []int) {
		for i := range t.NumField() {
			f := t.Field(i)

			name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if name == "" || name == "-" {
				continue
			}

			key := prefix + name
			idx := append(slices.Clone(index), i)

			switch f.Type.Kind() {
			case reflect.Struct:
				walk(f.Type, key+".", idx)

			case reflect.String, reflect.Bool, reflect.Int, reflect.Int64, reflect.Float64:
				out = append(out, leaf{key, idx, f.Type.Kind(), f.Tag.Get("secret") == "true"})

			case reflect.Slice:
				if f.Type.Elem().Kind() != reflect.String {
					panic(fmt.Sprintf("config: setting %s has an unsupported list type %s", key, f.Type))
				}

				out = append(out, leaf{key, idx, reflect.Slice, f.Tag.Get("secret") == "true"})

			default:
				panic(fmt.Sprintf("config: setting %s has an unsupported type %s", key, f.Type))
			}
		}
	}

	walk(reflect.TypeFor[Config](), "", nil)

	return out
})

// Sections are the top-level groups of settings, in file order.
func Sections() []string {
	var out []string

	for _, l := range leaves() {
		if s, _, _ := strings.Cut(l.key, "."); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}

	return out
}

func (l leaf) format(cfg *Config) string {
	v := reflect.ValueOf(cfg).Elem().FieldByIndex(l.index)

	switch l.kind {
	case reflect.String:
		return v.String()
	case reflect.Bool:
		return strconv.FormatBool(v.Bool())
	case reflect.Int, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'g', -1, 64)
	default:
		return strings.Join(v.Interface().([]string), ", ")
	}
}

func normalizeKey(key string) string { return strings.ToLower(strings.TrimSpace(key)) }

// Lookup returns the setting named key, or every setting below it when key
// names a group such as "notification.email".
func Lookup(cfg *Config, key string) ([]Setting, error) {
	key = normalizeKey(key)

	var out []Setting

	for _, l := range leaves() {
		if l.key == key || strings.HasPrefix(l.key, key+".") {
			out = append(out, Setting{l.key, l.format(cfg), l.secret})
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("%w %q", ErrUnknownKey, key)
	}

	return out, nil
}

// Check reports whether key names one setting, and whether that setting holds a secret.
func Check(key string) (secret bool, err error) {
	l, err := findLeaf(normalizeKey(key))

	return l.secret, err
}

func findLeaf(key string) (leaf, error) {
	for _, l := range leaves() {
		if l.key == key {
			return l, nil
		}
	}

	for _, l := range leaves() {
		if strings.HasPrefix(l.key, key+".") {
			return leaf{}, fmt.Errorf("%w: %q", ErrSection, key)
		}
	}

	return leaf{}, fmt.Errorf("%w %q", ErrUnknownKey, key)
}

// parseValue checks args against the kind of the setting and returns the
// scalar text, or the list items.
func parseValue(l leaf, args []string) (scalar string, items []string, err error) {
	if l.kind == reflect.Slice {
		return "", args, nil
	}

	if len(args) != 1 {
		return "", nil, fmt.Errorf("%w: %s takes one value (put it in quotes if it has spaces)", ErrInvalidValue, l.key)
	}

	arg := args[0]

	switch l.kind {
	case reflect.Bool:
		b, perr := strconv.ParseBool(arg)
		if perr != nil {
			return "", nil, fmt.Errorf("%w: %s must be true or false, got %q", ErrInvalidValue, l.key, arg)
		}

		return strconv.FormatBool(b), nil, nil

	case reflect.Int, reflect.Int64:
		n, perr := strconv.ParseInt(arg, 10, 64)
		if perr != nil {
			return "", nil, fmt.Errorf("%w: %s must be a whole number, got %q", ErrInvalidValue, l.key, arg)
		}

		return strconv.FormatInt(n, 10), nil, nil

	case reflect.Float64:
		f, perr := strconv.ParseFloat(arg, 64)
		if perr != nil {
			return "", nil, fmt.Errorf("%w: %s must be a number, got %q", ErrInvalidValue, l.key, arg)
		}

		return strconv.FormatFloat(f, 'g', -1, 64), nil, nil
	}

	return arg, nil, nil
}

// loadYAML builds a validated Config from file contents, the way startup does.
func loadYAML(data []byte) (*Config, error) {
	m := &Manager{Viper: viper.New()}
	m.Viper.SetConfigType("yaml")

	if err := m.Viper.ReadConfig(bytes.NewReader(data)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidValue, err)
	}

	cfg, err := m.load()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidValue, err)
	}

	return cfg, nil
}

// SetValue writes one setting into the YAML file, keeping the other keys and
// the comments. The whole result is validated like a startup load first, so a
// value that would stop LMD-NG from starting is refused and the file is left
// untouched. An empty args list empties a list setting.
func SetValue(file, key string, args []string) (Change, error) {
	key = normalizeKey(key)

	l, err := findLeaf(key)
	if err != nil {
		return Change{}, err
	}

	scalar, items, err := parseValue(l, args)
	if err != nil {
		return Change{}, err
	}

	// The atomic write replaces the path it is given, so a symlinked config
	// must be written through to its target or the link would be lost.
	target, err := filepath.EvalSymlinks(file)
	if err != nil {
		return Change{}, fmt.Errorf("resolve %s: %w", file, err)
	}

	file = target

	data, err := os.ReadFile(file)
	if err != nil {
		return Change{}, fmt.Errorf("read %s: %w", file, err)
	}

	info, err := os.Stat(file)
	if err != nil {
		return Change{}, fmt.Errorf("stat %s: %w", file, err)
	}

	before, err := loadYAML(data)
	if err != nil {
		return Change{}, err
	}

	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return Change{}, fmt.Errorf("parse %s: %w", file, err)
	}

	present, err := setNode(&root, strings.Split(key, "."), l.kind, scalar, items)
	if err != nil {
		return Change{}, fmt.Errorf("edit %s: %w", file, err)
	}

	var buf bytes.Buffer

	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)

	if err := enc.Encode(&root); err != nil {
		return Change{}, fmt.Errorf("encode %s: %w", file, err)
	}

	if err := enc.Close(); err != nil {
		return Change{}, fmt.Errorf("encode %s: %w", file, err)
	}

	after, err := loadYAML(buf.Bytes())
	if err != nil {
		return Change{}, err
	}

	ch := Change{Key: key, Old: l.format(before), New: l.format(after), Secret: l.secret}
	ch.Changed = ch.Old != ch.New || !present

	if !ch.Changed {
		return ch, nil
	}

	if err := util.WriteFileAtomic(file, buf.Bytes(), info.Mode().Perm()); err != nil {
		return Change{}, fmt.Errorf("write %s: %w", file, err)
	}

	return ch, nil
}

// setNode sets path in the document, creating what is missing, and reports
// whether the key was already in the file.
func setNode(root *yaml.Node, path []string, kind reflect.Kind, scalar string, items []string) (present bool, err error) {
	if root.Kind == 0 {
		root.Kind = yaml.DocumentNode
		root.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}

	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return false, errors.New("the file is not a YAML document")
	}

	m := root.Content[0]
	present = true

	for i, seg := range path {
		if m.Kind != yaml.MappingNode {
			if m.Kind == yaml.ScalarNode && m.Tag == "!!null" {
				*m = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", LineComment: m.LineComment}
			} else {
				return false, fmt.Errorf("%q is not a group of settings in the file", strings.Join(path[:i], "."))
			}
		}

		var val *yaml.Node

		for j := 0; j+1 < len(m.Content); j += 2 {
			if strings.EqualFold(m.Content[j].Value, seg) {
				val = m.Content[j+1]
				break
			}
		}

		if val == nil {
			present = false
			val = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null"}
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: seg}, val)
		}

		if i == len(path)-1 {
			fillLeaf(val, kind, scalar, items)
			return present, nil
		}

		m = val
	}

	return present, nil
}

var scalarTag = map[reflect.Kind]string{
	reflect.String: "!!str", reflect.Bool: "!!bool", reflect.Int: "!!int", reflect.Int64: "!!int", reflect.Float64: "!!float",
}

// fillLeaf replaces the value of n in place, so comments around it stay.
func fillLeaf(n *yaml.Node, kind reflect.Kind, scalar string, items []string) {
	if kind != reflect.Slice {
		style := yaml.Style(0)

		if kind == reflect.String && n.Kind == yaml.ScalarNode {
			style = n.Style & (yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle)
		}

		*n = yaml.Node{
			Kind: yaml.ScalarNode, Tag: scalarTag[kind], Value: scalar, Style: style,
			HeadComment: n.HeadComment, LineComment: n.LineComment, FootComment: n.FootComment,
		}

		return
	}

	style := yaml.Style(0)
	itemStyle := yaml.Style(0)

	if n.Kind == yaml.SequenceNode {
		style = n.Style

		if len(n.Content) > 0 {
			itemStyle = n.Content[0].Style & (yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle)
		}
	}

	if len(items) == 0 {
		style = yaml.FlowStyle
	} else if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		style = 0
	}

	content := make([]*yaml.Node, len(items))
	for i, it := range items {
		content[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: it, Style: itemStyle}
	}

	*n = yaml.Node{
		Kind: yaml.SequenceNode, Tag: "!!seq", Style: style, Content: content,
		HeadComment: n.HeadComment, LineComment: n.LineComment, FootComment: n.FootComment,
	}
}
