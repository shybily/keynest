package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

func ValidateDraft(d Draft) error {
	seen := make(map[string]bool, len(d.Schema))
	seenEnv := make(map[string]bool, len(d.Schema))
	seenYAML := make(map[string]bool, len(d.Schema))
	for _, field := range d.Schema {
		if err := field.Validate(); err != nil {
			return err
		}
		if (field.Type == "secret" || field.Sensitive) && field.Default != nil {
			return fmt.Errorf("secret field %q must not define a default", field.Path)
		}
		if !validPath(field.Path) {
			return fmt.Errorf("field path %q is invalid", field.Path)
		}
		if seen[field.Path] {
			return fmt.Errorf("duplicate field path %q", field.Path)
		}
		seen[field.Path] = true
		if field.Environment != "" && !validEnvName(field.Environment) {
			return fmt.Errorf("field %q has invalid environment variable name %q", field.Path, field.Environment)
		}
		if field.Environment != "" {
			if seenEnv[field.Environment] {
				return fmt.Errorf("duplicate environment variable mapping %q", field.Environment)
			}
			seenEnv[field.Environment] = true
		}
		yamlPath := field.YAML
		if yamlPath == "" {
			yamlPath = field.Path
		}
		if !validPath(yamlPath) {
			return fmt.Errorf("field %q has invalid YAML path %q", field.Path, yamlPath)
		}
		if seenYAML[yamlPath] {
			return fmt.Errorf("duplicate YAML mapping %q", yamlPath)
		}
		seenYAML[yamlPath] = true
		if field.Required {
			value, ok := getPath(d.Values, field.Path)
			if !ok || value == nil || value == "" {
				return fmt.Errorf("required field %q is missing", field.Path)
			}
		}
		if value, ok := getPath(d.Values, field.Path); ok {
			if err := validateValue(field, value); err != nil {
				return err
			}
		}
	}
	return nil
}

func ApplyDefaults(d Draft) Draft {
	if d.Values == nil {
		d.Values = make(map[string]any)
	}
	for _, field := range d.Schema {
		if field.Default == nil {
			continue
		}
		if _, exists := getPath(d.Values, field.Path); !exists {
			setPath(d.Values, field.Path, field.Default)
		}
	}
	return d
}

func RenderEnvironment(schema []Field, values map[string]any) (string, error) {
	var out strings.Builder
	for _, field := range schema {
		if field.Environment == "" {
			continue
		}
		value, ok := getPath(values, field.Path)
		if !ok || value == nil {
			continue
		}
		encoded, err := scalarString(value)
		if field.Type == "json" {
			data, marshalErr := json.Marshal(value)
			err = marshalErr
			encoded = string(data)
		}
		if err != nil {
			return "", fmt.Errorf("render %s: %w", field.Path, err)
		}
		out.WriteString(field.Environment)
		out.WriteByte('=')
		out.WriteString(quoteEnv(encoded))
		out.WriteByte('\n')
	}
	return out.String(), nil
}

func RenderYAML(schema []Field, values map[string]any) ([]byte, error) {
	root := make(map[string]any)
	for _, field := range schema {
		path := field.YAML
		if path == "" {
			path = field.Path
		}
		if !validPath(path) {
			return nil, fmt.Errorf("field %q has invalid YAML path %q", field.Path, path)
		}
		value, ok := getPath(values, field.Path)
		if !ok {
			continue
		}
		setPath(root, path, value)
	}
	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(root); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Line 是一行配置文件在编辑器里的投影。
//
// Kind 只有两种：branch（`server:` 这样的父节点）与 field（`port: 8080`）。
// 不生成注释行与空行，这样 N 就是编辑器里看到的行号，可以直接引用。
type Line struct {
	N     int    `json:"n"`
	Kind  string `json:"kind"`
	Path  string `json:"path,omitempty"`
	Depth int    `json:"depth,omitempty"`
	Text  string `json:"text"`
}

// RenderLines 按 schema 顺序把配置摊平成行数组，供编辑器渲染行号与层级。
//
// 与 RenderYAML 的区别：RenderYAML 走 yaml.v3 编码 map，键是字典序；这里按 schema
// 顺序出行，读者看到的顺序和字段定义一致。两者是同一份数据的两套顺序，键值集合由
// TestRenderLinesMatchesRenderers 保证一致。
//
// 与 RenderYAML / RenderEnvironment 的另一处差别：那两者会跳过没有取值的字段，
// 编辑器则保留它们（值渲染为空），否则用户没有办法把缺失的值填进去。
func RenderLines(format string, schema []Field, values map[string]any) ([]Line, error) {
	switch format {
	case "yaml":
		return renderYAMLLines(schema, values)
	case "env":
		return renderEnvLines(schema, values)
	default:
		return nil, fmt.Errorf("format must be env or yaml")
	}
}

// ValueText 把字段取值渲染成配置文件里的文本形式，与 RenderLines 的 text 一致。
func ValueText(field Field, value any) string {
	if value == nil {
		return ""
	}
	if field.Type == "json" {
		data, err := json.Marshal(value)
		if err != nil {
			return ""
		}
		return string(data)
	}
	if field.Type == "boolean" {
		if typed, ok := value.(bool); ok {
			return strconv.FormatBool(typed)
		}
	}
	if text, err := scalarString(value); err == nil {
		return text
	}
	return fmt.Sprint(value)
}

type yamlNode struct {
	name  string
	kids  []*yamlNode
	index map[string]*yamlNode
	field *Field
}

func renderYAMLLines(schema []Field, values map[string]any) ([]Line, error) {
	root := &yamlNode{index: map[string]*yamlNode{}}
	for i := range schema {
		field := &schema[i]
		path := field.YAML
		if path == "" {
			path = field.Path
		}
		if !validPath(path) {
			return nil, fmt.Errorf("field %q has invalid YAML path %q", field.Path, path)
		}
		node := root
		for _, segment := range strings.Split(path, ".") {
			kid := node.index[segment]
			if kid == nil {
				kid = &yamlNode{name: segment, index: map[string]*yamlNode{}}
				node.index[segment] = kid
				node.kids = append(node.kids, kid)
			}
			node = kid
		}
		if node.field != nil {
			return nil, fmt.Errorf("duplicate YAML path %q", path)
		}
		node.field = field
	}

	// 一个字段的 YAML 路径同时又是别的字段的父节点（如 `database` 与
	// `database.pool.size`）在 YAML 里无法表达，早点报出来而不是悄悄少一行。
	for i := range schema {
		path := schema[i].YAML
		if path == "" {
			path = schema[i].Path
		}
		node := root
		for _, segment := range strings.Split(path, ".") {
			node = node.index[segment]
		}
		if len(node.kids) > 0 {
			return nil, fmt.Errorf("field %q collides with a nested YAML path", schema[i].Path)
		}
	}

	lines := make([]Line, 0, len(schema)*2)
	var walk func(node *yamlNode, depth int, prefix string)
	walk = func(node *yamlNode, depth int, prefix string) {
		for _, kid := range node.kids {
			path := kid.name
			if prefix != "" {
				path = prefix + "." + kid.name
			}
			indent := strings.Repeat("  ", depth)
			if len(kid.kids) > 0 {
				lines = append(lines, Line{
					N: len(lines) + 1, Kind: "branch", Path: path, Depth: depth,
					Text: indent + kid.name + ":",
				})
				walk(kid, depth+1, path)
				continue
			}
			text := indent + kid.name + ":"
			if kid.field != nil {
				if value, ok := getPath(values, kid.field.Path); ok {
					if scalar := yamlScalarText(*kid.field, value); scalar != "" {
						text += " " + scalar
					}
				}
			}
			lines = append(lines, Line{
				N: len(lines) + 1, Kind: "field", Path: path, Depth: depth, Text: text,
			})
		}
	}
	walk(root, 0, "")
	return lines, nil
}

// yamlScalarText 借用 yaml.v3 的标量编码，保证 `port: 8080` 与真实文件一致。
func yamlScalarText(field Field, value any) string {
	if value == nil {
		return ""
	}
	if field.Type == "json" {
		// 编辑器里 JSON 占一行，用 flow 风格；真实文件里是 block 风格，
		// 两者语义相同，黄金测试按结构比对而不是按字节。
		data, err := json.Marshal(value)
		if err != nil {
			return ""
		}
		return string(data)
	}
	encoded, err := yaml.Marshal(map[string]any{"v": value})
	if err != nil {
		return ""
	}
	text := strings.TrimSuffix(strings.TrimPrefix(string(encoded), "v: "), "\n")
	if strings.Contains(text, "\n") {
		// 多行标量在文件里会展开成 `|` 块，编辑器里压成一行，用 JSON 字符串转义。
		if plain, ok := value.(string); ok {
			quoted, err := json.Marshal(plain)
			if err == nil {
				return string(quoted)
			}
		}
		return strings.ReplaceAll(text, "\n", " ")
	}
	return text
}

func renderEnvLines(schema []Field, values map[string]any) ([]Line, error) {
	lines := make([]Line, 0, len(schema))
	for _, field := range schema {
		if field.Environment == "" {
			continue
		}
		value, _ := getPath(values, field.Path)
		encoded := ValueText(field, value)
		lines = append(lines, Line{
			N: len(lines) + 1, Kind: "field", Path: field.Path,
			Text: field.Environment + "=" + quoteEnv(encoded),
		})
	}
	return lines, nil
}

func CloneValues(values map[string]any) map[string]any {
	if values == nil {
		return map[string]any{}
	}
	data, _ := json.Marshal(values)
	var clone map[string]any
	_ = json.Unmarshal(data, &clone)
	if clone == nil {
		return map[string]any{}
	}
	return clone
}

func getPath(values map[string]any, path string) (any, bool) {
	var current any = values
	for _, segment := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[segment]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func setPath(values map[string]any, path string, value any) {
	parts := strings.Split(path, ".")
	current := values
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			next = make(map[string]any)
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = value
}

func validPath(path string) bool {
	if path == "" {
		return false
	}
	for _, part := range strings.Split(path, ".") {
		if !identifierPattern.MatchString(part) {
			return false
		}
	}
	return true
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		valid := r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9'
		if !valid {
			return false
		}
	}
	return true
}

func validateValue(field Field, value any) error {
	valid := false
	switch field.Type {
	case "string", "secret":
		_, valid = value.(string)
	case "integer":
		switch number := value.(type) {
		case float64:
			valid = number == float64(int64(number))
		case int, int32, int64:
			valid = true
		case json.Number:
			_, err := number.Int64()
			valid = err == nil
		}
	case "number":
		switch number := value.(type) {
		case float64, int, int32, int64:
			valid = true
		case json.Number:
			_, err := number.Float64()
			valid = err == nil
		}
	case "boolean":
		_, valid = value.(bool)
	case "enum":
		if text, ok := value.(string); ok {
			for _, option := range field.Options {
				if text == option {
					valid = true
					break
				}
			}
		}
	case "json":
		_, err := json.Marshal(value)
		valid = err == nil
	}
	if !valid {
		return fmt.Errorf("field %q has invalid value for type %s", field.Path, field.Type)
	}
	return nil
}

func scalarString(value any) (string, error) {
	switch typed := value.(type) {
	case string:
		return typed, nil
	case bool:
		return strconv.FormatBool(typed), nil
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64), nil
	case int:
		return strconv.Itoa(typed), nil
	case int64:
		return strconv.FormatInt(typed, 10), nil
	case json.Number:
		return typed.String(), nil
	case []any, map[string]any:
		encoded, err := json.Marshal(typed)
		return string(encoded), err
	default:
		return "", fmt.Errorf("expected scalar value, got %T", value)
	}
}

func quoteEnv(value string) string {
	if value == "" {
		return `""`
	}
	if strings.ContainsAny(value, " \t\n\r#\"'\\") || strings.HasPrefix(value, "=") {
		return strconv.Quote(value)
	}
	return value
}
