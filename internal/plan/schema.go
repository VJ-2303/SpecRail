package plan

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"

	"github.com/google/jsonschema-go/jsonschema"
)

const (
	schemaDraft202012 = "https://json-schema.org/draft/2020-12/schema"
	schemaID          = "https://rail.local/schemas/plan.v1.json"
)

func intPtr(v int) *int { return &v }
func anyPtr(v any) *any { return &v }

// Schema builds the canonical Draft 2020-12 JSON Schema for plan.json directly
// from the Go Plan struct via google/jsonschema-go, tightened with strict
// constraints matching Validate.
func Schema() (*jsonschema.Schema, error) {
	s, err := jsonschema.For[Plan](nil)
	if err != nil {
		return nil, fmt.Errorf("infer plan schema: %w", err)
	}

	s.Schema = schemaDraft202012
	s.ID = schemaID
	s.Title = "rail plan.json v1"
	s.Description = "Strict coarse-grained execution contract for rail."

	tightenSchema(s)

	if sv := s.Properties["schema_version"]; sv != nil {
		sv.Const = anyPtr(SchemaVersion)
		sv.Description = "Must be 1."
	}
	if req := s.Properties["request_id"]; req != nil {
		req.MinLength = intPtr(1)
		req.MaxLength = intPtr(128)
		req.Pattern = `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`
	}
	if bc := s.Properties["base_commit"]; bc != nil {
		bc.Pattern = `^[0-9a-f]{40}$`
		bc.Description = "Full 40-character lowercase Git commit SHA."
	}
	if g := s.Properties["goal"]; g != nil {
		g.MinLength = intPtr(1)
	}
	if ctxSchema := s.Properties["context"]; ctxSchema != nil && ctxSchema.Items != nil {
		if st := ctxSchema.Items.Properties["statement"]; st != nil {
			st.MinLength = intPtr(1)
		}
		if src := ctxSchema.Items.Properties["source"]; src != nil {
			src.MinLength = intPtr(1)
		}
	}

	steps := s.Properties["steps"]
	if steps != nil {
		steps.MinItems = intPtr(1)
		if step := steps.Items; step != nil {
			if id := step.Properties["id"]; id != nil {
				id.MinLength = intPtr(1)
				id.MaxLength = intPtr(64)
				id.Pattern = `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`
			}
			if obj := step.Properties["objective"]; obj != nil {
				obj.MinLength = intPtr(1)
			}
			if wg := step.Properties["writable_globs"]; wg != nil {
				wg.MinItems = intPtr(1)
				wg.UniqueItems = true
				if wg.Items != nil {
					wg.Items.MinLength = intPtr(1)
				}
			}
			if pg := step.Properties["protected_globs"]; pg != nil && pg.Items != nil {
				pg.UniqueItems = true
				pg.Items.MinLength = intPtr(1)
			}
			if ifaces := step.Properties["interfaces"]; ifaces != nil && ifaces.Items != nil {
				ifaces.Items.MinLength = intPtr(1)
			}
			if invs := step.Properties["invariants"]; invs != nil && invs.Items != nil {
				invs.Items.MinLength = intPtr(1)
			}
			if vc := step.Properties["verify_cmd"]; vc != nil {
				vc.MinItems = intPtr(1)
				if vc.Items != nil {
					vc.Items.MinLength = intPtr(1)
				}
			}
			if rc := step.Properties["regression_cmd"]; rc != nil {
				rc.MinItems = intPtr(1)
				if rc.Items != nil {
					rc.Items.MinLength = intPtr(1)
				}
			}
			if env := step.Properties["env"]; env != nil {
				env.PropertyNames = &jsonschema.Schema{
					Pattern: `^[A-Za-z_][A-Za-z0-9_]*$`,
				}
				env.AdditionalProperties = &jsonschema.Schema{Type: "string"}
			}
			if oracles := step.Properties["oracle_tests"]; oracles != nil && oracles.Items != nil {
				if p := oracles.Items.Properties["path"]; p != nil {
					p.MinLength = intPtr(1)
				}
				if c := oracles.Items.Properties["content"]; c != nil {
					c.MinLength = intPtr(1)
				}
			}
		}
	}

	return s, nil
}

// tightenSchema strips unintended "null" types added by google/jsonschema-go for
// slices/maps and enforces closed objects across all nested schemas.
func tightenSchema(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	if len(s.Types) == 2 {
		nonNull := ""
		hasNull := false
		for _, t := range s.Types {
			if t == "null" {
				hasNull = true
			} else {
				nonNull = t
			}
		}
		if hasNull && nonNull != "" {
			s.Types = nil
			s.Type = nonNull
		}
	}
	if s.Type == "object" && len(s.Properties) > 0 {
		s.AdditionalProperties = &jsonschema.Schema{Not: &jsonschema.Schema{}}
	}
	for _, prop := range s.Properties {
		tightenSchema(prop)
	}
	tightenSchema(s.Items)
	tightenSchema(s.AdditionalProperties)
}

// SchemaJSON returns the canonical indented JSON Schema bytes for `rail schema`,
// normalizing {"not":{}} additionalProperties markers to standard boolean false.
func SchemaJSON() ([]byte, error) {
	s, err := Schema()
	if err != nil {
		return nil, err
	}
	raw, err := jsonv2.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("marshal plan schema: %w", err)
	}

	var tree any
	if err := jsonv2.Unmarshal(raw, &tree); err != nil {
		return nil, fmt.Errorf("decode plan schema tree: %w", err)
	}
	rewriteFalseAdditionalProperties(tree)

	out, err := jsonv2.Marshal(tree, jsontext.Multiline(true), jsontext.WithIndent("  "), jsonv2.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("format plan schema: %w", err)
	}
	return append(out, '\n'), nil
}

func rewriteFalseAdditionalProperties(node any) {
	switch v := node.(type) {
	case map[string]any:
		if ap, ok := v["additionalProperties"].(map[string]any); ok && len(ap) == 1 {
			if notMap, ok := ap["not"].(map[string]any); ok && len(notMap) == 0 {
				v["additionalProperties"] = false
			}
		}
		for _, child := range v {
			rewriteFalseAdditionalProperties(child)
		}
	case []any:
		for _, child := range v {
			rewriteFalseAdditionalProperties(child)
		}
	}
}
