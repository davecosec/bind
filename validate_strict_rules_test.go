package validate_test

import (
	"testing"

	validate "github.com/davecosec/bind"

	"github.com/stretchr/testify/assert"
)

func TestKnownRuleOnWrongTypePanicsWithDefinedType(t *testing.T) {
	tests := []struct {
		name      string
		values    map[string]string
		field     validate.Field
		wantPanic string
	}{
		{
			name:   "object with min",
			values: map[string]string{"field.a": "b"},
			field:  validate.R("field", []string{"is_object", "min:2"}),
			wantPanic: `validate: rule "min" is known, but it is defined for ` +
				`string/number/array fields, not for object field "field"`,
		},
		{
			name:   "bool with is_string",
			values: map[string]string{"field": "true"},
			field:  validate.R("field", []string{"is_bool", "is_string"}),
			wantPanic: `validate: rule "is_string" is known, but it is defined for ` +
				`string fields, not for bool field "field"`,
		},
		{
			name:   "array with is_object",
			values: map[string]string{"field.0": "x"},
			field:  validate.R("field", []string{"is_array", "is_object"}),
			wantPanic: `validate: rule "is_object" is known, but it is defined for ` +
				`object fields, not for array field "field"`,
		},
		{
			name:   "has_keys without is_object",
			values: map[string]string{"field.a": "b"},
			field:  validate.R("field", []string{"has_keys:a"}),
			wantPanic: `validate: rule "has_keys" is known, but it is defined for ` +
				`object fields, not for string field "field"`,
		},
		{
			name:   "time_format without is_time",
			values: map[string]string{"field": "2026-12-05"},
			field:  validate.R("field", []string{"time_format:2006-01-02"}),
			wantPanic: `validate: rule "time_format" is known, but it is defined for ` +
				`time fields, not for string field "field"`,
		},
		{
			name:   "number with regex",
			values: map[string]string{"field": "12"},
			field:  validate.R("field", []string{"is_int", "regex:^[0-9]+$"}),
			wantPanic: `validate: rule "regex" is known, but it is defined for ` +
				`string fields, not for number field "field"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.PanicsWithValue(t, tt.wantPanic, func() {
				_, _ = validate.Validate(tt.values, tt.field)
			})
		})
	}
}

func TestUnknownRulePanics(t *testing.T) {
	t.Run("unknown rule via R", func(t *testing.T) {
		assert.Panics(t, func() {
			_ = validate.R("field", []string{"not_a_rule"})
		})
	})

	t.Run("unknown rule reaching a validator", func(t *testing.T) {
		field := validate.Field{
			Name:  "field",
			Rules: validate.FieldValidationRules{"not_a_rule": true},
		}
		values := map[string]string{"field": "x"}

		assert.PanicsWithValue(
			t,
			`validate: rule "not_a_rule" is unknown; it cannot be used on field "field"`,
			func() { _, _ = validate.Validate(values, field) },
		)
	})
}

func TestLifecycleRulesAreAllowedOnEveryType(t *testing.T) {
	tests := []struct {
		name   string
		values map[string]string
		field  validate.Field
	}{
		{
			name:   "string",
			values: map[string]string{"field": "x"},
			field:  validate.R("field", []string{"required", "nullable", "is_string"}),
		},
		{
			name:   "number",
			values: map[string]string{"field": "2"},
			field:  validate.R("field", []string{"required", "nullable", "is_int", "min:1"}),
		},
		{
			name:   "bool",
			values: map[string]string{"field": "true"},
			field:  validate.R("field", []string{"required", "nullable", "is_bool"}),
		},
		{
			name:   "time",
			values: map[string]string{"field": "2026-12-05"},
			field:  validate.R("field", []string{"required", "nullable", "is_time", "time_format:2006-01-02"}),
		},
		{
			name:   "array",
			values: map[string]string{"field.0": "x"},
			field:  validate.R("field", []string{"required", "nullable", "is_array", "min:1"}),
		},
		{
			name:   "object with required_if",
			values: map[string]string{"field.a": "b", "other": "go"},
			field:  validate.R("field", []string{"required", "nullable", "required_if:other,go", "is_object", "has_keys:a"}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.NotPanics(t, func() {
				_, _ = validate.Validate(tt.values, tt.field)
			})
		})
	}
}

func TestEmailRule(t *testing.T) {
	t.Run("valid email passes", func(t *testing.T) {
		v, err := validate.Validate(
			map[string]string{"email": "dave@example.com"},
			validate.R("email", []string{"email"}),
		)
		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()))
	})

	t.Run("invalid email fails", func(t *testing.T) {
		v, err := validate.Validate(
			map[string]string{"email": "not-an-email"},
			validate.R("email", []string{"email"}),
		)
		assert.NoError(t, err)
		assert.True(t, bool(v.ValidationMessages.HasErrors()))
	})

	t.Run("nullable email absent passes", func(t *testing.T) {
		v, err := validate.Validate(
			map[string]string{},
			validate.R("email", []string{"nullable", "email"}),
		)
		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()))
	})
}
