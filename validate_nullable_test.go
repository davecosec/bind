package validate_test

import (
	"testing"

	validate "github.com/davecosec/bind"

	"github.com/stretchr/testify/assert"
)

// TestNullableAcrossRuleFamilies checks that `nullable` composes with every
// rule family without producing a hard validation error, and that a present
// value is still validated normally when there is a value to validate.
func TestNullableAcrossRuleFamilies(t *testing.T) {
	tests := []struct {
		name      string
		values    map[string]string
		rules     []string
		wantError bool
	}{
		// nullable on its own
		{"nullable absent", map[string]string{}, []string{"nullable"}, false},
		{"nullable empty", map[string]string{"field": ""}, []string{"nullable"}, false},
		{"nullable present", map[string]string{"field": "anything"}, []string{"nullable"}, false},

		// string rules
		{"nullable is_string absent", map[string]string{}, []string{"nullable", "is_string"}, false},
		{"nullable is_string empty", map[string]string{"field": ""}, []string{"nullable", "is_string"}, false},
		{"nullable is_string present", map[string]string{"field": "ok"}, []string{"nullable", "is_string"}, false},
		{"nullable min present short", map[string]string{"field": "ab"}, []string{"nullable", "min:3"}, true},
		{"nullable min present ok", map[string]string{"field": "abc"}, []string{"nullable", "min:3"}, false},
		{"nullable max present long", map[string]string{"field": "abcd"}, []string{"nullable", "max:3"}, true},

		// integer / float / numeric rules
		{"nullable is_int absent", map[string]string{}, []string{"nullable", "is_int"}, false},
		{"nullable is_int present", map[string]string{"field": "42"}, []string{"nullable", "is_int"}, false},
		{"nullable is_int invalid", map[string]string{"field": "x"}, []string{"nullable", "is_int"}, true},
		{"nullable is_int min fails", map[string]string{"field": "5"}, []string{"nullable", "is_int", "min:10"}, true},
		{"nullable is_int min passes", map[string]string{"field": "15"}, []string{"nullable", "is_int", "min:10"}, false},
		{"nullable is_int max fails", map[string]string{"field": "15"}, []string{"nullable", "is_int", "max:10"}, true},
		{"nullable is_float present", map[string]string{"field": "1.5"}, []string{"nullable", "is_float"}, false},
		{"nullable is_float invalid", map[string]string{"field": "x"}, []string{"nullable", "is_float"}, true},
		{"nullable is_numeric present", map[string]string{"field": "42"}, []string{"nullable", "is_numeric"}, false},
		{"nullable is_numeric invalid", map[string]string{"field": "x"}, []string{"nullable", "is_numeric"}, true},

		// bool rules
		{"nullable is_bool absent", map[string]string{}, []string{"nullable", "is_bool"}, false},
		{"nullable is_bool present", map[string]string{"field": "true"}, []string{"nullable", "is_bool"}, false},
		{"nullable is_bool invalid", map[string]string{"field": "maybe"}, []string{"nullable", "is_bool"}, true},

		// time rules
		{"nullable is_time absent", map[string]string{}, []string{"nullable", "is_time", "time_format:2006-01-02"}, false},
		{"nullable is_time present", map[string]string{"field": "2026-12-05"}, []string{"nullable", "is_time", "time_format:2006-01-02"}, false},
		{"nullable is_time invalid", map[string]string{"field": "not-a-date"}, []string{"nullable", "is_time", "time_format:2006-01-02"}, true},

		// object rules
		{"nullable is_object absent", map[string]string{}, []string{"nullable", "is_object"}, false},
		{"nullable is_object present", map[string]string{"field.a": "b"}, []string{"nullable", "is_object"}, false},
		{"nullable has_keys present satisfies", map[string]string{"field.a": "b"}, []string{"nullable", "is_object", "has_keys:a"}, false},
		{"nullable has_keys present missing", map[string]string{"field.a": "b"}, []string{"nullable", "is_object", "has_keys:a,b"}, true},

		// array rules
		{"nullable is_array absent", map[string]string{}, []string{"nullable", "is_array"}, false},
		{"nullable is_array present", map[string]string{"field.0": "a", "field.1": "b"}, []string{"nullable", "is_array"}, false},
		{"nullable is_array bad index", map[string]string{"field.foo": "a"}, []string{"nullable", "is_array"}, true},
		{"nullable is_array min fails", map[string]string{"field.0": "a"}, []string{"nullable", "is_array", "min:2"}, true},
		{"nullable is_array max fails", map[string]string{"field.0": "a", "field.1": "b", "field.2": "c"}, []string{"nullable", "is_array", "max:2"}, true},

		// other string-shape rules
		{"nullable is_one_of absent", map[string]string{}, []string{"nullable", "is_one_of:a,b"}, false},
		{"nullable is_one_of present", map[string]string{"field": "a"}, []string{"nullable", "is_one_of:a,b"}, false},
		{"nullable is_one_of invalid", map[string]string{"field": "c"}, []string{"nullable", "is_one_of:a,b"}, true},
		{"nullable regex absent", map[string]string{}, []string{"nullable", "regex:^a+$"}, false},
		{"nullable regex present", map[string]string{"field": "aa"}, []string{"nullable", "regex:^a+$"}, false},
		{"nullable regex invalid", map[string]string{"field": "bb"}, []string{"nullable", "regex:^a+$"}, true},
		{"nullable starts_with invalid", map[string]string{"field": "abc"}, []string{"nullable", "starts_with:PRD-"}, true},
		{"nullable is_password weak", map[string]string{"field": "abc"}, []string{"nullable", "is_password:8"}, true},
		{"nullable is_password strong", map[string]string{"field": "Abcdef1!"}, []string{"nullable", "is_password:8"}, false},
		{"nullable is_alpha_numeric_dash invalid", map[string]string{"field": "a_b"}, []string{"nullable", "is_alpha_numeric_dash"}, true},
		{"nullable is_alpha_numeric_dash valid", map[string]string{"field": "a-b"}, []string{"nullable", "is_alpha_numeric_dash"}, false},

		// required interplay: nullable relaxes absence, but a present value passes
		{"nullable required absent", map[string]string{}, []string{"nullable", "required"}, false},
		{"nullable required empty", map[string]string{"field": ""}, []string{"nullable", "required"}, false},
		{"nullable required present", map[string]string{"field": "x"}, []string{"nullable", "required"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := validate.Validate(tt.values, validate.R("field", tt.rules))
			assert.NoError(t, err, "nullable must never return a hard validation error")
			assert.Equal(t, tt.wantError, bool(v.ValidationMessages.HasErrors()))
		})
	}
}

// TestNullableArrayOfObjects covers nullable arrays whose entries are validated
// by wildcard child rules.
func TestNullableArrayOfObjects(t *testing.T) {
	fields := []validate.Field{
		validate.R("cost", []string{"is_array", "nullable"}),
		validate.R("cost.*.title", []string{"required"}),
		validate.R("cost.*.amount", []string{"required", "is_int", "min:0"}),
	}

	t.Run("present and valid", func(t *testing.T) {
		v, err := validate.Validate(map[string]string{
			"cost.0.title":  "Fee",
			"cost.0.amount": "100",
		}, fields...)
		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()))
	})

	t.Run("absent", func(t *testing.T) {
		v, err := validate.Validate(map[string]string{}, fields...)
		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()))
	})

	t.Run("invalid amount", func(t *testing.T) {
		v, err := validate.Validate(map[string]string{
			"cost.0.title":  "Fee",
			"cost.0.amount": "abc",
		}, fields...)
		assert.NoError(t, err)
		assert.True(t, bool(v.ValidationMessages.HasErrors()))
	})

	t.Run("empty required title", func(t *testing.T) {
		v, err := validate.Validate(map[string]string{
			"cost.0.title":  "",
			"cost.0.amount": "100",
		}, fields...)
		assert.NoError(t, err)
		assert.True(t, bool(v.ValidationMessages.HasErrors()))
	})
}

// TestNullableBraceExpansion covers nullable rules applied through brace sets.
func TestNullableBraceExpansion(t *testing.T) {
	field := validate.R("notify.{email,sms}", []string{"nullable", "is_bool"})

	t.Run("absent", func(t *testing.T) {
		v, err := validate.Validate(map[string]string{}, field)
		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()))
	})

	t.Run("present valid", func(t *testing.T) {
		v, err := validate.Validate(map[string]string{"notify.email": "true"}, field)
		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()))
	})

	t.Run("present invalid", func(t *testing.T) {
		v, err := validate.Validate(map[string]string{"notify.email": "maybe"}, field)
		assert.NoError(t, err)
		assert.True(t, bool(v.ValidationMessages.HasErrors()))
	})
}

// TestNullableValidatedFields ensures nullable fields are absent from the
// validated output when missing and coerced when present.
func TestNullableValidatedFields(t *testing.T) {
	t.Run("absent is not validated", func(t *testing.T) {
		v, err := validate.Validate(map[string]string{}, validate.R("age", []string{"nullable", "is_int"}))
		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()))
		assert.Empty(t, v.ValidatedFields)
	})

	t.Run("present is coerced", func(t *testing.T) {
		v, err := validate.Validate(map[string]string{"age": "42"}, validate.R("age", []string{"nullable", "is_int"}))
		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()))
		assert.Equal(t, int64(42), v.ValidatedFields["age"])
	})
}
