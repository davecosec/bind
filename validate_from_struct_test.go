package validate_test

import (
	"github.com/davecosec/bind"
	"github.com/davecosec/bind/rules"
	"testing"

	"github.com/stretchr/testify/assert"
)

// These tests assert that validate.F(key, rules...) produces the exact same
// validate.Field value that validate.R(key, []string{...}) produces for the
// equivalent string form. F() is the typed/compile-time-safe variant; R() is
// the string-based one. Every rule kind has at least one test here so that any
// future rule added to one constructor and not the other will fail loudly.

func TestO_Required(t *testing.T) {
	returned := validate.F("username", rules.Required())

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Required: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("username", []string{"required"}), returned)
}

func TestO_Nullable(t *testing.T) {
	returned := validate.F("username", rules.Nullable())

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Nullable: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("username", []string{"nullable"}), returned)
}

func TestO_Email(t *testing.T) {
	returned := validate.F("email", rules.Email())

	expected := validate.Field{
		Name: "email",
		Rules: validate.FieldValidationRules{
			validate.Email: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("email", []string{"email"}), returned)
}

func TestO_MinInt(t *testing.T) {
	returned := validate.F("stock_quantity", rules.Min(0))

	expected := validate.Field{
		Name: "stock_quantity",
		Rules: validate.FieldValidationRules{
			validate.Min: 0,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("stock_quantity", []string{"min:0"}), returned)
}

func TestO_MinFloat(t *testing.T) {
	returned := validate.F("amount", rules.Min(3.5))

	expected := validate.Field{
		Name: "amount",
		Rules: validate.FieldValidationRules{
			validate.Min: 3.5,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("amount", []string{"min:3.5"}), returned)
}

func TestO_MaxInt(t *testing.T) {
	returned := validate.F("stock_quantity", rules.Max(100000))

	expected := validate.Field{
		Name: "stock_quantity",
		Rules: validate.FieldValidationRules{
			validate.Max: 100000,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("stock_quantity", []string{"max:100000"}), returned)
}

func TestO_MaxFloat(t *testing.T) {
	returned := validate.F("amount", rules.Max(99.99))

	expected := validate.Field{
		Name: "amount",
		Rules: validate.FieldValidationRules{
			validate.Max: 99.99,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("amount", []string{"max:99.99"}), returned)
}

func TestO_IsString(t *testing.T) {
	returned := validate.F("username", rules.IsString())

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.IsString: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("username", []string{"is_string"}), returned)
}

func TestO_IsArray(t *testing.T) {
	returned := validate.F("items", rules.IsArray())

	expected := validate.Field{
		Name: "items",
		Rules: validate.FieldValidationRules{
			validate.IsArray: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("items", []string{"is_array"}), returned)
}

func TestO_IsObject(t *testing.T) {
	returned := validate.F("payload", rules.IsObject())

	expected := validate.Field{
		Name: "payload",
		Rules: validate.FieldValidationRules{
			validate.IsObject: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("payload", []string{"is_object"}), returned)
}

func TestO_HasKeys(t *testing.T) {
	returned := validate.F("payload", rules.HasKeys("one", "two", "three"))

	expected := validate.Field{
		Name: "payload",
		Rules: validate.FieldValidationRules{
			validate.HasKeys: []string{"one", "two", "three"},
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("payload", []string{"has_keys:one,two,three"}), returned)
}

func TestO_HasKeysSingle(t *testing.T) {
	returned := validate.F("payload", rules.HasKeys("one"))

	expected := validate.Field{
		Name: "payload",
		Rules: validate.FieldValidationRules{
			validate.HasKeys: []string{"one"},
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("payload", []string{"has_keys:one"}), returned)
}

func TestO_IsNumeric(t *testing.T) {
	returned := validate.F("score", rules.IsNumeric())

	expected := validate.Field{
		Name: "score",
		Rules: validate.FieldValidationRules{
			validate.IsNumeric: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("score", []string{"is_numeric"}), returned)
}

func TestO_IsFloat(t *testing.T) {
	returned := validate.F("score", rules.IsFloat())

	expected := validate.Field{
		Name: "score",
		Rules: validate.FieldValidationRules{
			validate.IsFloat: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("score", []string{"is_float"}), returned)
}

func TestO_IsInt(t *testing.T) {
	returned := validate.F("stock_quantity", rules.IsInt())

	expected := validate.Field{
		Name: "stock_quantity",
		Rules: validate.FieldValidationRules{
			validate.IsInt: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("stock_quantity", []string{"is_int"}), returned)
}

func TestO_IsAlphaNumeric(t *testing.T) {
	returned := validate.F("slug", rules.IsAlphaNumeric())

	expected := validate.Field{
		Name: "slug",
		Rules: validate.FieldValidationRules{
			validate.IsAlphaNumeric: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("slug", []string{"is_alpha_numeric"}), returned)
}

func TestO_IsAlphaNumericDash(t *testing.T) {
	returned := validate.F("slug", rules.IsAlphaNumericDash())

	expected := validate.Field{
		Name: "slug",
		Rules: validate.FieldValidationRules{
			validate.IsAlphaNumericDash: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("slug", []string{"is_alpha_numeric_dash"}), returned)
}

func TestO_Regex(t *testing.T) {
	returned := validate.F("username", rules.Regex("$^:5(.)"))

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Regex: "$^:5(.)",
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("username", []string{"regex:$^:5(.)"}), returned)
}

func TestO_IsOneOfMultiple(t *testing.T) {
	returned := validate.F("status", rules.IsOneOf("active", "inactive", "pending"))

	expected := validate.Field{
		Name: "status",
		Rules: validate.FieldValidationRules{
			validate.IsOneOf: []string{"active", "inactive", "pending"},
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("status", []string{"is_one_of:active,inactive,pending"}), returned)
}

func TestO_IsBool(t *testing.T) {
	returned := validate.F("enabled", rules.IsBool())

	expected := validate.Field{
		Name: "enabled",
		Rules: validate.FieldValidationRules{
			validate.IsBool: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("enabled", []string{"is_bool"}), returned)
}

func TestO_IsPassword(t *testing.T) {
	returned := validate.F("password", rules.IsPassword(8))

	expected := validate.Field{
		Name: "password",
		Rules: validate.FieldValidationRules{
			validate.IsPassword: 8,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("password", []string{"is_password:8"}), returned)
}

func TestO_IsTime(t *testing.T) {
	returned := validate.F("created_at", rules.IsTime())

	expected := validate.Field{
		Name: "created_at",
		Rules: validate.FieldValidationRules{
			validate.IsTime: true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("created_at", []string{"is_time"}), returned)
}

func TestO_TimeFormat(t *testing.T) {
	returned := validate.F("created_at", rules.TimeFormat("2006-01-02"))

	expected := validate.Field{
		Name: "created_at",
		Rules: validate.FieldValidationRules{
			validate.TimeFormat: "2006-01-02",
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("created_at", []string{"time_format:2006-01-02"}), returned)
}

// Combined rule tests — typical real-world usage where several rules are
// stacked on a single field.

func TestO_RequiredWithMinAndMax(t *testing.T) {
	returned := validate.F("username",
		rules.Required(),
		rules.IsString(),
		rules.Min(3),
		rules.Max(20),
	)

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Required: true,
			validate.IsString: true,
			validate.Min:      3,
			validate.Max:      20,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("username", []string{"required", "is_string", "min:3", "max:20"}), returned)
}

func TestO_TimeWithFormat(t *testing.T) {
	returned := validate.F("created_at",
		rules.IsTime(),
		rules.TimeFormat("2006-01-02"),
	)

	expected := validate.Field{
		Name: "created_at",
		Rules: validate.FieldValidationRules{
			validate.IsTime:     true,
			validate.TimeFormat: "2006-01-02",
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("created_at", []string{"is_time", "time_format:2006-01-02"}), returned)
}

func TestO_NullableEmail(t *testing.T) {
	returned := validate.F("email",
		rules.Nullable(),
		rules.Email(),
	)

	expected := validate.Field{
		Name: "email",
		Rules: validate.FieldValidationRules{
			validate.Nullable: true,
			validate.Email:    true,
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("email", []string{"nullable", "email"}), returned)
}

func TestO_NoRulesProducesEmptyRules(t *testing.T) {
	returned := validate.F("username")

	expected := validate.Field{
		Name:  "username",
		Rules: validate.FieldValidationRules{},
	}

	assert.EqualValues(t, expected, returned)
}

// Custom message tests — a rule may carry a custom error message via
// .WithMessage(...). The message is field-level (Field.CustomMessage), exactly
// as the string form produces it from the "rule|`message`" backtick syntax.
// Each test asserts the typed O() form matches both the expected Field and the
// equivalent R() string form.

func TestO_MinWithCustomMessage(t *testing.T) {
	returned := validate.F("username", rules.Min(3).WithMessage("too short bud"))

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Min: 3,
		},
		CustomMessage: "too short bud",
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("username", []string{"min:3|`too short bud`"}), returned)
}

func TestO_RequiredWithCustomMessage(t *testing.T) {
	returned := validate.F("username", rules.Required().WithMessage("username is required"))

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Required: true,
		},
		CustomMessage: "username is required",
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("username", []string{"required|`username is required`"}), returned)
}

func TestO_EmailWithCustomMessage(t *testing.T) {
	returned := validate.F("email", rules.Email().WithMessage("that doesn't look like an email"))

	expected := validate.Field{
		Name: "email",
		Rules: validate.FieldValidationRules{
			validate.Email: true,
		},
		CustomMessage: "that doesn't look like an email",
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("email", []string{"email|`that doesn't look like an email`"}), returned)
}

// A custom message on a regex rule must not be confused with the `|`
// alternation characters inside the pattern itself.
func TestO_RegexWithCustomMessageDoesNotClobberAlternation(t *testing.T) {
	returned := validate.F("username", rules.Regex("^(foo|bar)$").WithMessage("must be foo or bar"))

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Regex: "^(foo|bar)$",
		},
		CustomMessage: "must be foo or bar",
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("username", []string{"regex:^(foo|bar)$|`must be foo or bar`"}), returned)
}

// The message is attached to a single rule positionally (min) but is stored at
// the field level, so it sits alongside the other plain rules on the field.
func TestO_CustomMessageAlongsidePlainRules(t *testing.T) {
	returned := validate.F("username",
		rules.Required(),
		rules.IsString(),
		rules.Min(3).WithMessage("too short bud"),
		rules.Max(20),
	)

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Required: true,
			validate.IsString: true,
			validate.Min:      3,
			validate.Max:      20,
		},
		CustomMessage: "too short bud",
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("username", []string{"required", "is_string", "min:3|`too short bud`", "max:20"}), returned)
}

func TestO_IsOneOfWithCustomMessage(t *testing.T) {
	returned := validate.F("status", rules.IsOneOf("active", "inactive", "pending").WithMessage("invalid status"))

	expected := validate.Field{
		Name: "status",
		Rules: validate.FieldValidationRules{
			validate.IsOneOf: []string{"active", "inactive", "pending"},
		},
		CustomMessage: "invalid status",
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("status", []string{"is_one_of:active,inactive,pending|`invalid status`"}), returned)
}

func TestO_IsPasswordWithCustomMessage(t *testing.T) {
	returned := validate.F("password", rules.IsPassword(8).WithMessage("password too weak"))

	expected := validate.Field{
		Name: "password",
		Rules: validate.FieldValidationRules{
			validate.IsPassword: 8,
		},
		CustomMessage: "password too weak",
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("password", []string{"is_password:8|`password too weak`"}), returned)
}

// required_if stores its value as an uncoerced []string of
// [otherField, values...] — required_if compares against string form values,
// so R() deliberately skips the int/float coercion it applies to other
// single-value rules. The constructor must reproduce that slice exactly.

func TestO_RequiredIf_SingleMatchValue(t *testing.T) {
	returned := validate.F("subscription_id", rules.RequiredIf("type", "premium"))

	expected := validate.Field{
		Name: "subscription_id",
		Rules: validate.FieldValidationRules{
			validate.RequiredIf: []string{"type", "premium"},
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("subscription_id", []string{"required_if:type,premium"}), returned)
}

func TestO_RequiredIf_MultipleMatchValues(t *testing.T) {
	returned := validate.F("team_id", rules.RequiredIf("role", "admin", "owner"))

	expected := validate.Field{
		Name: "team_id",
		Rules: validate.FieldValidationRules{
			validate.RequiredIf: []string{"role", "admin", "owner"},
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("team_id", []string{"required_if:role,admin,owner"}), returned)
}

func TestO_RequiredIf_NumericMatchValueStaysString(t *testing.T) {
	// "3" must NOT be coerced to int(3): required_if compares against string
	// form values. The constructor stores the raw string, matching R().
	returned := validate.F("guardian_name", rules.RequiredIf("age", "3"))

	expected := validate.Field{
		Name: "guardian_name",
		Rules: validate.FieldValidationRules{
			validate.RequiredIf: []string{"age", "3"},
		},
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("guardian_name", []string{"required_if:age,3"}), returned)
}

func TestO_RequiredIf_WithCustomMessage(t *testing.T) {
	returned := validate.F("subscription_id", rules.RequiredIf("type", "premium").WithMessage("pick a subscription"))

	expected := validate.Field{
		Name: "subscription_id",
		Rules: validate.FieldValidationRules{
			validate.RequiredIf: []string{"type", "premium"},
		},
		CustomMessage: "pick a subscription",
	}

	assert.EqualValues(t, expected, returned)
	assert.EqualValues(t, validate.R("subscription_id", []string{"required_if:type,premium|`pick a subscription`"}), returned)
}

// Behavioural check: the Field produced by F() drives validation identically to
// the R() form — the condition triggers the required pressure.
func TestO_RequiredIf_Triggered_Validates(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"type":            "premium",
			"subscription_id": "",
		},
		validate.F("subscription_id", rules.RequiredIf("type", "premium")),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestO_RequiredIf_NotTriggered_Validates(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"type": "free"},
		validate.F("subscription_id", rules.RequiredIf("type", "premium")),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}
