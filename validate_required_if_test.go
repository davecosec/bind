package validate_test

import (
	"github.com/davecosec/bind"
	"testing"

	"github.com/stretchr/testify/assert"
)

// These tests describe the expected behavior of the `required_if` rule.
//
//   "required_if:<other_field>,<value>[,<value>...]"
//
// The field becomes required when <other_field> equals any of the listed
// values. When the condition is NOT met, the field is treated as optional —
// empty/absent passes, but any other rules in the chain still apply when the
// value is present.
//
// The central correctness concern is type inference. R() coerces single
// comma-separated rule values via returnCorrectValueType (validate.go
// 444-456), so the match value stored in the rules map may end up as
// int(3) or float64(3.14). Form values are always strings, so comparison
// must be string-based (either by special-casing required_if in R() to skip
// coercion — the same treatment HasKeys gets — or by stringifying at
// compare-time). The "type inference" group below enforces this.

// ---------- Basic equality: condition met ----------

func TestRequiredIf_Triggered_ValuePresent_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"type":            "premium",
			"subscription_id": "sub_123",
		},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
		validate.R("type", []string{"is_string"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestRequiredIf_Triggered_ValueEmpty_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"type":            "premium",
			"subscription_id": "",
		},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))

	msgs, has := v.ValidationMessages.GetMessagesFor("subscription_id")
	assert.True(t, bool(has))
	assert.Contains(t, msgs[0], "required")
}

func TestRequiredIf_Triggered_ValueAbsent_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"type": "premium",
		},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- Basic equality: condition NOT met ----------

func TestRequiredIf_NotTriggered_ValueAbsent_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"type": "free"},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestRequiredIf_NotTriggered_ValueEmpty_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"type":            "free",
			"subscription_id": "",
		},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestRequiredIf_NotTriggered_OtherRulesStillApplyWhenPresent(t *testing.T) {
	// When the condition is not met but the value IS supplied, downstream
	// rules must still fire — required_if only governs presence pressure.
	v, _ := validate.Validate(
		map[string]string{
			"type":            "free",
			"subscription_id": "not_an_int",
		},
		validate.R("subscription_id", []string{"required_if:type,premium", "is_int"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))

	msgs, _ := v.ValidationMessages.GetMessagesFor("subscription_id")
	assert.Contains(t, msgs[0], "integer")
}

// ---------- Multiple match values (in-list semantics) ----------

func TestRequiredIf_AnyOfMultipleMatches_Triggers(t *testing.T) {
	for _, role := range []string{"admin", "owner"} {
		t.Run("role="+role, func(t *testing.T) {
			v, _ := validate.Validate(
				map[string]string{"role": role},
				validate.R("team_id", []string{"required_if:role,admin,owner"}),
			)
			assert.True(t, bool(v.ValidationMessages.HasErrors()))
		})
	}
}

func TestRequiredIf_NoneOfMultipleMatches_DoesNotTrigger(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"role": "viewer"},
		validate.R("team_id", []string{"required_if:role,admin,owner"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- Other-field absent / empty ----------

func TestRequiredIf_OtherFieldAbsent_TreatedAsNoMatch(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestRequiredIf_OtherFieldEmpty_TreatedAsNoMatch(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"type": ""},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- Combined with other rules ----------

func TestRequiredIf_Triggered_OtherRulesAlsoRun(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"type":            "premium",
			"subscription_id": "ab",
		},
		validate.R("subscription_id", []string{"required_if:type,premium", "min:5"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))

	msgs, _ := v.ValidationMessages.GetMessagesFor("subscription_id")
	// The required-pressure is satisfied (value is present); the min:5
	// violation is what surfaces.
	assert.Contains(t, msgs[0], "too short")
}

func TestRequiredIf_WithNullable_NullableDoesNotSuppressTrigger(t *testing.T) {
	// Contradictory combo. Pinning expected behavior: when the condition is
	// MET, required_if wins over nullable — otherwise nullable would render
	// required_if meaningless.
	v, _ := validate.Validate(
		map[string]string{
			"type":            "premium",
			"subscription_id": "",
		},
		validate.R("subscription_id", []string{"required_if:type,premium", "nullable"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestRequiredIf_WithNullable_NotTriggered_AbsentPasses(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"type": "free"},
		validate.R("subscription_id", []string{"required_if:type,premium", "nullable"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- Type inference (the headline concern) ----------

func TestRequiredIf_NumericMatchValue_StringFormValue_Triggers(t *testing.T) {
	// R() coerces "3" to int(3) via returnCorrectValueType. The implementation
	// must still match against formValues["age"] == "3" (a string).
	v, _ := validate.Validate(
		map[string]string{
			"age":           "3",
			"guardian_name": "",
		},
		validate.R("guardian_name", []string{"required_if:age,3"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()),
		`required_if:age,3 must match formValues["age"] == "3" despite R() coercing "3" to int(3)`)
}

func TestRequiredIf_NumericMatchValue_DifferentFormValue_DoesNotTrigger(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"age":           "10",
			"guardian_name": "",
		},
		validate.R("guardian_name", []string{"required_if:age,3"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestRequiredIf_FloatMatchValue_StringFormValue_Triggers(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"price":    "3.14",
			"discount": "",
		},
		validate.R("discount", []string{"required_if:price,3.14"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()),
		`required_if:price,3.14 must match "3.14" despite R() coercing to float64(3.14)`)
}

func TestRequiredIf_BoolLikeMatchValue_Triggers(t *testing.T) {
	// "true" is not coerced by returnCorrectValueType (only int/float), so
	// this is the easy case — but worth pinning down.
	v, _ := validate.Validate(
		map[string]string{
			"is_paid":    "true",
			"card_last4": "",
		},
		validate.R("card_last4", []string{"required_if:is_paid,true"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestRequiredIf_NumericLeadingZero_StringCompareOnly(t *testing.T) {
	// "03" parses to int(3) under Atoi. If comparison happened numerically,
	// "03" would equal "3". Enforce string equality: "3" must NOT match "03".
	v, _ := validate.Validate(
		map[string]string{
			"code":     "3",
			"fallback": "",
		},
		validate.R("fallback", []string{"required_if:code,03"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()),
		`string "3" must not match "03" — comparison is stringly, not numeric`)
}

func TestRequiredIf_NumericMatchValue_WhitespaceFormValue_DoesNotMatch(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"age":           " 3",
			"guardian_name": "",
		},
		validate.R("guardian_name", []string{"required_if:age,3"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()),
		`form value " 3" (with space) must not match "3"`)
}

func TestRequiredIf_MixedNumericAndString_InList(t *testing.T) {
	// Multi-value branch returns []string (no per-element coercion), so this
	// should already work — but pin it down for regression safety.
	v, _ := validate.Validate(
		map[string]string{"tier": "3"},
		validate.R("upgrade_path", []string{"required_if:tier,1,2,3"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- Separators and special characters ----------

func TestRequiredIf_MatchValueContainingComma_NotExpressible(t *testing.T) {
	// The DSL splits the rule arg on `,`, so "required_if:type,a,b" means
	// "type in [a, b]", not "type == 'a,b'". This test documents the limit.
	v, _ := validate.Validate(
		map[string]string{
			"type":    "a,b",
			"details": "",
		},
		validate.R("details", []string{"required_if:type,a,b"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()),
		`form value "a,b" is not the same as in-list ["a", "b"]`)
}

func TestRequiredIf_MatchValueWithSpaces_Matches(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"label":   "needs review",
			"comment": "",
		},
		validate.R("comment", []string{"required_if:label,needs review"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- Error message content ----------

func TestRequiredIf_ErrorMessageMentionsField(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"type": "premium"},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
	)
	msgs, _ := v.ValidationMessages.GetMessagesFor("subscription_id")
	assert.NotEmpty(t, msgs)
	assert.Contains(t, msgs[0], "subscription_id")
}

func TestRequiredIf_CustomMessageHonored(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"type": "premium"},
		validate.R("subscription_id", []string{"required_if:type,premium|`pick a subscription`"}),
	)
	msgs, _ := v.ValidationMessages.GetMessagesFor("subscription_id")
	assert.Equal(t, "pick a subscription", msgs[0])
}

func TestRequiredIf_NoErrorWhenNotTriggered_NoMessages(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"type": "free"},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
	)
	_, has := v.ValidationMessages.GetMessagesFor("subscription_id")
	assert.False(t, bool(has))
}

// ---------- Nested fields ----------

func TestRequiredIf_NestedField_TriggeredByNestedSibling(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"billing.type":            "premium",
			"billing.subscription_id": "",
		},
		validate.R("billing.subscription_id", []string{"required_if:billing.type,premium"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestRequiredIf_NestedField_NotTriggered_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"billing.type": "free",
		},
		validate.R("billing.subscription_id", []string{"required_if:billing.type,premium"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- Self-reference (degenerate but worth pinning) ---------

func TestRequiredIf_SelfReference_DoesNotPanic(t *testing.T) {
	// "required_if:foo,bar" applied to field "foo". foo is present with
	// value "bar", so the condition matches AND the value is non-empty —
	// the required pressure is satisfied.
	v, _ := validate.Validate(
		map[string]string{"foo": "bar"},
		validate.R("foo", []string{"required_if:foo,bar"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- ValidatedFields output ----------

func TestRequiredIf_Triggered_ValidatedFieldsIncludesValue(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{
			"type":            "premium",
			"subscription_id": "sub_abc",
		},
		validate.R("subscription_id", []string{"required_if:type,premium"}),
		validate.R("type", []string{"is_string"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
	assert.Equal(t, "sub_abc", v.ValidatedFields["subscription_id"])
}

func TestRequiredIf_NotTriggered_AbsentField_NotInValidatedFields(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"type": "free"},
		validate.R("type", []string{"is_string"}),
		validate.R("subscription_id", []string{"required_if:type,premium"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
	_, present := v.ValidatedFields["subscription_id"]
	assert.False(t, present)
}
