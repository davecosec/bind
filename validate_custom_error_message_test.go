package validate_test

import (
	"github.com/davecosec/bind"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCustomMessageReplacesDefaultWhenMinFails(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "ab",
		},
		validate.R("username", []string{"required", "min:3|`username must be at least 3 chars`"}),
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()))
	msg, ok := validator.ValidationMessages.GetMessageFor("username")
	assert.True(t, bool(ok))
	assert.Equal(t, "username must be at least 3 chars", msg)
}

func TestCustomMessageReplacesDefaultWhenFieldMissing(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{},
		validate.R("email", []string{"required|`please provide an email`"}),
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()))
	msg, ok := validator.ValidationMessages.GetMessageFor("email")
	assert.True(t, bool(ok))
	assert.Equal(t, "please provide an email", msg)
}

func TestCustomMessageReplacesDefaultWhenRegexFails(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"slug": "Has Spaces",
		},
		validate.R("slug", []string{"regex:^[a-z0-9-]+$|`slug must be lowercase letters, digits or dashes`"}),
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()))
	msg, ok := validator.ValidationMessages.GetMessageFor("slug")
	assert.True(t, bool(ok))
	assert.Equal(t, "slug must be lowercase letters, digits or dashes", msg)
}

func TestCustomMessageDoesNotShowWhenValidationPasses(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "alice",
		},
		validate.R("username", []string{"min:3|`too short`"}),
	)

	assert.False(t, bool(validator.ValidationMessages.HasErrors()))
}

func TestCustomMessageSurvivesWildcardExpansion(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "ab",
		},
		validate.R("addresses.*.line1", []string{"min:3|`line1 needs at least 3 chars`"}),
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()))
	msg, ok := validator.ValidationMessages.GetMessageFor("addresses.0.line1")
	assert.True(t, bool(ok))
	assert.Equal(t, "line1 needs at least 3 chars", msg)
}

func TestCustomMessageAppliesToEachExpandedWildcardEntry(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "ab",
			"addresses.1.line1": "x",
		},
		validate.R("addresses.*.line1", []string{"min:3|`line1 needs at least 3 chars`"}),
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()))

	msg0, ok0 := validator.ValidationMessages.GetMessageFor("addresses.0.line1")
	assert.True(t, bool(ok0))
	assert.Equal(t, "line1 needs at least 3 chars", msg0)

	msg1, ok1 := validator.ValidationMessages.GetMessageFor("addresses.1.line1")
	assert.True(t, bool(ok1))
	assert.Equal(t, "line1 needs at least 3 chars", msg1)
}

func TestCustomMessageOnWildcardOnlySurfacesForFailingEntries(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "ab",
			"addresses.1.line1": "long enough",
		},
		validate.R("addresses.*.line1", []string{"min:3|`line1 needs at least 3 chars`"}),
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()))

	msg0, ok0 := validator.ValidationMessages.GetMessageFor("addresses.0.line1")
	assert.True(t, bool(ok0))
	assert.Equal(t, "line1 needs at least 3 chars", msg0)

	_, ok1 := validator.ValidationMessages.GetMessageFor("addresses.1.line1")
	assert.False(t, bool(ok1))
}

func TestCustomMessageWithMultipleWildcards(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.telephone.0": "12",
			"addresses.1.telephone.0": "ok long enough",
		},
		validate.R("addresses.*.telephone.*", []string{"min:3|`telephone too short`"}),
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()))

	msg, ok := validator.ValidationMessages.GetMessageFor("addresses.0.telephone.0")
	assert.True(t, bool(ok))
	assert.Equal(t, "telephone too short", msg)

	_, ok2 := validator.ValidationMessages.GetMessageFor("addresses.1.telephone.0")
	assert.False(t, bool(ok2))
}

func TestCustomMessageIsFieldLevelAndCoversAnyFailingRule(t *testing.T) {
	// The message is attached to one rule positionally (min) but applies
	// at the field level — so even though `required` is the rule that fails
	// here (field missing), the custom message still surfaces.
	validator, _ := validate.Validate(
		map[string]string{},
		validate.R("stock_quantity", []string{"required", "is_int", "min:1|`stock quantity must be at least 1`"}),
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()))
	msg, ok := validator.ValidationMessages.GetMessageFor("stock_quantity")
	assert.True(t, bool(ok))
	assert.Equal(t, "stock quantity must be at least 1", msg)
}
