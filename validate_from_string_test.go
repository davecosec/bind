package validate_test

import (
	"github.com/davecosec/bind"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSingleStringRuleWithNoValueConvertsCorrectly(t *testing.T) {
	returned := validate.R("username", []string{"required"})

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Required: true,
		},
	}

	assert.EqualValues(t, expected, returned)
}

func TestSingleStringRuleWithArrayValuesConvertsCorrectly(t *testing.T) {
	returned := validate.R("username", []string{"has_keys:one,two,three"})

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.HasKeys: []string{"one", "two", "three"},
		},
	}

	assert.EqualValues(t, expected, returned)
}

func TestSingleStringRuleWithArrayValuesWhenOneIsSetConvertsCorrectly(t *testing.T) {
	returned := validate.R("username", []string{"has_keys:one"})

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.HasKeys: []string{"one"},
		},
	}

	assert.EqualValues(t, expected, returned)
}

func TestSingleStringRuleWithRegexKeyConvertsCorrectly(t *testing.T) {
	returned := validate.R("username", []string{"regex:$^:5(.)"})

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Regex: "$^:5(.)",
		},
	}

	assert.EqualValues(t, expected, returned)
}

func TestWithCustomErrorMessage(t *testing.T) {
	returned := validate.R("username", []string{"min:3|`Some other random error message`"})

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Min: 3,
		},
		CustomMessage: "Some other random error message",
	}

	assert.EqualValues(t, expected, returned)
}

func TestWithCustomErrorMessageAlongsidePlainRule(t *testing.T) {
	returned := validate.R("username", []string{"required", "min:3|`too short bud`"})

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Required: true,
			validate.Min:      3,
		},
		CustomMessage: "too short bud",
	}

	assert.EqualValues(t, expected, returned)
}

// regex values legitimately contain `|` (alternation); backtick-delimited
// messages mean we don't need to worry about characters inside the pattern.
func TestWithCustomErrorMessageDoesNotClobberRegexAlternation(t *testing.T) {
	returned := validate.R("username", []string{"regex:^(foo|bar)$|`must be foo or bar`"})

	expected := validate.Field{
		Name: "username",
		Rules: validate.FieldValidationRules{
			validate.Regex: "^(foo|bar)$",
		},
		CustomMessage: "must be foo or bar",
	}

	assert.EqualValues(t, expected, returned)
}
