package validate_test

import (
	"github.com/davecosec/bind"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFlattenMap(t *testing.T) {
	flattenedMap := validate.FlattenMap(map[string]any{
		"foo": map[string]any{
			"bar": map[string]any{
				"baz": "blah",
			},
			"hrm": []any{
				map[string]any{
					"hey": "one",
				},
				map[string]any{
					"hey": "two",
				},
			},
		},
		"faf": map[string]any{
			"oo": map[string]any{
				"0": map[string]any{
					"blah": "oof",
				},
				"20": map[string]any{
					"blah": "anotherOof",
				},
			},
		},
	})

	expected := map[string]any{
		"foo.bar.baz":    "blah",
		"foo.hrm.0.hey":  "one",
		"foo.hrm.1.hey":  "two",
		"faf.oo.0.blah":  "oof",
		"faf.oo.20.blah": "anotherOof",
	}

	for key, expectedValue := range expected {
		if actualValue, exists := flattenedMap[key]; !exists {
			t.Errorf("Key %s not found in flattened map", key)
		} else if actualValue != expectedValue {
			t.Errorf("Value mismatch for key %s: expected %v, got %v", key, expectedValue, actualValue)
		}
	}

}

func TestFlattenMapMore(t *testing.T) {
	flattenedMap := validate.FlattenMap(map[string]any{
		"areas": []map[string]any{
			{"name": "aefaef"},
			{"name": "afeeaf"},
		},
	})

	expected := map[string]any{
		"areas.0.name": "aefaef",
		"areas.1.name": "afeeaf",
	}

	for key, expectedValue := range expected {
		if actualValue, exists := flattenedMap[key]; !exists {
			t.Errorf("Key %s not found in flattened map", key)
		} else if actualValue != expectedValue {
			t.Errorf("Value mismatch for key %s: expected %v, got %v", key, expectedValue, actualValue)
		}
	}

}

func TestNormaliseFormValues(t *testing.T) {
	formValues := map[string][]string{
		"address[]":  {"address1", "address2"},
		"user[name]": {"John"},
	}

	normalized := validate.NormaliseFormValues(formValues)

	expected := map[string]string{
		"address.0": "address1",
		"address.1": "address2",
		"user.name": "John",
	}

	assert.ObjectsAreEqual(expected, normalized)
}

func TestSingleItem(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "Some username",
		},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.Required: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("This should pass validation")
		t.FailNow()
	}
}

func TestSingleNestedItem(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"address.line1": "some value",
		},
		validate.Field{
			Name: "address.line1",
			Rules: map[string]any{
				validate.Required: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("This should pass validation")
		t.FailNow()
	}
}

func TestSingleItemShouldHaveAValueIfDefined(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "",
		},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.Required: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("This should have errors")
		t.FailNow()
	}

	messages, hasErrors := validator.ValidationMessages.GetMessagesFor("username")

	if !hasErrors {
		t.Error("Field should exist in validation errors")
		t.FailNow()
	}

	if messages[0] != "username is required" {
		t.Error("Error message should be: username is required")
	}
}

func TestSingleItemShouldHaveAValueLengthIfRequired(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.Required: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("This should have errors")
		t.FailNow()
	}
	messages, hasErrors := validator.ValidationMessages.GetMessagesFor("username")

	if !hasErrors {
		t.Error("Field should exist in validation errors")
		t.FailNow()
	}

	if messages[0] != "username is a required field" {
		t.Error("Error message should be: username is a required field")
	}

}

func TestSingleItemShouldAllowEmptyValueIfNullable(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.Nullable: true,
				validate.Required: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("This should have errors")
		t.FailNow()
	}

}

func TestSingleStringShouldFailHaveMinimumLengthTest(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "Som",
		}, validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.Min: 4,
			},
		},
	)

	messages, hasErrors := validator.ValidationMessages.GetMessagesFor("username")

	if !hasErrors {
		t.Error("Field should exist in validation errors")
		t.FailNow()
	}

	if messages[0] != "username is too short" {
		t.Error("Error message should be: username is too short")
	}

}

func TestSingleStringShouldPassMinimumLengthTest(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "Someone",
		},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.Min: 4,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestSingleStringShouldFailHaveMaximumLengthTest(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "Somename",
		},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.Max: 5,
			},
		},
	)

	messages, hasErrors := validator.ValidationMessages.GetMessagesFor("username")

	if !hasErrors {
		t.Error("Field should exist in validation errors")
		t.FailNow()
	}

	if messages[0] != "username is too long" {
		t.Error("Error message should be: username is too long")
	}

}

func TestSingleStringShouldPassMaximumLengthTest(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "Some",
		},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.Max: 4,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestArrayValueShouldBeValidatedShouldPassWithMaxBeingFour(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username.0": "Som",
			"username.1": "something",
			"username.2": "and another",
		},
		validate.Field{
			Name: "username",
			Rules: validate.FieldValidationRules{
				validate.IsArray: true,
				validate.Max:     4,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.Log(validator.ValidationMessages)
		t.FailNow()
	}
}

func TestArrayValueShouldBeValidatedShouldFailWithMaxBeingFour(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username.0": "Som",
			"username.1": "something",
			"username.2": "and another",
		},
		validate.Field{
			Name: "username",
			Rules: validate.FieldValidationRules{
				validate.IsArray: true,
				validate.Max:     2,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestArrayRequiredOnKeyShouldPassWhenItExistsShouldPass(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{},
		validate.Field{
			Name: "username",
			Rules: validate.FieldValidationRules{
				validate.IsArray: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestArrayShouldFailIfNotContiguousNumbersForKeyedArray(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username.0": "Somee",
			"username.2": "Somee",
		},
		validate.Field{
			Name: "username",
			Rules: validate.FieldValidationRules{
				validate.IsArray: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestIsArrayShouldPassIfContigousIdsExplicitlyDefined(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username.1": "Somee",
			"username.0": "Somee",
			"username.2": "Somee",
		},
		validate.Field{
			Name: "username",
			Rules: validate.FieldValidationRules{
				validate.IsArray: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors as ids are contigous")
		t.FailNow()
	}
}

func TestArrayRequiredOnKeyShouldFailAsItsNotAnArrayWhenArrayValuesExist(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "Somee",
		},
		validate.Field{
			Name: "username",
			Rules: validate.FieldValidationRules{
				validate.IsArray: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestObjectRequiredSpecificKeysAndFailsAsTheyDontMatch(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username.someValue":   "Somee",
			"username.someValue2.": "Somee",
			"someOtherThing":       "blah",
		},
		validate.Field{
			Name: "username",
			Rules: validate.FieldValidationRules{
				validate.IsObject: true,
				validate.HasKeys:  []string{"someValue", "nope"},
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfIsFloatAndPasses(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"lat": "9.3111",
		},
		validate.Field{
			Name: "lat",
			Rules: validate.FieldValidationRules{
				validate.IsFloat: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesIfIsFloatAndFails(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"lat": "aefaef",
		},
		validate.Field{
			Name: "lat",
			Rules: validate.FieldValidationRules{
				validate.IsFloat: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfFloatHasMinimumValueShouldPass(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"lat": "7.42",
		}, validate.Field{
			Name: "lat",
			Rules: map[string]any{
				validate.IsFloat: nil,
				validate.Min:     4.33,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesIfFloatHasMinimumValueShouldFail(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "2.44",
		},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.IsFloat: nil,
				validate.Min:     4.11,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfIntHasMinimumValueShouldPass(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"lat": "7",
		}, validate.Field{
			Name: "lat",
			Rules: map[string]any{
				validate.IsInt: nil,
				validate.Min:   4,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesIfIntHasMinimumValueShouldFail(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "2",
		},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.IsInt: nil,
				validate.Min:   4,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfIntHasMaximumValueShouldPass(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"lat": "4",
		}, validate.Field{
			Name: "lat",
			Rules: map[string]any{
				validate.IsInt: nil,
				validate.Max:   7,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesIfIntHasMaximumValueShouldFail(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "7",
		},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.IsInt: nil,
				validate.Max:   4,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfFloatHasMaximumValueShouldPass(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"lat": "4.00",
		}, validate.Field{
			Name: "lat",
			Rules: map[string]any{
				validate.IsFloat: nil,
				validate.Max:     7.44,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesIfFloatHasMaximumValueShouldFail(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"username": "7.22",
		},
		validate.Field{
			Name: "username",
			Rules: map[string]any{
				validate.IsFloat: nil,
				validate.Max:     4.1,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfArrayHasMinimumLengthShouldPass(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"middle_names.0": "2",
			"middle_names.1": "2",
			"middle_names.2": "2",
		}, validate.Field{
			Name: "middle_names",
			Rules: map[string]any{
				validate.IsArray: nil,
				validate.Min:     2,
			},
		},
	)

	assert.False(t, bool(validator.ValidationMessages.HasErrors()), "Should not have errors")
}

func TestValidatesIfArrayHasMinimumLengthShouldFail(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"middle_names.0": "2",
		},
		validate.Field{
			Name: "middle_names",
			Rules: map[string]any{
				validate.IsArray: nil,
				validate.Min:     2,
			},
		},
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()), "Should have errors")
}

func TestValidatesIfArrayHasMaximumLengthShouldPass(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"middle_names.0": "2",
		}, validate.Field{
			Name: "middle_names",
			Rules: map[string]any{
				validate.IsArray: nil,
				validate.Max:     2,
			},
		},
	)

	assert.False(t, bool(validator.ValidationMessages.HasErrors()), "Should not have errors")
}

func TestValidatesIfArrayHasMaximumLengthShouldFail(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"middle_names.0": "2",
			"middle_names.1": "2",
			"middle_names.2": "2",
		},
		validate.Field{
			Name: "middle_names",
			Rules: map[string]any{
				validate.IsArray: nil,
				validate.Max:     2,
			},
		},
	)

	assert.True(t, bool(validator.ValidationMessages.HasErrors()), "Should have errors")
}

func TestValidatesIfIsAnIntAndPasses(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"count": "1",
		},
		validate.Field{
			Name: "count",
			Rules: validate.FieldValidationRules{
				validate.IsInt: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesIfIsAnIntAndFailsWhenFloat(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"count": "1.231",
		},
		validate.Field{
			Name: "count",
			Rules: validate.FieldValidationRules{
				validate.IsInt: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}

}
func TestValidatesIfIsAnIntAndFailsWhenString(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"count": "thisisastring1",
		},
		validate.Field{
			Name: "count",
			Rules: validate.FieldValidationRules{
				validate.IsInt: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfIsAlphaNumericAndPasses(t *testing.T) {

	validator, _ := validate.Validate(
		map[string]string{
			"bad_password": "thisisastring1",
		},
		validate.Field{
			Name: "bad_password",
			Rules: validate.FieldValidationRules{
				validate.IsAlphaNumeric: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfIsAlphaNumericAndFails(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"bad_password": "thisis.astring1",
		},
		validate.Field{
			Name: "bad_password",
			Rules: validate.FieldValidationRules{
				validate.IsAlphaNumeric: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfRegexMatchesAndPasses(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"bad_password": "peach",
		},
		validate.Field{
			Name: "bad_password",
			Rules: validate.FieldValidationRules{
				validate.Regex: "p([a-z]+)ch",
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesIfRegexMatchesAndFails(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"bad_password": "teach",
		},
		validate.Field{
			Name: "bad_password",
			Rules: validate.FieldValidationRules{
				validate.Regex: "p([a-z]+)ch",
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesIfCustomInjectedRuleMatchesAndPasses(t *testing.T) {
	t.SkipNow()

}

func TestValidatesIfCustomInjectedRuleMatchesAndFails(t *testing.T) {
	t.SkipNow()

}

func TestValidatesWithWildcardForStringPasses(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "teach",
			"addresses.1.line1": "teach",
		},
		validate.Field{
			Name: "addresses.*.line1",
			Rules: validate.FieldValidationRules{
				validate.Min: 3,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesWithWildcardForStringFails(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "teach",
			"addresses.1.line1": "teach",
		},
		validate.Field{
			Name: "addresses.*.line1",
			Rules: validate.FieldValidationRules{
				validate.Min: 6,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesWithWildcardForNumberPasses(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "4",
			"addresses.1.line1": "5",
		},
		validate.Field{
			Name: "addresses.*.line1",
			Rules: validate.FieldValidationRules{
				validate.IsInt: true,
				validate.Min:   3,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesWithWildcardForNumberFails(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "4",
			"addresses.1.line1": "5",
		},
		validate.Field{
			Name: "addresses.*.line1",
			Rules: validate.FieldValidationRules{
				validate.Min: 6,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Should have errors")
		t.FailNow()
	}
}

func TestValidatesValuesAreNumericWhenMinIsAFloat(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "4",
			"addresses.1.line1": "5.44",
		},
		validate.Field{
			Name: "addresses.*.line1",
			Rules: validate.FieldValidationRules{
				validate.IsNumeric: true,
				validate.Min:       3.0,
				validate.Max:       6.0,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesValuesAreNumericWhenMinIsAnInt(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "4",
			"addresses.1.line1": "5.44",
		},
		validate.Field{
			Name: "addresses.*.line1",
			Rules: validate.FieldValidationRules{
				validate.IsNumeric: true,
				validate.Min:       3,
				validate.Max:       6,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("Should not have errors")
		t.FailNow()
	}
}

func TestValidatesAndReturnsOnlyTheValidatedFields(t *testing.T) {

	validator, _ := validate.Validate(
		map[string]string{
			"addresses.0.line1": "4",
			"addresses.1.line1": "5.44",
			"other_field":       "some value",
		},
		validate.Field{
			Name: "addresses",
			Rules: validate.FieldValidationRules{
				validate.IsArray: true,
			},
		},
		validate.Field{
			Name: "addresses.*",
			Rules: validate.FieldValidationRules{
				validate.IsObject: true,
				validate.HasKeys:  []string{"line1"},
			},
		},
		validate.Field{
			Name: "addresses.*.line1",
			Rules: validate.FieldValidationRules{
				validate.IsFloat: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Log(validator.ValidationMessages)
		t.Error("Should not have errors")
		t.FailNow()
	}

	expected := validate.ValidatedFields{
		"addresses.0.line1": 4.0,
		"addresses.1.line1": 5.44,
	}

	assert.Equal(t, expected, validator.ValidatedFields)
}

func TestToMapValidator(t *testing.T) {
	validator := validate.Validator{
		ValidatedFields: map[string]any{
			"foo.bar.baz":    "blah",
			"foo.hrm.0.hey":  "one",
			"foo.hrm.1.hey":  "two",
			"faf.oo.0.blah":  "oof",
			"faf.oo.20.blah": "anotherOof",
		},
	}

	actual := validator.ToMap()

	assert.Equal(t, map[string]any{
		"foo": map[string]any{
			"bar": map[string]any{
				"baz": "blah",
			},
			"hrm": []any{
				map[string]any{
					"hey": "one",
				},
				map[string]any{
					"hey": "two",
				},
			},
		},
		"faf": map[string]any{
			"oo": map[string]any{
				"0": map[string]any{
					"blah": "oof",
				},
				"20": map[string]any{
					"blah": "anotherOof",
				},
			},
		},
	}, actual)
}

func TestIsOneOfShouldPass(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"address": "someValue",
		},
		validate.Field{
			Name: "address",
			Rules: map[string]any{
				validate.IsOneOf: []string{"anotherValue", "someValue"},
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("This should pass validation")
		t.FailNow()
	}
}

func TestIsOneOfShouldNotPass(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"address": "someValue",
		},
		validate.Field{
			Name: "address.line1",
			Rules: map[string]any{
				validate.IsOneOf: []string{"anotherValue", "someVafdfflue"},
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("This should fail validation")
		t.FailNow()
	}
}

func TestValidateTime(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"time":         "2021-01-01T12:00:00Z",
			"time_no_time": "2021-01-01",
			"time_no_date": "12:00:00",
		},
		validate.Field{
			Name: "time",
			Rules: map[string]any{
				validate.IsTime:     true,
				validate.TimeFormat: "2006-01-02T15:04:05Z",
			},
		},
		validate.Field{
			Name: "time_no_time",
			Rules: map[string]any{
				validate.IsTime:     true,
				validate.TimeFormat: "2006-01-02",
			},
		},
		validate.Field{
			Name: "time_no_date",
			Rules: map[string]any{
				validate.IsTime:     true,
				validate.TimeFormat: "15:04:05",
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("This should pass validation")
		t.FailNow()
	}
}

func TestValidateTimeFails(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"time":         "2021-01-01T12:00:00Z",
			"time_no_time": "2021-01-01",
			"time_no_date": "12:00:00",
		},
		validate.Field{
			Name: "time",
			Rules: map[string]any{
				validate.IsTime:     true,
				validate.TimeFormat: "2006-01-02 15:04:05Z",
			},
		},
		validate.Field{
			Name: "time_no_time",
			Rules: map[string]any{
				validate.IsTime:     true,
				validate.TimeFormat: "2006-01-02 15:04:05",
			},
		},
		validate.Field{
			Name: "time_no_date",
			Rules: map[string]any{
				validate.IsTime:     true,
				validate.TimeFormat: "2006-01-02 15:04:05",
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("This should fail validation")
		t.FailNow()
	}
}

func TestValidateAllowNullArrayAndObject(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"someArray": "",
		},
		validate.Field{
			Name: "someArray",
			Rules: map[string]any{
				validate.IsArray:  true,
				validate.Nullable: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("This should not fail validation")
		t.FailNow()
	}
}

func TestValidateIsNotPasswordOfLength(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"password": "1!a",
		},
		validate.Field{
			Name: "password",
			Rules: map[string]any{
				validate.IsPassword: 10,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("This should have failed validation")
		t.FailNow()
	}
}

func TestValidateIsPasswordOfLength(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"password": "1!aaaaaaaaa",
		},
		validate.Field{
			Name: "password",
			Rules: map[string]any{
				validate.IsPassword: 10,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("This should not fail validation")
		t.FailNow()
	}
}

func TestValidateIsAnInvalidPasswordPassword(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"password1": "a1",
			"password2": "a!",
			"password3": "1!",
		},
		validate.Field{
			Name: "password1",
			Rules: map[string]any{
				validate.IsPassword: 1,
			},
		},
		validate.Field{
			Name: "password2",
			Rules: map[string]any{
				validate.IsPassword: 1,
			},
		},
		validate.Field{
			Name: "password3",
			Rules: map[string]any{
				validate.IsPassword: 1,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("This should fail validation")
		t.FailNow()
	}
}

func TestValidateShouldExpandKeyValueSetAndPassWhenAllExpansionsAreValid(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"address.line1": "10 Downing Street",
			"address.line2": "Westminster",
		},
		validate.Field{
			Name: "address.{line1,line2}",
			Rules: validate.FieldValidationRules{
				validate.Required: true,
				validate.Min:      3,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Errorf("Expected no errors, got: %+v", validator.ValidationMessages)
		t.FailNow()
	}
}

func TestValidateShouldExpandKeyValueSetAndReportErrorsPerExpandedKey(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"address.line1": "10 Downing Street",
			"address.line2": "",
		},
		validate.Field{
			Name: "address.{line1,line2}",
			Rules: validate.FieldValidationRules{
				validate.Required: true,
			},
		},
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("Expected validation errors for the empty expanded key")
		t.FailNow()
	}

	if validator.ValidationMessages.HasMessageFor("address.line1") {
		t.Errorf("address.line1 should not have errors, got: %+v",
			validator.ValidationMessages["address.line1"])
	}

	messages, hasErrors := validator.ValidationMessages.GetMessagesFor("address.line2")
	if !hasErrors {
		t.Error("address.line2 should have errors")
		t.FailNow()
	}

	if messages[0] != "address.line2 is required" {
		t.Errorf("Error message should be: address.line2 is required, got: %s", messages[0])
	}
}

func TestValidateShouldExpandKeyValueSetCombinedWithWildcards(t *testing.T) {
	validator, _ := validate.Validate(
		map[string]string{
			"openingtimes.monday.0.open":    "09:00",
			"openingtimes.monday.0.closed":  "17:00",
			"openingtimes.tuesday.0.open":   "09:00",
			"openingtimes.tuesday.0.closed": "17:00",
		},
		validate.Field{
			Name: "openingtimes.{monday,tuesday}.*.{open,closed}",
			Rules: validate.FieldValidationRules{
				validate.Required: true,
			},
		},
	)

	if validator.ValidationMessages.HasErrors() {
		t.Errorf("Expected no errors, got: %+v", validator.ValidationMessages)
		t.FailNow()
	}
}

func TestNullableObjectWithPresentValue(t *testing.T) {
	formValues := map[string]string{
		"opening_times.monday.0.open":  "10:00",
		"opening_times.monday.0.close": "20:00",
	}

	validator, err := validate.Validate(
		formValues,
		validate.R("opening_times", []string{"is_object", "nullable"}),
	)

	assert.NoError(t, err)
	assert.False(t, bool(validator.ValidationMessages.HasErrors()))
}

func TestNullableObjectWhenAbsent(t *testing.T) {
	validator, err := validate.Validate(
		map[string]string{},
		validate.R("opening_times", []string{"is_object", "nullable"}),
	)

	assert.NoError(t, err)
	assert.False(t, bool(validator.ValidationMessages.HasErrors()))
}

func TestIsNumericRejectsNonNumericValue(t *testing.T) {
	v, err := validate.Validate(
		map[string]string{"score": "abc"},
		validate.R("score", []string{"is_numeric"}),
	)

	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestIsNumericAcceptsIntAndFloat(t *testing.T) {
	for _, value := range []string{"42", "1.5"} {
		v, err := validate.Validate(
			map[string]string{"score": value},
			validate.R("score", []string{"is_numeric"}),
		)

		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()), value)
	}
}
