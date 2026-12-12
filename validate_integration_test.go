package validate_test

import (
	"github.com/davecosec/bind"
	"testing"
)

func TestHasKeysReturnsAFails(t *testing.T) {
	validator, _ := validate.Validate(
		validate.FlattenMap(
			map[string]any{
				"areas": []map[string]any{
					{"name": "aefaef"},
					{"name": "afeeaf"},
				},
			},
		),
		validate.R("areas.*", []string{"is_object", "has_keys:anotherValue"}),
	)

	if !validator.ValidationMessages.HasErrors() {
		t.Error("This should fail validation")
		t.FailNow()
	}
}

func TestHasKeysReturnsAPasses(t *testing.T) {
	validator, _ := validate.Validate(
		validate.FlattenMap(
			map[string]any{
				"areas": []map[string]string{
					{"name": "aefaef"},
				},
			},
		),
		validate.R("areas.*", []string{"is_object", "has_keys:name"}),
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("This should not fail validation")
		t.FailNow()
	}
}

func TestHasKeysReturnsAPassesMultipleHasArrayKeys(t *testing.T) {
	validator, _ := validate.Validate(
		validate.FlattenMap(
			map[string]any{
				"areas": []map[string]string{
					{"name": "aefaef", "height": "20"},
				},
			},
		),
		validate.R("areas.*", []string{"is_object", "has_keys:name,height"}),
	)

	if validator.ValidationMessages.HasErrors() {
		t.Error("This should not fail validation")
		t.FailNow()
	}
}
