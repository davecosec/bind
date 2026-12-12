package validate_test

import (
	v "github.com/davecosec/bind"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestShouldExpandFieldRuleKeysForValidation(t *testing.T) {
	val := v.ExpandWildcardKeys(
		map[string]string{
			"addresses.0.line1":    "4",
			"addresses.1.line1":    "5",
			"addresses.blah.line1": "4",
			"name":                 "blah",
			"dummy.oof.eee":        "blah",
		},
		[]v.Field{
			{
				Name: "addresses.*.line1",
				Rules: v.FieldValidationRules{
					v.Min: 6,
				},
			},
			{
				Name: "name.test",
				Rules: v.FieldValidationRules{
					v.Min: 6,
				},
			},
		},
	)

	expected := []v.Field{
		{
			Name: "name.test",
			Rules: v.FieldValidationRules{
				v.Min: 6,
			},
		},
		{
			Name: "addresses.0.line1",
			Rules: v.FieldValidationRules{
				v.Min: 6,
			},
		},
		{
			Name: "addresses.1.line1",
			Rules: v.FieldValidationRules{
				v.Min: 6,
			},
		},
		{
			Name: "addresses.blah.line1",
			Rules: v.FieldValidationRules{
				v.Min: 6,
			},
		},
	}

	counter := 0
	for _, v := range val {
		for _, expectedItem := range expected {
			if reflect.DeepEqual(expectedItem, v) {
				counter++
				break
			}
		}
	}

	assert.Equal(t, 4, counter)
}

func TestShouldExpandFieldRuleKeysForValidationOverfits(t *testing.T) {
	val := v.ExpandWildcardKeys(
		map[string]string{
			"addresses.0.line1.blah": "4",
			"addresses.0.line1":      "4",
		},
		[]v.Field{
			{
				Name: "addresses.*.line1",
				Rules: v.FieldValidationRules{
					v.Min: 6,
				},
			},
		},
	)

	expected := v.Field{
		Name: "addresses.0.line1",
		Rules: v.FieldValidationRules{
			v.Min: 6,
		},
	}

	assert.Len(t, val, 1)
	assert.Equal(t, expected, val[0])
}

func TestShouldExpandFieldRuleKeysForMultipleWildCards(t *testing.T) {
	val := v.ExpandWildcardKeys(
		map[string]string{
			"addresses.1.line1":       "5",
			"addresses.0.telephone.0": "4",
			"addresses.1.telephone.0": "4",
		},
		[]v.Field{
			{
				Name: "addresses.*.telephone.*",
				Rules: v.FieldValidationRules{
					v.Min: 6,
				},
			},
		},
	)

	assert.Len(t, val, 2)

	expected := v.Fields{
		{
			Name: "addresses.0.telephone.0",
			Rules: v.FieldValidationRules{
				v.Min: 6,
			},
		},
		{
			Name: "addresses.1.telephone.0",
			Rules: v.FieldValidationRules{
				v.Min: 6,
			},
		},
	}

	counter := 0
	for _, v := range val {
		for _, expectedItem := range expected {
			if reflect.DeepEqual(expectedItem, v) {
				counter++
				break
			}
		}
	}

	assert.Equal(t, 2, counter)
}

func TestShouldExpandFieldRuleKeysForMultipleWildCardsWithNoKey(t *testing.T) {
	val := v.ExpandWildcardKeys(
		map[string]string{
			"addresses.0.line1":       "5",
			"addresses.1.telephone.0": "4",
		},
		[]v.Field{
			{
				Name: "addresses.*",
				Rules: v.FieldValidationRules{
					v.IsArray: true,
					v.HasKeys: []string{"line1", "line2"},
				},
			},
		},
	)

	assert.Len(t, val, 2)

	expected := v.Fields{
		{
			Name: "addresses.0",
			Rules: v.FieldValidationRules{
				v.IsArray: true,
				v.HasKeys: []string{"line1", "line2"},
			},
		},
		{
			Name: "addresses.1",
			Rules: v.FieldValidationRules{
				v.IsArray: true,
				v.HasKeys: []string{"line1", "line2"},
			},
		},
	}

	counter := 0
	for _, v := range val {
		for _, expectedItem := range expected {
			if reflect.DeepEqual(expectedItem, v) {
				counter++
				break
			}
		}
	}

	assert.Equal(t, 2, counter)
}

func TestShouldExpandIfHasKeysIsSetButNoIncomingValuesHaveBeenSet(t *testing.T) {
	val := v.ExpandWildcardKeys(
		map[string]string{
			"areas.0.feafa": "1",
			"areas.1.2222":  "2",
		},
		[]v.Field{
			{
				Name: "areas.*",
				Rules: v.FieldValidationRules{
					v.IsObject: true,
					v.HasKeys:  []string{"name"},
				},
			},
		},
	)

	assert.Len(t, val, 2)

	expected := v.Fields{
		{
			Name: "areas.0",
			Rules: v.FieldValidationRules{
				v.IsObject: true,
				v.HasKeys:  []string{"name"},
			},
		},
		{
			Name: "areas.1",
			Rules: v.FieldValidationRules{
				v.IsObject: true,
				v.HasKeys:  []string{"name"},
			},
		},
	}

	counter := 0
	for _, v := range val {
		for _, expectedItem := range expected {
			if reflect.DeepEqual(expectedItem, v) {
				counter++
				break
			}
		}
	}

	assert.Equal(t, 2, counter)
}
