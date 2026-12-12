package validate_test

import (
	v "github.com/davecosec/bind"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
)

// ---------- 1. Basic: a single set in the middle of a path ----------
func TestShouldExpandSingleSet(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "somepath.{one,two,three}.blah",
			Rules: v.FieldValidationRules{v.Min: 6},
		},
	})

	expected := v.Fields{
		{Name: "somepath.one.blah", Rules: v.FieldValidationRules{v.Min: 6}},
		{Name: "somepath.two.blah", Rules: v.FieldValidationRules{v.Min: 6}},
		{Name: "somepath.three.blah", Rules: v.FieldValidationRules{v.Min: 6}},
	}

	assert.Len(t, val, 3)
	assertContainsAll(t, val, expected)
}

// ---------- 2. Set at the very start of the path ----------
func TestShouldExpandSetAtStart(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "{a,b}.line1",
			Rules: v.FieldValidationRules{v.Required: true},
		},
	})

	expected := v.Fields{
		{Name: "a.line1", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "b.line1", Rules: v.FieldValidationRules{v.Required: true}},
	}

	assert.Len(t, val, 2)
	assertContainsAll(t, val, expected)
}

// ---------- 3. Set at the very end of the path ----------
func TestShouldExpandSetAtEnd(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "user.{open,closed}",
			Rules: v.FieldValidationRules{v.Required: true},
		},
	})

	expected := v.Fields{
		{Name: "user.open", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "user.closed", Rules: v.FieldValidationRules{v.Required: true}},
	}

	assert.Len(t, val, 2)
	assertContainsAll(t, val, expected)
}

// ---------- 4. Multiple sets in one path produce the cartesian product ----------
func TestShouldExpandMultipleSetsAsCartesianProduct(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "path.{a,b}.{x,y}",
			Rules: v.FieldValidationRules{v.Min: 1},
		},
	})

	expected := v.Fields{
		{Name: "path.a.x", Rules: v.FieldValidationRules{v.Min: 1}},
		{Name: "path.a.y", Rules: v.FieldValidationRules{v.Min: 1}},
		{Name: "path.b.x", Rules: v.FieldValidationRules{v.Min: 1}},
		{Name: "path.b.y", Rules: v.FieldValidationRules{v.Min: 1}},
	}

	assert.Len(t, val, 4)
	assertContainsAll(t, val, expected)
}

// ---------- 5. Single-member set behaves like a literal ----------
func TestShouldExpandSingleMemberSetAsLiteral(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "path.{only}.blah",
			Rules: v.FieldValidationRules{v.Min: 6},
		},
	})

	assert.Len(t, val, 1)
	assert.Equal(t, "path.only.blah", val[0].Name)
}

// ---------- 6. Whitespace inside braces is trimmed ----------
func TestShouldTrimWhitespaceInsideSet(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "path.{ one , two , three }.blah",
			Rules: v.FieldValidationRules{v.Min: 6},
		},
	})

	expected := v.Fields{
		{Name: "path.one.blah", Rules: v.FieldValidationRules{v.Min: 6}},
		{Name: "path.two.blah", Rules: v.FieldValidationRules{v.Min: 6}},
		{Name: "path.three.blah", Rules: v.FieldValidationRules{v.Min: 6}},
	}

	assert.Len(t, val, 3)
	assertContainsAll(t, val, expected)
}

// ---------- 7. A path with no braces passes through unchanged ----------
func TestShouldPassThroughFieldsWithNoSet(t *testing.T) {
	input := []v.Field{
		{Name: "user.name", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "user.email", Rules: v.FieldValidationRules{v.Min: 3}},
	}

	val := v.ExpandKeyValueKeys(input)

	assert.Len(t, val, 2)
	assertContainsAll(t, val, v.Fields(input))
}

// ---------- 8. Wildcards (*) are left untouched by this expander ----------
func TestShouldLeaveWildcardsIntactForLaterStage(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "addresses.*.{line1,line2}",
			Rules: v.FieldValidationRules{v.Required: true},
		},
	})

	expected := v.Fields{
		{Name: "addresses.*.line1", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "addresses.*.line2", Rules: v.FieldValidationRules{v.Required: true}},
	}

	assert.Len(t, val, 2)
	assertContainsAll(t, val, expected)
}

// ---------- 9. The headline complex case: sets + wildcard intermixed ----------
func TestShouldExpandOpeningTimesComplexPattern(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "openingtimes.{monday,tuesday,wednesday}.*.{open,closed}",
			Rules: v.FieldValidationRules{v.Required: true},
		},
	})

	// 3 days * 1 wildcard (still * — not expanded here) * 2 states = 6 entries
	expected := v.Fields{
		{Name: "openingtimes.monday.*.open", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "openingtimes.monday.*.closed", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "openingtimes.tuesday.*.open", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "openingtimes.tuesday.*.closed", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "openingtimes.wednesday.*.open", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "openingtimes.wednesday.*.closed", Rules: v.FieldValidationRules{v.Required: true}},
	}

	assert.Len(t, val, 6)
	assertContainsAll(t, val, expected)
}

// ---------- 10. Expansion is independent of any form data ----------
// (No form-values param exists. This test simply documents that the function
// produces every combination listed in the pattern regardless of what data
// would later be validated against it.)
func TestShouldExpandRegardlessOfFormDataPresence(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "absent.{one,two,three}.value",
			Rules: v.FieldValidationRules{v.Required: true},
		},
	})

	// All 3 entries exist even though no form data has been supplied anywhere.
	assert.Len(t, val, 3)
}

// ---------- 11. Multiple input fields each expand independently ----------
func TestShouldExpandMultipleInputFieldsIndependently(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "a.{x,y}",
			Rules: v.FieldValidationRules{v.Required: true},
		},
		{
			Name:  "b.{p,q,r}",
			Rules: v.FieldValidationRules{v.Min: 2},
		},
		{
			Name:  "c.literal",
			Rules: v.FieldValidationRules{v.Min: 3},
		},
	})

	expected := v.Fields{
		{Name: "a.x", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "a.y", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "b.p", Rules: v.FieldValidationRules{v.Min: 2}},
		{Name: "b.q", Rules: v.FieldValidationRules{v.Min: 2}},
		{Name: "b.r", Rules: v.FieldValidationRules{v.Min: 2}},
		{Name: "c.literal", Rules: v.FieldValidationRules{v.Min: 3}},
	}

	assert.Len(t, val, 6)
	assertContainsAll(t, val, expected)
}

// ---------- 12. Rules are deep-copied (not shared) across expanded fields ----------
func TestShouldNotShareRuleMapsAcrossExpansions(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "a.{x,y}",
			Rules: v.FieldValidationRules{v.Min: 1},
		},
	})

	assert.Len(t, val, 2)

	// Mutating the first expansion's rules must not affect the second.
	val[0].Rules[v.Min] = 999
	assert.Equal(t, 1, val[1].Rules[v.Min])
}

// ---------- 13. Adjacent sets with no separator between them ----------
func TestShouldExpandAdjacentSetsWithNoSeparator(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:  "prefix.{a,b}{x,y}.suffix",
			Rules: v.FieldValidationRules{v.Required: true},
		},
	})

	expected := v.Fields{
		{Name: "prefix.ax.suffix", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "prefix.ay.suffix", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "prefix.bx.suffix", Rules: v.FieldValidationRules{v.Required: true}},
		{Name: "prefix.by.suffix", Rules: v.FieldValidationRules{v.Required: true}},
	}

	assert.Len(t, val, 4)
	assertContainsAll(t, val, expected)
}

// ---------- 14. Empty input slice returns empty slice ----------
func TestShouldReturnEmptyForEmptyInput(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{})
	assert.Empty(t, val)
}

// ---------- 15. CustomMessage is propagated to every expanded field ----------
func TestShouldPropagateCustomMessageToEachExpansion(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:          "path.{one,two,three}.blah",
			Rules:         v.FieldValidationRules{v.Min: 6},
			CustomMessage: "must be at least 6 characters",
		},
	})

	expected := v.Fields{
		{
			Name:          "path.one.blah",
			Rules:         v.FieldValidationRules{v.Min: 6},
			CustomMessage: "must be at least 6 characters",
		},
		{
			Name:          "path.two.blah",
			Rules:         v.FieldValidationRules{v.Min: 6},
			CustomMessage: "must be at least 6 characters",
		},
		{
			Name:          "path.three.blah",
			Rules:         v.FieldValidationRules{v.Min: 6},
			CustomMessage: "must be at least 6 characters",
		},
	}

	assert.Len(t, val, 3)
	assertContainsAll(t, val, expected)
}

// ---------- 16. CustomMessage survives the complex sets + wildcard case ----------
func TestShouldPropagateCustomMessageThroughComplexPattern(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:          "openingtimes.{monday,tuesday}.*.{open,closed}",
			Rules:         v.FieldValidationRules{v.Required: true},
			CustomMessage: "opening time is required",
		},
	})

	// 2 days * 2 states = 4 entries; each must carry the same CustomMessage.
	assert.Len(t, val, 4)
	for _, f := range val {
		assert.Equal(t, "opening time is required", f.CustomMessage,
			"CustomMessage missing on expansion %q", f.Name)
	}
}

// ---------- 17. Per-field CustomMessages remain distinct across multiple inputs ----------
func TestShouldKeepCustomMessagesDistinctPerInputField(t *testing.T) {
	val := v.ExpandKeyValueKeys([]v.Field{
		{
			Name:          "a.{x,y}",
			Rules:         v.FieldValidationRules{v.Required: true},
			CustomMessage: "message-A",
		},
		{
			Name:          "b.{p,q}",
			Rules:         v.FieldValidationRules{v.Required: true},
			CustomMessage: "message-B",
		},
	})

	expected := v.Fields{
		{Name: "a.x", Rules: v.FieldValidationRules{v.Required: true}, CustomMessage: "message-A"},
		{Name: "a.y", Rules: v.FieldValidationRules{v.Required: true}, CustomMessage: "message-A"},
		{Name: "b.p", Rules: v.FieldValidationRules{v.Required: true}, CustomMessage: "message-B"},
		{Name: "b.q", Rules: v.FieldValidationRules{v.Required: true}, CustomMessage: "message-B"},
	}

	assert.Len(t, val, 4)
	assertContainsAll(t, val, expected)
}

// ---------- helpers ----------

// assertContainsAll asserts every Field in `expected` appears at least once
// in `actual` via reflect.DeepEqual. Mirrors the counter pattern used in
// validate_wildcard_expander_test.go.
func assertContainsAll(t *testing.T, actual []v.Field, expected v.Fields) {
	t.Helper()
	for _, e := range expected {
		found := false
		for _, a := range actual {
			if reflect.DeepEqual(e, a) {
				found = true
				break
			}
		}
		assert.True(t, found, "expected to find %+v in %+v", e, actual)
	}
}
