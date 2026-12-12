package validate_test

import (
	"github.com/davecosec/bind"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestExpandMessageTokensReturnsEmptyErrorsUnchanged(t *testing.T) {
	errors := validate.ValidationErrors{}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, validate.ValidationErrors{}, result)
}

func TestExpandMessageTokensLeavesMessagesWithoutTokensUnchanged(t *testing.T) {
	errors := validate.ValidationErrors{
		"username": {"required": "username is required"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "username is required", result["username"]["required"])
}

func TestExpandMessageTokensSubstitutesSinglePathSegment(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {"required": "segment is ${1}"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "segment is monday", result["opening_times.monday.0.open"]["required"])
}

func TestExpandMessageTokensSubstitutesMultiplePathSegments(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {"required": "${1} needs an ${3}"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "monday needs an open", result["opening_times.monday.0.open"]["required"])
}

func TestExpandMessageTokensSubstitutesFirstSegmentWithZeroIndex(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {"required": "root is ${0}"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "root is opening_times", result["opening_times.monday.0.open"]["required"])
}

func TestExpandMessageTokensLeavesLiteralForOutOfRangePathIndex(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {"required": "missing ${9}"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "missing ${9}", result["opening_times.monday.0.open"]["required"])
}

func TestExpandMessageTokensSubstitutesFieldLookup(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {"required": "place ${field:place_id} is invalid"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{
		"place_id": "abc-123",
	})

	assert.Equal(t, "place abc-123 is invalid", result["opening_times.monday.0.open"]["required"])
}

func TestExpandMessageTokensLeavesLiteralForMissingFieldLookup(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {"required": "place ${field:place_id} is invalid"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "place ${field:place_id} is invalid", result["opening_times.monday.0.open"]["required"])
}

func TestExpandMessageTokensSubstitutesFieldLookupWithDottedKey(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.close": {"required": "value was ${field:opening_times.monday.0.open}"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{
		"opening_times.monday.0.open": "09:00",
	})

	assert.Equal(t, "value was 09:00", result["opening_times.monday.0.close"]["required"])
}

func TestExpandMessageTokensCombinesPathAndFieldTokens(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {"required": "place ${field:place_id}: ${1} needs an ${3}"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{
		"place_id": "abc-123",
	})

	assert.Equal(t, "place abc-123: monday needs an open", result["opening_times.monday.0.open"]["required"])
}

func TestExpandMessageTokensHandlesMultipleErrorsWithDifferentFieldPaths(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open":   {"required": "${1} needs an ${3}"},
		"opening_times.tuesday.0.close": {"required": "${1} needs an ${3}"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "monday needs an open", result["opening_times.monday.0.open"]["required"])
	assert.Equal(t, "tuesday needs an close", result["opening_times.tuesday.0.close"]["required"])
}

func TestExpandMessageTokensHandlesMultipleSlotsForOneField(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {
			"required": "${1} ${3} is required",
			"min":      "${1} ${3} is too short",
		},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "monday open is required", result["opening_times.monday.0.open"]["required"])
	assert.Equal(t, "monday open is too short", result["opening_times.monday.0.open"]["min"])
}

func TestExpandMessageTokensHandlesRepeatedTokens(t *testing.T) {
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {"required": "${1} and ${1} again"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "monday and monday again", result["opening_times.monday.0.open"]["required"])
}

func TestExpandMessageTokensDoesNotRecursivelyExpandSubstitutedValues(t *testing.T) {
	errors := validate.ValidationErrors{
		"some.field": {"required": "value is ${field:place_id}"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{
		"place_id": "literal ${0} should stay",
	})

	assert.Equal(t, "value is literal ${0} should stay", result["some.field"]["required"])
}

func TestExpandMessageTokensHandlesSingleSegmentFieldName(t *testing.T) {
	errors := validate.ValidationErrors{
		"place_id": {"required": "${0} failed"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{})

	assert.Equal(t, "place_id failed", result["place_id"]["required"])
}

func TestExpandMessageTokensLeavesMalformedTokensAlone(t *testing.T) {
	errors := validate.ValidationErrors{
		"a.b.c": {"required": "unclosed ${0 and ${field:x"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{
		"x": "y",
	})

	assert.Equal(t, "unclosed ${0 and ${field:x", result["a.b.c"]["required"])
}

func TestExpandMessageTokensOnlyLooksUpFieldValuesActuallyReferenced(t *testing.T) {
	// This test documents the two-phase behaviour: phase 1 scans all messages
	// to collect the set of ${field:X} keys, phase 2 resolves only those
	// against formValues. Unreferenced keys in formValues should not affect
	// output.
	errors := validate.ValidationErrors{
		"opening_times.monday.0.open": {"required": "place ${field:place_id}"},
	}

	result := validate.ExpandMessageTokens(errors, map[string]string{
		"place_id":      "abc-123",
		"unrelated_key": "should be ignored",
		"another":       "also ignored",
	})

	assert.Equal(t, "place abc-123", result["opening_times.monday.0.open"]["required"])
}
