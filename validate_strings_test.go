package validate_test

import (
	"github.com/davecosec/bind"
	"testing"

	"github.com/stretchr/testify/assert"
)

// These tests describe the expected behavior of two new string rules:
//
//	"starts_with:<prefix>"   the value must begin with <prefix>
//	"ends_with:<suffix>"     the value must end with <suffix>
//
// Both are string rules — they operate on the raw form value (everything is
// treated as a string unless is_int/is_float/is_array/etc. says otherwise), so
// they compose with is_string. Matching is case-sensitive and byte-exact: no
// trimming, no case folding. A prefix/suffix equal to the whole value passes
// (a string starts and ends with itself).
//
// Presence semantics follow the rest of the package: an absent/empty value is
// only an error when `required` (or a triggered required_if) is in the chain;
// `nullable` lets empty pass. starts_with / ends_with only constrain the shape
// of a value that IS present.
//
// NOTE: these are red TDD tests — the rules are not implemented yet.

// ---------- starts_with: happy path ----------

func TestStartsWith_MatchingPrefix_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"sku": "PRD-001"},
		validate.R("sku", []string{"is_string", "starts_with:PRD-"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestStartsWith_PrefixEqualsWholeValue_Passes(t *testing.T) {
	// A string starts with itself.
	v, _ := validate.Validate(
		map[string]string{"sku": "PRD-"},
		validate.R("sku", []string{"starts_with:PRD-"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestStartsWith_SingleCharPrefix_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"handle": "@john"},
		validate.R("handle", []string{"starts_with:@"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- starts_with: failure path ----------

func TestStartsWith_NonMatchingPrefix_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"sku": "XYZ-001"},
		validate.R("sku", []string{"starts_with:PRD-"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestStartsWith_PrefixPresentButNotAtStart_Fails(t *testing.T) {
	// The prefix appears later in the string — must be at index 0.
	v, _ := validate.Validate(
		map[string]string{"sku": "001-PRD-"},
		validate.R("sku", []string{"starts_with:PRD-"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestStartsWith_CaseSensitive_Fails(t *testing.T) {
	// "prd-001" does not start with "PRD-" — no case folding.
	v, _ := validate.Validate(
		map[string]string{"sku": "prd-001"},
		validate.R("sku", []string{"starts_with:PRD-"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestStartsWith_LeadingWhitespace_Fails(t *testing.T) {
	// No trimming: a leading space means the value does not start with "PRD-".
	v, _ := validate.Validate(
		map[string]string{"sku": " PRD-001"},
		validate.R("sku", []string{"starts_with:PRD-"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- starts_with: presence interaction ----------

func TestStartsWith_EmptyValue_WithNullable_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"sku": ""},
		validate.R("sku", []string{"nullable", "starts_with:PRD-"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestStartsWith_EmptyValue_WithRequired_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"sku": ""},
		validate.R("sku", []string{"required", "starts_with:PRD-"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- starts_with: messages ----------

func TestStartsWith_ErrorMessageMentionsField(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"sku": "XYZ-001"},
		validate.R("sku", []string{"starts_with:PRD-"}),
	)
	msgs, has := v.ValidationMessages.GetMessagesFor("sku")
	assert.True(t, bool(has))
	assert.NotEmpty(t, msgs)
	assert.Contains(t, msgs[0], "sku")
}

func TestStartsWith_CustomMessageHonored(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"sku": "XYZ-001"},
		validate.R("sku", []string{"starts_with:PRD-|`sku must use the PRD- prefix`"}),
	)
	msgs, _ := v.ValidationMessages.GetMessagesFor("sku")
	assert.Equal(t, "sku must use the PRD- prefix", msgs[0])
}

// ---------- ends_with: happy path ----------

func TestEndsWith_MatchingSuffix_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"file": "report.csv"},
		validate.R("file", []string{"is_string", "ends_with:.csv"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestEndsWith_SuffixEqualsWholeValue_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"file": ".csv"},
		validate.R("file", []string{"ends_with:.csv"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- ends_with: failure path ----------

func TestEndsWith_NonMatchingSuffix_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"file": "report.txt"},
		validate.R("file", []string{"ends_with:.csv"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestEndsWith_SuffixPresentButNotAtEnd_Fails(t *testing.T) {
	// The suffix appears earlier in the string — must be at the very end.
	v, _ := validate.Validate(
		map[string]string{"file": "report.csv.bak"},
		validate.R("file", []string{"ends_with:.csv"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestEndsWith_CaseSensitive_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"file": "report.CSV"},
		validate.R("file", []string{"ends_with:.csv"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestEndsWith_TrailingWhitespace_Fails(t *testing.T) {
	// No trimming: a trailing space means the value does not end with ".csv".
	v, _ := validate.Validate(
		map[string]string{"file": "report.csv "},
		validate.R("file", []string{"ends_with:.csv"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- ends_with: presence interaction ----------

func TestEndsWith_EmptyValue_WithNullable_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"file": ""},
		validate.R("file", []string{"nullable", "ends_with:.csv"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestEndsWith_EmptyValue_WithRequired_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"file": ""},
		validate.R("file", []string{"required", "ends_with:.csv"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- ends_with: messages ----------

func TestEndsWith_ErrorMessageMentionsField(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"file": "report.txt"},
		validate.R("file", []string{"ends_with:.csv"}),
	)
	msgs, has := v.ValidationMessages.GetMessagesFor("file")
	assert.True(t, bool(has))
	assert.NotEmpty(t, msgs)
	assert.Contains(t, msgs[0], "file")
}

func TestEndsWith_CustomMessageHonored(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"file": "report.txt"},
		validate.R("file", []string{"ends_with:.csv|`file must be a .csv`"}),
	)
	msgs, _ := v.ValidationMessages.GetMessagesFor("file")
	assert.Equal(t, "file must be a .csv", msgs[0])
}

// ---------- starts_with + ends_with combined on one field ----------

func TestStartsAndEndsWith_BothSatisfied_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"ref": "PRD-001.csv"},
		validate.R("ref", []string{"is_string", "starts_with:PRD-", "ends_with:.csv"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestStartsAndEndsWith_OnlyPrefixSatisfied_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"ref": "PRD-001.txt"},
		validate.R("ref", []string{"starts_with:PRD-", "ends_with:.csv"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestStartsAndEndsWith_OnlySuffixSatisfied_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"ref": "XYZ-001.csv"},
		validate.R("ref", []string{"starts_with:PRD-", "ends_with:.csv"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- ValidatedFields output ----------

func TestStartsWith_Passing_ValueInValidatedFields(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"sku": "PRD-001"},
		validate.R("sku", []string{"is_string", "starts_with:PRD-"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
	assert.Equal(t, "PRD-001", v.ValidatedFields["sku"])
}

// These tests describe the expected behavior of a third string rule:
//
//	"contains:<substring>"   the value must contain <substring> somewhere within it
//
// Like starts_with / ends_with it is a string rule that operates on the raw
// form value, so it composes with is_string. Matching is case-sensitive and
// byte-exact: no trimming, no case folding. The substring may appear at the
// start, the middle, or the end — position does not matter, only presence. A
// substring equal to the whole value passes (a string contains itself).
//
// Presence semantics follow the rest of the package: an absent/empty value is
// only an error when `required` (or a triggered required_if) is in the chain;
// `nullable` lets empty pass. contains only constrains the shape of a value
// that IS present.
//
// NOTE: these are red TDD tests — the rule is not implemented yet.

// ---------- contains: happy path ----------

func TestContains_SubstringInMiddle_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"email": "john.doe@example.com"},
		validate.R("email", []string{"is_string", "contains:@"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestContains_SubstringAtStart_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"sku": "PRD-001"},
		validate.R("sku", []string{"contains:PRD"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestContains_SubstringAtEnd_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"file": "report.csv"},
		validate.R("file", []string{"contains:.csv"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestContains_SubstringEqualsWholeValue_Passes(t *testing.T) {
	// A string contains itself.
	v, _ := validate.Validate(
		map[string]string{"tag": "internal"},
		validate.R("tag", []string{"contains:internal"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestContains_MultiCharSubstring_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"path": "/var/log/app.log"},
		validate.R("path", []string{"contains:/log/"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- contains: failure path ----------

func TestContains_SubstringAbsent_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"email": "john.doe-example.com"},
		validate.R("email", []string{"contains:@"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestContains_CaseSensitive_Fails(t *testing.T) {
	// "INTERNAL" does not contain "internal" — no case folding.
	v, _ := validate.Validate(
		map[string]string{"tag": "INTERNAL"},
		validate.R("tag", []string{"contains:internal"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestContains_PartialOverlapNotContiguous_Fails(t *testing.T) {
	// The characters of "abc" are all present but not as a contiguous run.
	v, _ := validate.Validate(
		map[string]string{"code": "a-b-c"},
		validate.R("code", []string{"contains:abc"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

func TestContains_WhitespaceMatters_Fails(t *testing.T) {
	// No trimming: the value has no space, so it does not contain "b c".
	v, _ := validate.Validate(
		map[string]string{"name": "abc"},
		validate.R("name", []string{"contains:b c"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- contains: presence interaction ----------

func TestContains_EmptyValue_WithNullable_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"email": ""},
		validate.R("email", []string{"nullable", "contains:@"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestContains_EmptyValue_WithRequired_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"email": ""},
		validate.R("email", []string{"required", "contains:@"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- contains: messages ----------

func TestContains_ErrorMessageMentionsField(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"email": "john.doe-example.com"},
		validate.R("email", []string{"contains:@"}),
	)
	msgs, has := v.ValidationMessages.GetMessagesFor("email")
	assert.True(t, bool(has))
	assert.NotEmpty(t, msgs)
	assert.Contains(t, msgs[0], "email")
}

func TestContains_CustomMessageHonored(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"email": "john.doe-example.com"},
		validate.R("email", []string{"contains:@|`email must contain an @ sign`"}),
	)
	msgs, _ := v.ValidationMessages.GetMessagesFor("email")
	assert.Equal(t, "email must contain an @ sign", msgs[0])
}

// ---------- contains: composition with other string rules ----------

func TestContains_CombinedWithStartsAndEndsWith_BothSatisfied_Passes(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"ref": "PRD-001.csv"},
		validate.R("ref", []string{"is_string", "starts_with:PRD-", "contains:001", "ends_with:.csv"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
}

func TestContains_CombinedWithEndsWith_OnlyEndsWithSatisfied_Fails(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"ref": "XYZ-999.csv"},
		validate.R("ref", []string{"contains:001", "ends_with:.csv"}),
	)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))
}

// ---------- contains: ValidatedFields output ----------

func TestContains_Passing_ValueInValidatedFields(t *testing.T) {
	v, _ := validate.Validate(
		map[string]string{"email": "john.doe@example.com"},
		validate.R("email", []string{"is_string", "contains:@"}),
	)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))
	assert.Equal(t, "john.doe@example.com", v.ValidatedFields["email"])
}
