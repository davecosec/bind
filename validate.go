// Package validate provides a dependency-free form/JSON validator built from
// named fields and composable rules. It accepts flat map[string]string input,
// returns per-field validation messages, and exposes type-coerced validated
// values that can be mapped into structs.
package validate

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/davecosec/bind/rulename"
	"github.com/davecosec/bind/rules"
)

type RuleName string

// Rule-name constants are re-exported from the rulename leaf package, which is
// the single source of truth shared with the rules subpackage. Existing code
// referencing validate.Required (etc.) keeps working unchanged.
const (
	IsTime             = rulename.IsTime
	TimeFormat         = rulename.TimeFormat
	Nullable           = rulename.Nullable
	Required           = rulename.Required
	Email              = rulename.Email
	Min                = rulename.Min
	Max                = rulename.Max
	IsString           = rulename.IsString
	IsArray            = rulename.IsArray
	IsObject           = rulename.IsObject
	HasKeys            = rulename.HasKeys
	IsNumeric          = rulename.IsNumeric
	IsFloat            = rulename.IsFloat
	IsInt              = rulename.IsInt
	IsAlphaNumeric     = rulename.IsAlphaNumeric
	IsAlphaNumericDash = rulename.IsAlphaNumericDash
	Regex              = rulename.Regex
	IsOneOf            = rulename.IsOneOf
	IsBool             = rulename.IsBool
	IsPassword         = rulename.IsPassword
	RequiredIf         = rulename.RequiredIf
	StartsWith         = rulename.StartsWith
	EndsWith           = rulename.EndsWith
	Contains           = rulename.Contains
)

type RuleList []string

var ruleList = RuleList{
	Nullable,
	Required,
	Email,
	Min,
	Max,
	IsString,
	IsArray,
	IsObject,
	HasKeys,
	IsNumeric,
	IsFloat,
	IsInt,
	IsAlphaNumeric,
	IsAlphaNumericDash,
	Regex,
	IsOneOf,
	IsTime,
	TimeFormat,
	IsBool,
	IsPassword,
	RequiredIf,
	StartsWith,
	EndsWith,
	Contains,
}

func (r *RuleList) HasRule(rule string) bool {
	for _, v := range *r {
		if rule == v {
			return true
		}
	}

	return false
}

type ok bool

type Fields []Field

func (f Fields) getFieldToValidate(field string) (Field, ok) {
	for i, _ := range f {
		if f[i].Name == field {
			return f[i], true
		}
	}

	return Field{}, false
}

type FieldValidationRules map[string]any
type HasRule bool

func (f FieldValidationRules) Has(name string) HasRule {
	for i, _ := range f {
		if i == name {
			return true
		}
	}

	return false
}

func (f FieldValidationRules) HasOneOf(names ...string) HasRule {
	for _, v := range names {
		if f.Has(v) {
			return true
		}
	}

	return false
}

type Field struct {
	Name          string
	Rules         FieldValidationRules
	CustomMessage string
}
type Messages []string
type Message string

// slot keys for failure modes that aren't 1:1 with a top-level rule name.
const (
	slotExists       = "_exists" // default "is a required field" for every validated field
	slotPwdMin       = "is_password.min"
	slotPwdNumber    = "is_password.number"
	slotPwdLetter    = "is_password.letter"
	slotPwdSpecial   = "is_password.special"
	slotHasKeyPrefix = "has_keys."
)

// ValidationErrors maps a field to its currently-active failure messages,
// keyed by the rule slot that produced them. Storing messages by rule slot
// (instead of by raw message string) lets validators clear an error without
// having to know the exact wording the pre-populate step used.
type ValidationErrors map[string]map[string]string

var messageTokenPattern = regexp.MustCompile(`\$\{([^}]+)\}`)

var (
	pwdNumberRegex  = regexp.MustCompile(`[0-9]`)
	pwdLetterRegex  = regexp.MustCompile(`[a-zA-Z]`)
	pwdSpecialRegex = regexp.MustCompile(`[!@#$%^&*(),.?":{}|<>]`)
)

// regexCache memoizes compiled patterns from the Regex rule. The pattern
// string is the key; values are *regexp.Regexp. Rule patterns are authored
// in code, so the keyspace is bounded and a plain sync.Map (no eviction) is
// fine.
var regexCache sync.Map

func compileCachedRegex(pattern string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(pattern); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	actual, _ := regexCache.LoadOrStore(pattern, re)
	return actual.(*regexp.Regexp), nil
}

// ExpandMessageTokens substitutes ${N} and ${field:key} tokens inside each
// validation message. ${N} resolves to the Nth dot-separated segment of the
// field path; ${field:key} resolves to formValues[key]. Tokens that cannot be
// resolved (out-of-range index, missing key, malformed syntax) are left as
// literal text. Substitution is single-pass — values pulled from formValues
// are not re-scanned for tokens.
func ExpandMessageTokens(errs ValidationErrors, formValues map[string]string) ValidationErrors {
	result := ValidationErrors{}
	for field, slots := range errs {
		segments := strings.Split(field, ".")
		newSlots := make(map[string]string, len(slots))
		for slot, msg := range slots {
			newSlots[slot] = messageTokenPattern.ReplaceAllStringFunc(msg, func(token string) string {
				inner := token[2 : len(token)-1]
				if strings.HasPrefix(inner, "field:") {
					key := inner[len("field:"):]
					if v, ok := formValues[key]; ok {
						return v
					}
					return token
				}
				idx, err := strconv.Atoi(inner)
				if err != nil {
					return token
				}
				if idx < 0 || idx >= len(segments) {
					return token
				}
				return segments[idx]
			})
		}
		result[field] = newSlots
	}
	return result
}

func (v ValidationErrors) addError(field string, slot string, message string) {
	if _, ok := v[field]; !ok {
		v[field] = map[string]string{}
	}
	v[field][slot] = message
}

func (v ValidationErrors) removeError(field string, slot string) {
	if msgs, ok := v[field]; ok {
		delete(msgs, slot)
	}
}

func (v ValidationErrors) clearErrors(field string) {
	delete(v, field)
}

func (v ValidationErrors) cleanup() {
	for k, msgs := range v {
		if len(msgs) == 0 {
			delete(v, k)
		}
	}
}

// MarshalJSON preserves the API contract: clients still see
// `map[string][]string`, even though we now key errors by rule slot internally.
func (v ValidationErrors) MarshalJSON() ([]byte, error) {
	flat := make(map[string][]string, len(v))
	for field, msgs := range v {
		if len(msgs) == 0 {
			continue
		}
		slots := make([]string, 0, len(msgs))
		for slot := range msgs {
			slots = append(slots, slot)
		}
		sort.Strings(slots)
		out := make([]string, 0, len(msgs))
		for _, slot := range slots {
			out = append(out, msgs[slot])
		}
		flat[field] = out
	}
	return json.Marshal(flat)
}

// prePopulateErrors seeds v with the error message every rule on the field
// would emit if it failed. Validation then proceeds by removing each slot
// when its rule passes; whatever remains at the end represents the actual
// failures.
func prePopulateErrors(v ValidationErrors, field Field) {
	fieldName := field.Name

	v.addError(fieldName, slotExists, fieldName+" is a required field")

	for ruleName, ruleRequirement := range field.Rules {
		switch ruleName {
		case Required:
			v.addError(fieldName, Required, fieldName+" is required")
		case Min:
			if field.Rules.HasOneOf(IsFloat, IsNumeric, IsInt) {
				r := ruleRequirementToFloat(ruleRequirement)
				v.addError(fieldName, Min, fieldName+" value is be bigger than "+string(rune(r)))
			} else {
				v.addError(fieldName, Min, fieldName+" is too short")
			}
		case Max:
			if field.Rules.HasOneOf(IsFloat, IsNumeric, IsInt) {
				r := ruleRequirementToFloat(ruleRequirement)
				v.addError(fieldName, Max, fieldName+" value is be bigger than "+string(rune(r)))
			} else {
				v.addError(fieldName, Max, fieldName+" is too long")
			}
		case IsArray:
			v.addError(fieldName, IsArray, fieldName+" is not an array")
		case IsObject:
			v.addError(fieldName, IsObject, fieldName+" is not an object")
		case IsInt:
			v.addError(fieldName, IsInt, fieldName+" is not an integer")
		case IsFloat:
			v.addError(fieldName, IsFloat, fieldName+" is not a float")
		case IsNumeric:
			v.addError(fieldName, IsNumeric, fieldName+" is not numeric")
		case Email:
			v.addError(fieldName, Email, fieldName+" is not a valid email")
		case IsAlphaNumeric:
			v.addError(fieldName, IsAlphaNumeric, fieldName+" is not alphanumeric")
		case IsAlphaNumericDash:
			v.addError(fieldName, IsAlphaNumericDash, fieldName+" is not alphanumeric or dash-separated")
		case Regex:
			v.addError(fieldName, Regex, fieldName+" is not alphanumeric")
		case IsOneOf:
			allowedValues, _ := ruleRequirement.([]string)
			v.addError(fieldName, IsOneOf, fieldName+" must be one of: "+strings.Join(allowedValues, ", "))
		case StartsWith:
			v.addError(fieldName, StartsWith, fieldName+" must start with "+fmt.Sprintf("%v", ruleRequirement))
		case EndsWith:
			v.addError(fieldName, EndsWith, fieldName+" must end with "+fmt.Sprintf("%v", ruleRequirement))
		case Contains:
			v.addError(fieldName, Contains, fieldName+" must contain "+fmt.Sprintf("%v", ruleRequirement))
		case IsBool:
			v.addError(fieldName, IsBool, fieldName+" must be true or false")
		case TimeFormat:
			v.addError(fieldName, TimeFormat, fieldName+" does not match required time format")
		case IsPassword:
			v.addError(fieldName, slotPwdMin, fieldName+" is too short")
			v.addError(fieldName, slotPwdNumber, fieldName+" must contain at least one number")
			v.addError(fieldName, slotPwdLetter, fieldName+" must contain at least one letter")
			v.addError(fieldName, slotPwdSpecial, fieldName+" must contain at least one special character")
		case HasKeys:
			keys, _ := ruleRequirement.([]string)
			for _, k := range keys {
				v.addError(fieldName, slotHasKeyPrefix+k, "Couldn't find key: '"+k+"' in "+fieldName)
			}
		}
	}

	// A field-level custom message overrides every populated slot. The slots
	// still exist (so individual rules can clear themselves as they pass);
	// only the user-visible text changes. Whichever slot survives validation
	// will surface the same custom string.
	if field.CustomMessage != "" {
		for slot := range v[fieldName] {
			v[fieldName][slot] = field.CustomMessage
		}
	}
}

func ruleRequirementToFloat(ruleRequirement any) float64 {
	if isInt(ruleRequirement) {
		return float64(ruleRequirement.(int))
	}
	if f, ok := ruleRequirement.(float64); ok {
		return f
	}
	return 0
}

func (v ValidationErrors) HasErrors() HasErrors {
	for _, msgs := range v {
		if len(msgs) > 0 {
			return true
		}
	}
	return false
}
func (v ValidationErrors) HasMessageFor(field string) HasErrors {
	if msgs, ok := v[field]; ok && len(msgs) > 0 {
		return true
	}

	return false
}

type HasErrors bool

func (v ValidationErrors) GetMessagesFor(field string) ([]string, HasErrors) {
	msgs, ok := v[field]
	if !ok || len(msgs) == 0 {
		return make([]string, 0), false
	}

	slots := make([]string, 0, len(msgs))
	for slot := range msgs {
		slots = append(slots, slot)
	}
	sort.Strings(slots)

	out := make([]string, 0, len(msgs))
	for _, slot := range slots {
		out = append(out, msgs[slot])
	}
	return out, true
}

func (v ValidationErrors) GetMessageFor(field string) (string, bool) {
	errMessages, _ := v.GetMessagesFor(field)

	if len(errMessages) == 0 {
		return "", false
	}

	return errMessages[0], true
}

func GetAllKeysThatBeginWith(key string) {

}
func NormaliseFormValues(formValues map[string][]string) map[string]string {
	normalisedFormValues := make(map[string]string)
	for k, v := range formValues {
		if strings.HasSuffix(k, "[]") {
			key, _ := strings.CutSuffix(k, "[]")
			for i, val := range v {
				newKey := dot(key) + "." + strconv.FormatInt(int64(i), 10)
				normalisedFormValues[newKey] = val
			}
			continue
		}

		if val, ok := formValues[k]; ok {
			normalisedFormValues[dot(k)] = val[0]
		} else {
			normalisedFormValues[dot(k)] = ""
		}

	}

	return normalisedFormValues
}

// F is the typed/compile-time-safe counterpart to R. Each rule is built with a
// constructor from the rules package (e.g. rules.Required(), rules.Min(3)),
// which avoids the stringly-typed rule syntax R parses. F produces the exact
// same Field as R does for the equivalent string form.
//
// A custom error message is field-level: if any rule carries a message (via
// rules.Rule.WithMessage), the last non-empty one becomes the Field's
// CustomMessage — mirroring R, which stores a single message per field.
func F(key string, fieldRules ...rules.Rule) Field {
	fieldValidationRules := make(FieldValidationRules)
	var customMessage string

	for _, r := range fieldRules {
		fieldValidationRules[r.Name] = r.Value
		if r.Message != "" {
			customMessage = r.Message
		}
	}

	return Field{
		Name:          key,
		Rules:         fieldValidationRules,
		CustomMessage: customMessage,
	}
}

func R(key string, rules []string, optional ...string) Field {

	fieldValidationRules := make(FieldValidationRules)
	var customMessage string
	for _, raw := range rules {
		v := raw
		// A rule definition may carry an optional custom error message,
		// delimited by ` |` ` (pipe+backtick) and a closing backtick, e.g.
		// "min:3|`too short`". The backtick is the real delimiter; the pipe
		// is a visual hinge so the message stands out from the rule value
		// (especially important when the rule value itself contains `|`,
		// like a regex alternation).
		if idx := strings.Index(v, "|`"); idx >= 0 {
			after := v[idx+2:]
			if closeIdx := strings.Index(after, "`"); closeIdx >= 0 {
				customMessage = after[:closeIdx]
				v = v[:idx]
			}
		}

		splitString := strings.SplitN(v, ":", 2)
		if len(splitString) > 2 {
			panic("when using string validation, validation rule should never have more than 1 :")
		}

		ruleName := splitString[0]

		ok := ruleList.HasRule(ruleName)
		if !ok {
			panic("Rule selected, '" + ruleName + "' does not exist in rule list")
		}

		if len(splitString) == 1 {
			fieldValidationRules[ruleName] = true
			continue
		}

		ruleValuesString := splitString[1]
		ruleValues := strings.Split(ruleValuesString, ",")

		if ruleName == HasKeys {
			fieldValidationRules[ruleName] = ruleValues
			continue
		}

		// required_if compares against string form values; skip the int/float
		// coercion R() normally applies so "3" stays "3" (not int(3)).
		if ruleName == RequiredIf {
			fieldValidationRules[ruleName] = ruleValues
			continue
		}

		// single value for the rule, i.e. min_length = 3 or should_have= "blah"
		if len(ruleValues) == 1 {
			fieldValidationRules[ruleName] = returnCorrectValueType(ruleValues[0])
			continue
		}

		// edge case is a regex which may contain any character, we have to assume that if
		// we have the regex keyword, that it will be the full string after it
		if ruleName == "regex" {
			fieldValidationRules[ruleName] = returnCorrectValueType(ruleValues[0])
			continue
		}

		// check for array of values
		if len(ruleValues) > 1 {
			fieldValidationRules[ruleName] = ruleValues
			continue
		}
	}
	// loop over required,
	// get what's what, and split the string
	// apply it to the field value

	return Field{
		Name:          key,
		Rules:         fieldValidationRules,
		CustomMessage: customMessage,
	}
}

func returnCorrectValueType(s string) any {
	if isStringAnInt(s) {
		val, _ := strconv.Atoi(s)
		return val
	}

	if isStringAFloat(s) {
		val, _ := strconv.ParseFloat(s, 64)
		return val
	}

	return s
}

func isStringAnInt(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

func isStringAFloat(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

var (
	alphanumericRegex     = regexp.MustCompile("^[a-zA-Z0-9]+$")
	alphanumericDashRegex = regexp.MustCompile("^[a-zA-Z0-9-]+$")
	emailRegex            = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

// ruleTypes records the field type(s) each rule is defined for. Lifecycle
// rules (required, nullable, required_if) are legal on every type and are
// handled before dispatch, so they are deliberately not listed here.
var ruleTypes = map[string][]string{
	Email:              {"string"},
	IsString:           {"string"},
	IsAlphaNumeric:     {"string"},
	IsAlphaNumericDash: {"string"},
	Regex:              {"string"},
	IsOneOf:            {"string"},
	IsPassword:         {"string"},
	StartsWith:         {"string"},
	EndsWith:           {"string"},
	Contains:           {"string"},
	Min:                {"string", "number", "array"},
	Max:                {"string", "number", "array"},
	IsNumeric:          {"number"},
	IsFloat:            {"number"},
	IsInt:              {"number"},
	IsArray:            {"array"},
	IsObject:           {"object"},
	HasKeys:            {"object"},
	IsTime:             {"time"},
	TimeFormat:         {"time"},
	IsBool:             {"bool"},
}

// panicWrongRuleType makes a rule that is unknown to the active validator a
// loud configuration error instead of a silent pass. The message separates a
// known rule used on the wrong field type from a rule that is not recognised
// at all, and names the type(s) the rule is defined for.
// assertFieldRuleTypes verifies every rule on a field against the field type
// implied by its dispatch markers. It runs before any data-dependent
// branching, so a misconfigured rule panics even when the field is absent.
func assertFieldRuleTypes(field Field) {
	fieldType := "string"
	switch {
	case bool(field.Rules.HasOneOf(IsBool)):
		fieldType = "bool"
	case bool(field.Rules.HasOneOf(IsArray)):
		fieldType = "array"
	case bool(field.Rules.HasOneOf(IsTime)):
		fieldType = "time"
	case bool(field.Rules.HasOneOf(IsObject)):
		fieldType = "object"
	case bool(field.Rules.HasOneOf(IsNumeric, IsFloat, IsInt)):
		fieldType = "number"
	}

	for ruleName := range field.Rules {
		switch ruleName {
		case Required, Nullable, RequiredIf:
			continue
		}

		definedFor, known := ruleTypes[ruleName]
		if !known {
			panic(fmt.Sprintf("validate: rule %q is unknown; it cannot be used on field %q", ruleName, field.Name))
		}

		applicable := false
		for _, t := range definedFor {
			if t == fieldType {
				applicable = true
				break
			}
		}
		if !applicable {
			panic(fmt.Sprintf(
				"validate: rule %q is known, but it is defined for %s fields, not for %s field %q",
				ruleName, strings.Join(definedFor, "/"), fieldType, field.Name,
			))
		}
	}
}

func panicWrongRuleType(ruleName, fieldName, fieldType string) {
	definedFor, known := ruleTypes[ruleName]
	if !known {
		panic(fmt.Sprintf("validate: rule %q is unknown; it cannot be used on field %q", ruleName, fieldName))
	}
	panic(fmt.Sprintf(
		"validate: rule %q is known, but it is defined for %s fields, not for %s field %q",
		ruleName, strings.Join(definedFor, "/"), fieldType, fieldName,
	))
}

func isAlphanumeric(s string) bool {
	return alphanumericRegex.MatchString(s)
}

func isAlphanumericDash(s string) bool {
	return alphanumericDashRegex.MatchString(s)
}

func ExpandKeyValueKeys(fields []Field) Fields {
	result := Fields{}
	for _, f := range fields {
		for _, name := range expandBraceSets(f.Name) {
			result = append(result, Field{
				Name:          name,
				Rules:         cloneRules(f.Rules),
				CustomMessage: f.CustomMessage,
			})
		}
	}
	return result
}

func expandBraceSets(s string) []string {
	results := []string{""}
	i := 0
	for i < len(s) {
		if s[i] == '{' {
			end := strings.Index(s[i:], "}")
			if end == -1 {
				for j := range results {
					results[j] += s[i:]
				}
				return results
			}
			parts := strings.Split(s[i+1:i+end], ",")
			for j := range parts {
				parts[j] = strings.TrimSpace(parts[j])
			}
			next := make([]string, 0, len(results)*len(parts))
			for _, r := range results {
				for _, p := range parts {
					next = append(next, r+p)
				}
			}
			results = next
			i += end + 1
			continue
		}
		next := s[i : i+1]
		if brace := strings.IndexByte(s[i:], '{'); brace > 0 {
			next = s[i : i+brace]
			i += brace
		} else {
			next = s[i:]
			i = len(s)
		}
		for j := range results {
			results[j] += next
		}
	}
	return results
}

func cloneRules(r FieldValidationRules) FieldValidationRules {
	out := make(FieldValidationRules, len(r))
	for k, v := range r {
		out[k] = v
	}
	return out
}

func ExpandWildcardKeys(formValues map[string]string, fieldValidationRules []Field) []Field {

	splitFieldFormValues := make(map[string][]string)
	for k, _ := range formValues {
		splitFieldFormValues[k] = strings.Split(k, ".")
	}

	saveRule := make(map[string]FieldValidationRules)
	var newFieldValidationRules []Field
	splitRuleFieldValues := make(map[string][]string)
	for _, v := range fieldValidationRules {
		// find the rule

		if !strings.Contains(v.Name, "*") {
			// leave the fields that don't have a wildcard and just put them in the new field validation rules thingy
			newFieldValidationRules = append(newFieldValidationRules, v)
			continue
		}

		s := strings.Split(v.Name, ".")

		// loop over each thingy with an asterix
		splitRuleFieldValues[v.Name] = s
		saveRule[v.Name] = v.Rules

	}

	storage := make(map[string][]string)
	match := true
	for k, v := range splitRuleFieldValues {
		for _, p := range splitFieldFormValues {
			// the rule key(v) needs to be shorter than the actual incoming key (p)
			// BUT NOT IF ITS A HAS KEYS
			if len(v) > len(p) && saveRule[k].Has(HasKeys) == false {
				continue
			}
			match = true
			buildKey := ""
			for i, keyFormSegment := range p {
				if i == 0 {
					buildKey = keyFormSegment
				} else {
					buildKey = buildKey + "." + keyFormSegment
				}

				if v[i] != keyFormSegment && v[i] != "*" {
					match = false
					break
				}

				if (len(v) - 1) == i {
					if v[i] == "*" {
						break
					}
					//match = false
					break
				}
			}

			if match {
				storage[k] = append(storage[k], buildKey)
			}
		}
	}

	// remove duplicate keys as wildcards can pick up and fail early on certain things
	for k, v := range storage {
		seen := make(map[string]bool)
		var unique []string

		for _, val := range v {
			if !seen[val] {
				seen[val] = true
				unique = append(unique, val)
			}
		}
		storage[k] = unique
	}

	for _, v := range fieldValidationRules {
		if _, ok := storage[v.Name]; !ok {
			continue
		}

		for _, o := range storage[v.Name] {
			newFieldValidationRules = append(newFieldValidationRules,
				Field{
					Name:          o,
					Rules:         v.Rules,
					CustomMessage: v.CustomMessage,
				})
		}
	}

	return newFieldValidationRules
}

func isInt(value any) bool {
	switch value.(type) {
	case int, int8, int16, int32, int64:
		return true
	case uint, uint8, uint16, uint32, uint64:
		return true // include unsigned integers
	default:
		return false
	}
}

type ValidatedFields map[string]any

type Validator struct {
	ValidationMessages ValidationErrors
	ValidatedFields    ValidatedFields
}

func (v *Validator) ToMap() map[string]any {
	nested := make(map[string]any)

	for key, value := range v.ValidatedFields {
		parts := strings.Split(key, ".")
		current := nested

		for i, part := range parts {
			if i == len(parts)-1 {
				current[part] = value
			} else {
				if _, exists := current[part]; !exists {
					current[part] = make(map[string]any)
				}
				current = current[part].(map[string]any)
			}
		}
	}

	// Convert maps with continuous integer keys to arrays
	return convertMapsToArrays(nested).(map[string]any)
}

func convertMapsToArrays(data any) any {
	switch v := data.(type) {
	case map[string]any:
		// First, recursively process all nested values
		for key, value := range v {
			v[key] = convertMapsToArrays(value)
		}

		// Check if this map should be converted to an array
		if shouldConvertToArray(v) {
			return convertMapToArray(v)
		}
		return v
	case []any:
		// Process array elements recursively
		for i, item := range v {
			v[i] = convertMapsToArrays(item)
		}
		return v
	default:
		return data
	}
}

func shouldConvertToArray(m map[string]any) bool {
	if len(m) == 0 {
		return false
	}

	// Extract all keys and try to parse them as integers
	var indices []int
	for key := range m {
		if idx, err := strconv.Atoi(key); err == nil && idx >= 0 {
			indices = append(indices, idx)
		} else {
			// If any key is not a non-negative integer, it's not an array
			return false
		}
	} // Sort indices to check for continuity
	sort.Ints(indices)

	// Check if indices start at 0 and are continuous
	if len(indices) == 0 || indices[0] != 0 {
		return false
	}

	for i := 1; i < len(indices); i++ {
		if indices[i] != indices[i-1]+1 {
			return false
		}
	}

	return true
}

func convertMapToArray(m map[string]any) []any {
	// Get sorted integer keys
	var keys []int
	for key := range m {
		if idx, err := strconv.Atoi(key); err == nil {
			keys = append(keys, idx)
		}
	}
	sort.Ints(keys)

	// Create array with values in correct order
	result := make([]any, len(keys))
	for i, key := range keys {
		result[i] = m[strconv.Itoa(key)]
	}

	return result
}

func Validate(
	formValues map[string]string,
	fieldValidationRules ...Field,
) (Validator, error) {
	validationErrors := ValidationErrors{}

	braceExpandedFieldValidationRules := ExpandKeyValueKeys(fieldValidationRules)
	expandedFieldValidationRules := ExpandWildcardKeys(formValues, braceExpandedFieldValidationRules)

	for _, fieldValidateRule := range expandedFieldValidationRules {
		assertFieldRuleTypes(fieldValidateRule)
	}

	for _, fieldValidateRule := range expandedFieldValidationRules {
		prePopulateErrors(validationErrors, fieldValidateRule)
	}

	for _, fieldValidateRule := range expandedFieldValidationRules {

		fieldName := fieldValidateRule.Name

		hasRequiredIf := fieldValidateRule.Rules.Has(RequiredIf)
		requiredIfTriggered := false
		if hasRequiredIf {
			if args, ok := fieldValidateRule.Rules[RequiredIf].([]string); ok && len(args) >= 2 {
				otherField := args[0]
				matchValues := args[1:]
				if otherValue, exists := formValues[otherField]; exists && otherValue != "" {
					for _, mv := range matchValues {
						if otherValue == mv {
							requiredIfTriggered = true
							break
						}
					}
				}
			}
		}

		fieldValue, keyExists := formValues[fieldName]
		// Arrays and objects are represented by child keys (tags.0,
		// variants.0.sku, attributes.color), so their container key is usually
		// absent even when data is present.
		hasChildData := false
		if fieldValidateRule.Rules.HasOneOf(IsObject, IsArray) {
			prefix := fieldName + "."
			for k := range formValues {
				if strings.HasPrefix(k, prefix) {
					hasChildData = true
					break
				}
			}
		}
		fieldMissing := !keyExists && !hasChildData
		fieldEmpty := fieldMissing || (keyExists && fieldValue == "")

		// if the rule does not have the required field name
		if !keyExists && fieldValidateRule.Rules.HasOneOf(IsObject, IsArray) == false {
			if hasRequiredIf {
				if requiredIfTriggered {
					msg := fieldName + " is required"
					if fieldValidateRule.CustomMessage != "" {
						msg = fieldValidateRule.CustomMessage
					}
					validationErrors[fieldName] = map[string]string{RequiredIf: msg}
					continue
				}
				validationErrors.clearErrors(fieldName)
				continue
			}

			if fieldValidateRule.Rules.Has(Nullable) {
				validationErrors.clearErrors(fieldName)
				continue
			}

			msg := fieldName + " is a required field"
			if fieldValidateRule.CustomMessage != "" {
				msg = fieldValidateRule.CustomMessage
			}
			validationErrors[fieldName] = map[string]string{slotExists: msg}
			continue
		}

		validationErrors.removeError(fieldName, slotExists)

		// required_if takes precedence over nullable so it cannot be silently
		// suppressed when the condition is met.
		if hasRequiredIf {
			if requiredIfTriggered {
				if fieldEmpty {
					msg := fieldName + " is required"
					if fieldValidateRule.CustomMessage != "" {
						msg = fieldValidateRule.CustomMessage
					}
					validationErrors[fieldName] = map[string]string{RequiredIf: msg}
					continue
				}
			} else {
				if fieldEmpty {
					validationErrors.clearErrors(fieldName)
					continue
				}
			}
		}

		if fieldValidateRule.Rules.Has(Nullable) {
			if fieldEmpty {
				validationErrors.clearErrors(fieldName)
				continue
			}
		}

		// Elevated `required` handling. If the value is empty, this is the
		// only error worth reporting — the other rules can't say anything
		// meaningful about an absent value, so we wipe them. If the value
		// is present, the rule has passed; clear its slot and let the
		// remaining rules judge the content.
		if fieldValidateRule.Rules.Has(Required) {
			if fieldEmpty {
				msg := fieldName + " is required"
				if fieldValidateRule.CustomMessage != "" {
					msg = fieldValidateRule.CustomMessage
				}
				validationErrors[fieldName] = map[string]string{Required: msg}
				continue
			}
			validationErrors.removeError(fieldName, Required)
		}

		if fieldValidateRule.Rules.HasOneOf(IsBool) {
			_, err := validateBool(fieldValidateRule, formValues, fieldName, validationErrors)
			if err != nil {
				return Validator{}, err
			}
			continue
		}

		// check here first if IsArray, IsInt, IsFloat/IsNumeric, IsString/IsAlphaNumeric,
		// the intention is to treat everything as a string unless
		// define otherwise it also changes the behaviour
		// of things like 'min/max' this check
		// can be run first, then appropriate
		// rules after
		if fieldValidateRule.Rules.HasOneOf(IsArray) {
			_, err := validateArray(fieldValidateRule, formValues, fieldName, validationErrors)
			if err != nil {
				return Validator{}, err
			}
			continue
		}

		if fieldValidateRule.Rules.HasOneOf(IsTime) {
			_, err := validateTime(fieldValidateRule, formValues, fieldName, validationErrors)
			if err != nil {
				return Validator{}, err
			}
			continue
		}

		if fieldValidateRule.Rules.HasOneOf(IsObject) {
			_, err := validateObject(fieldValidateRule, formValues, fieldName, validationErrors)
			if err != nil {
				return Validator{}, err
			}
			continue
		}

		if fieldValidateRule.Rules.HasOneOf(IsNumeric, IsFloat, IsInt) {
			_, err := validateNumber(fieldValidateRule, formValues, fieldName, validationErrors)
			if err != nil {
				return Validator{}, err
			}
			continue
		}

		_, err := validateString(fieldValidateRule, formValues, fieldName, validationErrors)
		if err != nil {
			return Validator{}, err
		}
	}

	validationErrors.cleanup()

	if validationErrors.HasErrors() {
		return Validator{
			ValidationMessages: validationErrors,
			ValidatedFields:    nil,
		}, nil
	}

	validatedFields := getValidatedFields(formValues, expandedFieldValidationRules)

	return Validator{
		ValidationMessages: validationErrors,
		ValidatedFields:    validatedFields,
	}, nil
}

func getValidatedFields(normalisedFormValues map[string]string, expandedFieldValidationRules []Field) map[string]any {
	validatedFields := make(map[string]any)
	for fieldKey, fieldValue := range normalisedFormValues {
		for _, v := range expandedFieldValidationRules {
			if v.Name == fieldKey {
				if v.Rules.HasOneOf(IsBool) {
					if fieldValue == "false" || fieldValue == "0" {
						validatedFields[fieldKey] = false
						break
					} else {
						validatedFields[fieldKey] = true
					}
				} else if v.Rules.HasOneOf(IsInt) {
					if val, err := strconv.ParseInt(fieldValue, 10, 64); err == nil {
						validatedFields[fieldKey] = val
					} else {
						validatedFields[fieldKey] = fieldValue
					}
				} else if v.Rules.HasOneOf(IsFloat, IsNumeric) {
					if val, err := strconv.ParseFloat(fieldValue, 64); err == nil {
						validatedFields[fieldKey] = val
					} else {
						validatedFields[fieldKey] = fieldValue
					}
				} else if v.Rules.HasOneOf(IsTime) {
					if timeFormat, ok := v.Rules[TimeFormat]; ok {
						if parsedTime, err := time.Parse(timeFormat.(string), fieldValue); err == nil {
							validatedFields[fieldKey] = parsedTime
						} else {
							validatedFields[fieldKey] = fieldValue
						}
					} else {
						validatedFields[fieldKey] = fieldValue
					}
				} else {
					validatedFields[fieldKey] = fieldValue
				}

				break
			}

			if v.Rules.HasOneOf(HasKeys) {
				arrayKeys, ok := v.Rules[HasKeys]
				if !ok {
					continue
				}

				if reflect.TypeOf(arrayKeys) == reflect.TypeOf([]string{}) {
					for _, arraykey := range arrayKeys.([]string) {
						// if a key was specifically validate to be of a specific type
						// it would have been validated in the loop above.
						// This is for when the item is a key of an
						// array and is simply required to exist using HasKeys
						if v.Name+"."+arraykey == fieldKey {
							validatedFields[fieldKey] = fieldValue
							break
						}
					}
				}

			}
		}
	}

	return validatedFields
}

func validateBool(fieldValidateRule Field, normalisedFormValues map[string]string, fieldName string, validationErrors ValidationErrors) (ValidationErrors, error) {
	for ruleName, _ := range fieldValidateRule.Rules {
		switch ruleName {
		case IsBool:
			val := normalisedFormValues[fieldName]
			if val == "true" || val == "false" || val == "1" || val == "0" {
				validationErrors.removeError(fieldName, IsBool)
			}
			break
		case Required, Nullable, RequiredIf:
			continue
		default:
			panicWrongRuleType(ruleName, fieldName, "bool")
		}
	}
	return validationErrors, nil
}

func validateTime(fieldValidateRule Field, normalisedFormValues map[string]string, fieldName string, validationErrors ValidationErrors) (ValidationErrors, error) {
	for ruleName, ruleRequirement := range fieldValidateRule.Rules {
		switch ruleName {
		case TimeFormat:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			timeFormat, ok := ruleRequirement.(string)
			if !ok {
				validationErrors.addError(fieldName, TimeFormat, fieldName+" time format must be a string")
				break
			}

			_, err := time.Parse(timeFormat, formFieldValue)
			if err == nil {
				validationErrors.removeError(fieldName, TimeFormat)
			}
			break
		case IsTime, Required, Nullable, RequiredIf:
			continue
		default:
			panicWrongRuleType(ruleName, fieldName, "time")
		}
	}
	return validationErrors, nil
}

func validateString(fieldValidateRule Field, normalisedFormValues map[string]string, fieldName string, validationErrors ValidationErrors) (ValidationErrors, error) {
	for ruleName, ruleRequirement := range fieldValidateRule.Rules {
		switch ruleName {
		case IsString:
			continue
		case Email:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if emailRegex.MatchString(formFieldValue) {
				validationErrors.removeError(fieldName, Email)
			}
			break
		case Required, Nullable, RequiredIf:
			continue
		case Regex:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			re, err := compileCachedRegex(ruleRequirement.(string))
			if err != nil {
				return ValidationErrors{}, fmt.Errorf("invalid regex for %s: %w", fieldName, err)
			}
			if re.MatchString(formFieldValue) {
				validationErrors.removeError(fieldName, Regex)
			}

			break
		case IsPassword:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			r := ruleRequirement.(int)
			if len(formFieldValue) >= r {
				validationErrors.removeError(fieldName, slotPwdMin)
			}

			hasNumber := pwdNumberRegex.MatchString(formFieldValue)
			hasLetter := pwdLetterRegex.MatchString(formFieldValue)
			hasSpecial := pwdSpecialRegex.MatchString(formFieldValue)

			if hasNumber {
				validationErrors.removeError(fieldName, slotPwdNumber)
			}
			if hasLetter {
				validationErrors.removeError(fieldName, slotPwdLetter)
			}
			if hasSpecial {
				validationErrors.removeError(fieldName, slotPwdSpecial)
			}
			break
		case IsAlphaNumeric:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if isAlphanumeric(formFieldValue) {
				validationErrors.removeError(fieldName, IsAlphaNumeric)
			}

			break
		case IsAlphaNumericDash:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if isAlphanumericDash(formFieldValue) {
				validationErrors.removeError(fieldName, IsAlphaNumericDash)
			}

			break
		case Min:
			formFieldValue, ok := normalisedFormValues[fieldName]

			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			r := ruleRequirement.(int)

			if len(formFieldValue) >= r {
				validationErrors.removeError(fieldName, Min)
			}
			break
		case Max:
			formFieldValue, ok := normalisedFormValues[fieldName]

			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}
			r := ruleRequirement.(int)
			if len(formFieldValue) <= r {
				validationErrors.removeError(fieldName, Max)
			}
			break
		case IsOneOf:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			allowedValues := ruleRequirement.([]string)
			if slices.Contains(allowedValues, formFieldValue) {
				validationErrors.removeError(fieldName, IsOneOf)
			}

			break
		case StartsWith:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if strings.HasPrefix(formFieldValue, fmt.Sprintf("%v", ruleRequirement)) {
				validationErrors.removeError(fieldName, StartsWith)
			}

			break
		case EndsWith:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if strings.HasSuffix(formFieldValue, fmt.Sprintf("%v", ruleRequirement)) {
				validationErrors.removeError(fieldName, EndsWith)
			}

			break
		case Contains:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if strings.Contains(formFieldValue, fmt.Sprintf("%v", ruleRequirement)) {
				validationErrors.removeError(fieldName, Contains)
			}

			break

		default:
			panicWrongRuleType(ruleName, fieldName, "string")
		}

	}
	return nil, nil
}

func validateNumber(fieldValidateRule Field, normalisedFormValues map[string]string, fieldName string, validationErrors ValidationErrors) (ValidationErrors, error) {

	for ruleName, ruleRequirement := range fieldValidateRule.Rules {
		switch ruleName {
		case Required, Nullable, RequiredIf:
			continue
		case IsInt:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if isStringAnInt(formFieldValue) {
				validationErrors.removeError(fieldName, IsInt)
			}
			break
		case IsFloat:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if isStringAFloat(formFieldValue) {
				validationErrors.removeError(fieldName, IsFloat)
			}
			break
		case IsNumeric:
			formFieldValue, ok := normalisedFormValues[fieldName]
			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if isStringAFloat(formFieldValue) {
				validationErrors.removeError(fieldName, IsNumeric)
			}
			break
		case Min:
			formFieldValue, ok := normalisedFormValues[fieldName]

			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if fieldValidateRule.Rules.HasOneOf(IsFloat, IsNumeric) {
				var r float64
				if isInt(ruleRequirement) {
					r = float64(ruleRequirement.(int))
				} else {
					r = ruleRequirement.(float64)
				}

				ffv, err := strconv.ParseFloat(formFieldValue, 64)
				if err != nil {
					break
				}

				if ffv >= r {
					validationErrors.removeError(fieldName, Min)
					break
				}
			}

			if fieldValidateRule.Rules.HasOneOf(IsInt) {
				if !isInt(ruleRequirement) {
					return ValidationErrors{}, errors.New("Cannot use float as limit for an int value")
				}

				r := ruleRequirement.(int)
				ffv, err := strconv.ParseInt(formFieldValue, 10, strconv.IntSize)
				if err != nil {
					break
				}

				if int(ffv) >= r {
					validationErrors.removeError(fieldName, Min)
					break
				}
			}

			break
		case Max:
			formFieldValue, ok := normalisedFormValues[fieldName]

			if !ok {
				return ValidationErrors{}, errors.New("couldn't find value " + fieldName)
			}

			if fieldValidateRule.Rules.HasOneOf(IsFloat, IsNumeric) {
				var r float64
				if isInt(ruleRequirement) {
					r = float64(ruleRequirement.(int))
				} else {
					r = ruleRequirement.(float64)
				}
				ffv, err := strconv.ParseFloat(formFieldValue, 64)
				if err != nil {
					break
				}

				if ffv <= r {
					validationErrors.removeError(fieldName, Max)
					break
				}
			}

			if fieldValidateRule.Rules.HasOneOf(IsInt) {

				if !isInt(ruleRequirement) {
					return ValidationErrors{}, errors.New("Cannot use float as limit for an int value")
				}

				r := ruleRequirement.(int)
				ffv, err := strconv.ParseInt(formFieldValue, 10, strconv.IntSize)
				if err != nil {
					break
				}

				if int(ffv) <= r {
					validationErrors.removeError(fieldName, Max)
					break
				}
			}
			break

		default:
			panicWrongRuleType(ruleName, fieldName, "number")
		}

	}
	return nil, nil
}

func validateObject(fieldValidateRule Field, normalisedFormValues map[string]string, fieldName string, validationErrors ValidationErrors) (ValidationErrors, error) {

	for ruleName, ruleRequirement := range fieldValidateRule.Rules {
		switch ruleName {
		case IsObject:
			isObject := false
			for k, _ := range normalisedFormValues {
				if strings.HasPrefix(k, fieldName+".") {
					isObject = true
					break
				}
			}

			if isObject {
				validationErrors.removeError(fieldName, IsObject)
			}

			break
		case HasKeys:
			r := ruleRequirement.([]string)

			for _, v := range r {
				found := false
				for k, _ := range normalisedFormValues {
					if strings.HasPrefix(k, fieldName+"."+v) {
						found = true
					}
				}

				if found {
					validationErrors.removeError(fieldName, slotHasKeyPrefix+v)
				}
			}

			break
		case Nullable:
			// Nullable only relaxes missing/empty values, which are handled
			// before dispatch. With a value present it is a no-op here.
			continue
		case Required, RequiredIf:
			continue
		default:
			panicWrongRuleType(ruleName, fieldName, "object")
		}
	}
	return nil, nil
}

func validateArray(
	fieldValidateRule Field,
	normalisedFormValues map[string]string,
	fieldName string,
	validationErrors ValidationErrors,
) (ValidationErrors, error) {

	// Array entries may be scalars (tags.0) or objects with several child
	// keys (variants.0.sku, variants.0.price). Count each top-level index once
	// so nested object arrays behave like arrays of items, not arrays of keys.
	collectIndices := func() ([]int64, bool, bool) {
		seen := make(map[int64]bool)
		indices := make([]int64, 0)

		for k := range normalisedFormValues {
			if !strings.HasPrefix(k, fieldName+".") {
				continue
			}

			key := strings.TrimPrefix(k, fieldName+".")
			stringIndex := strings.Split(key, ".")[0]

			if !isStringAnInt(stringIndex) {
				return nil, true, false
			}

			index, err := strconv.ParseInt(stringIndex, 10, bits.UintSize)
			if err != nil {
				return nil, true, false
			}

			if !seen[index] {
				seen[index] = true
				indices = append(indices, index)
			}
		}

		return indices, len(indices) > 0, true
	}

	for ruleName, ruleRequirement := range fieldValidateRule.Rules {
		switch ruleName {
		case Required, Nullable, RequiredIf:
			continue
		case IsArray:
			indices, hasFoundOne, isValid := collectIndices()
			if !hasFoundOne {
				continue
			}

			if isValid {
				slices.Sort(indices)
				for k, v := range indices {
					if int64(k) != v {
						isValid = false
						break
					}
				}
			}

			if isValid {
				validationErrors.removeError(fieldName, IsArray)
			}

			continue
		case Min:
			indices, _, isValid := collectIndices()
			if !isValid {
				continue
			}

			r := ruleRequirement.(int)
			if len(indices) >= r {
				validationErrors.removeError(fieldName, Min)
			}
			continue
		case Max:
			indices, _, isValid := collectIndices()
			if !isValid {
				continue
			}

			r := ruleRequirement.(int)
			if len(indices) <= r {
				validationErrors.removeError(fieldName, Max)
			}
			continue

		default:
			panicWrongRuleType(ruleName, fieldName, "array")
		}
	}
	return nil, nil
}

// undot converts dot notation (e.g., "user.name") to array notation (e.g., "user[name]")
func undot(input string) string {
	parts := strings.Split(input, ".")
	if len(parts) < 2 {
		return input // Return as-is if no dots
	}

	result := parts[0]
	for i := 1; i < len(parts); i++ {
		result += "[" + parts[i] + "]"
	}

	return result
}

// dot converts array notation (e.g., "user[name]") to dot notation (e.g., "user.name")
func dot(input string) string {
	// Remove all [ characters
	input = strings.ReplaceAll(input, "[", ".")
	// Remove all ] characters
	input = strings.ReplaceAll(input, "]", "")
	return input
}

func FlattenMap(data map[string]any) map[string]string {
	flattened := make(map[string]string)

	var flatten func(prefix string, v any)
	flatten = func(prefix string, v any) {
		rv := reflect.ValueOf(v)
		if !rv.IsValid() {
			if prefix != "" {
				flattened[prefix] = ""
			}
			return
		}

		switch rv.Kind() {
		case reflect.Map:
			// Only handle maps with string keys
			for _, mk := range rv.MapKeys() {
				if mk.Kind() != reflect.String {
					continue
				}
				k := mk.String()
				newPrefix := k
				if prefix != "" {
					newPrefix = prefix + "." + k
				}
				flatten(newPrefix, rv.MapIndex(mk).Interface())
			}
		case reflect.Slice, reflect.Array:
			for i := 0; i < rv.Len(); i++ {
				idx := strconv.Itoa(i)
				newPrefix := idx
				if prefix != "" {
					newPrefix = prefix + "." + idx
				}
				flatten(newPrefix, rv.Index(i).Interface())
			}
		default:
			if prefix != "" {
				flattened[prefix] = fmt.Sprintf("%v", v)
			}
		}
	}

	flatten("", data)
	return flattened
}

func joinKey(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func createDottedMap(s string) map[string]bool {
	result := make(map[string]bool)
	parts := strings.Split(s, ".")

	for i := 1; i <= len(parts); i++ {
		key := strings.Join(parts[:i], ".")
		result[key] = true
	}

	return result
}

func FirstError(validationErrors ValidationErrors, field string) string {
	msg, _ := validationErrors.GetMessageFor(field)
	return msg
}

// CaseEnum selects which naming convention Map uses to translate a struct
// field name into a ValidatedFields lookup key.
type CaseEnum int

const (
	Snake CaseEnum = iota
	Pascal
	Any
)

type mapOptions struct {
	caseMode CaseEnum
}

// MapOption configures a call to Validator.Map.
type MapOption func(*mapOptions)

// UseCase selects the naming convention used to derive lookup keys from
// struct field names. Struct tags are not consulted: mapping is driven only by
// field names, nesting and the selected case convention.
func UseCase(c CaseEnum) MapOption {
	return func(o *mapOptions) {
		o.caseMode = c
	}
}

// Or groups several struct-pointer branches that represent alternative
// shapes the validated data might fit. Map walks the branches in order and
// populates the first one whose mapped fields are all present in
// ValidatedFields, recording the chosen branch so Matched can return it.
type Or struct {
	branches []any
	matched  any
}

func NewOr(branches ...any) *Or {
	return &Or{branches: branches}
}

func (o *Or) Matched() any {
	return o.matched
}

// Map populates the supplied targets from ValidatedFields. Each target is
// either a struct pointer or an *Or grouping struct-pointer branches. See
// the validate_map_test.go file for the full contract.
func (v *Validator) Map(targets []any, opts ...MapOption) {
	if v.ValidatedFields == nil {
		panic("validate: Map called with nil ValidatedFields — check HasErrors first")
	}

	options := mapOptions{caseMode: Snake}
	for _, opt := range opts {
		opt(&options)
	}

	for _, target := range targets {
		if or, ok := target.(*Or); ok {
			matched := false
			for _, branch := range or.branches {
				if branchCovered(branch, v.ValidatedFields, options.caseMode, "") {
					populateStruct(branch, v.ValidatedFields, options.caseMode, "")
					or.matched = branch
					matched = true
					break
				}
			}
			if !matched {
				panic("validate: no Or branch matched the validated fields")
			}
			continue
		}
		populateStruct(target, v.ValidatedFields, options.caseMode, "")
	}
}

// fieldLookupKeys returns the candidate ValidatedFields keys for a struct
// field. A nil/empty result means the field should be skipped (unexported).
// prefix is the dotted path of the parent struct, derived from field names as
// Map recurses (e.g. "seller" inside a nested Seller struct).
func fieldLookupKeys(field reflect.StructField, caseMode CaseEnum, prefix string) []string {
	if !field.IsExported() {
		return nil
	}

	var keys []string
	switch caseMode {
	case Pascal:
		keys = []string{field.Name}
	case Any:
		keys = []string{field.Name, toSnakeCase(field.Name)}
	default:
		keys = []string{toSnakeCase(field.Name)}
	}

	if prefix != "" {
		for i := range keys {
			keys[i] = prefix + "." + keys[i]
		}
	}
	return keys
}

func isNestedStruct(fieldVal reflect.Value) bool {
	return fieldVal.Kind() == reflect.Struct && fieldVal.Type() != reflect.TypeOf(time.Time{})
}

func toSnakeCase(s string) string {
	var out strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				prev := rune(s[i-1])
				nextIsLower := i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z'
				prevIsLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
				prevIsUpper := prev >= 'A' && prev <= 'Z'
				if prevIsLowerOrDigit || (prevIsUpper && nextIsLower) {
					out.WriteByte('_')
				}
			}
			out.WriteRune(r + 32)
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

func branchCovered(branch any, validated ValidatedFields, caseMode CaseEnum, prefix string) bool {
	rv := reflect.ValueOf(branch).Elem()
	rt := rv.Type()
	for i := 0; i < rt.NumField(); i++ {
		keys := fieldLookupKeys(rt.Field(i), caseMode, prefix)
		if len(keys) == 0 {
			continue
		}
		fieldVal := rv.Field(i)
		if isNestedStruct(fieldVal) {
			if !branchCovered(fieldVal.Addr().Interface(), validated, caseMode, keys[0]) {
				return false
			}
			continue
		}
		if !keyPresent(fieldVal, keys, validated) {
			return false
		}
	}
	return true
}

func keyPresent(fieldVal reflect.Value, keys []string, validated ValidatedFields) bool {
	for _, k := range keys {
		if _, ok := validated[k]; ok {
			return true
		}
		if fieldVal.Kind() == reflect.Slice {
			prefix := k + "."
			for vk := range validated {
				if strings.HasPrefix(vk, prefix) {
					return true
				}
			}
		}
	}
	return false
}

func populateStruct(target any, validated ValidatedFields, caseMode CaseEnum, prefix string) {
	rv := reflect.ValueOf(target).Elem()
	rt := rv.Type()
	for i := 0; i < rt.NumField(); i++ {
		fieldVal := rv.Field(i)
		keys := fieldLookupKeys(rt.Field(i), caseMode, prefix)
		if len(keys) == 0 {
			continue
		}
		if isNestedStruct(fieldVal) {
			populateStruct(fieldVal.Addr().Interface(), validated, caseMode, keys[0])
			continue
		}
		if fieldVal.Kind() == reflect.Slice {
			for _, k := range keys {
				if assignSliceField(fieldVal, k, validated) {
					break
				}
			}
			continue
		}
		for _, k := range keys {
			if val, ok := validated[k]; ok {
				assignScalarField(fieldVal, val)
				break
			}
		}
	}
}

func assignSliceField(fieldVal reflect.Value, prefix string, validated ValidatedFields) bool {
	type indexed struct {
		idx int
		val any
	}
	var items []indexed
	keyPrefix := prefix + "."
	for k, val := range validated {
		if !strings.HasPrefix(k, keyPrefix) {
			continue
		}
		rest := strings.TrimPrefix(k, keyPrefix)
		idxStr := strings.SplitN(rest, ".", 2)[0]
		idx, err := strconv.Atoi(idxStr)
		if err != nil {
			continue
		}
		items = append(items, indexed{idx, val})
	}
	if len(items) == 0 {
		return false
	}
	sort.Slice(items, func(i, j int) bool { return items[i].idx < items[j].idx })

	elemType := fieldVal.Type().Elem()
	slice := reflect.MakeSlice(fieldVal.Type(), len(items), len(items))
	for i, it := range items {
		vv := reflect.ValueOf(it.val)
		if !vv.IsValid() {
			continue
		}
		switch {
		case vv.Type().AssignableTo(elemType):
			slice.Index(i).Set(vv)
		case vv.Type().ConvertibleTo(elemType):
			slice.Index(i).Set(vv.Convert(elemType))
		default:
			panic(fmt.Sprintf("validate: cannot assign %s to slice element of type %s", vv.Type(), elemType))
		}
	}
	fieldVal.Set(slice)
	return true
}

func assignScalarField(fieldVal reflect.Value, val any) {
	vv := reflect.ValueOf(val)
	if !vv.IsValid() {
		return
	}
	ft := fieldVal.Type()
	switch {
	case vv.Type().AssignableTo(ft):
		fieldVal.Set(vv)
	case isNumericKind(vv.Kind()) && isNumericKind(fieldVal.Kind()) && vv.Type().ConvertibleTo(ft):
		fieldVal.Set(vv.Convert(ft))
	default:
		panic(fmt.Sprintf("validate: cannot assign %s to field of type %s", vv.Type(), ft))
	}
}

func isNumericKind(k reflect.Kind) bool {
	switch k {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return true
	}
	return false
}
