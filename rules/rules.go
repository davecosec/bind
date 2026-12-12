// Package rules provides typed, compile-time-safe constructors for the
// validation rules consumed by validate.F. Each constructor returns a Rule
// carrying the rule name, its value and an optional field-level custom error
// message (set via WithMessage). The rule name strings are kept identical to
// the constants in the validate package so that validate.F produces the exact
// same validate.Field as the string-based validate.R for the equivalent rule.
//
// Rule names come from the rulename leaf package, the single source of truth
// shared with validate (importing validate directly would create a cycle,
// since validate.F consumes rules.Rule).
package rules

import "github.com/davecosec/bind/rulename"

// Numeric constrains the value accepted by Min and Max to integer and floating
// point kinds, preserving the caller's concrete type (an int stays an int, a
// float64 stays a float64) so the resulting validate.Field matches the
// string-based form exactly.
type Numeric interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 |
		~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 |
		~float32 | ~float64
}

// Rule is a single validation rule produced by one of the constructors below.
// Name is the rule's key, Value is its requirement (true for boolean rules, a
// number, a string, or a []string), and Message is an optional custom error
// message. Message is field-level: when several rules are stacked on one
// field, the last non-empty message wins (matching validate.R, which stores a
// single CustomMessage per field).
type Rule struct {
	Name    string
	Value   any
	Message string
}

// WithMessage attaches a custom error message to the rule and returns the
// updated Rule. The message is surfaced at the field level on the resulting
// validate.Field.
func (r Rule) WithMessage(message string) Rule {
	r.Message = message
	return r
}

// Required marks the field as required — a value must be present and non-empty.
func Required() Rule { return Rule{Name: rulename.Required, Value: true} }

// Nullable allows the incoming value to be empty/absent.
func Nullable() Rule { return Rule{Name: rulename.Nullable, Value: true} }

// RequiredIf marks the field as required when otherField equals any of the
// given values. The value is stored as a []string of [otherField, values...],
// matching the uncoerced slice that the string form R("required_if:f,a,b")
// produces — required_if compares against string form values, so no int/float
// coercion is applied.
func RequiredIf(otherField string, values ...string) Rule {
	return Rule{Name: rulename.RequiredIf, Value: append([]string{otherField}, values...)}
}

// Email checks that the value is an email address.
func Email() Rule { return Rule{Name: rulename.Email, Value: true} }

// Min sets the minimum bound: minimum length for strings/arrays, minimum size
// for numeric values.
func Min[T Numeric](v T) Rule { return Rule{Name: rulename.Min, Value: v} }

// Max sets the maximum bound: maximum length for strings/arrays, maximum size
// for numeric values.
func Max[T Numeric](v T) Rule { return Rule{Name: rulename.Max, Value: v} }

// IsString checks that the value is a string.
func IsString() Rule { return Rule{Name: rulename.IsString, Value: true} }

// IsArray checks that the value is an array.
func IsArray() Rule { return Rule{Name: rulename.IsArray, Value: true} }

// IsObject checks that the value is an object.
func IsObject() Rule { return Rule{Name: rulename.IsObject, Value: true} }

// HasKeys checks that the object contains each of the given keys.
func HasKeys(keys ...string) Rule { return Rule{Name: rulename.HasKeys, Value: keys} }

// IsNumeric checks that the value is numeric (int or float).
func IsNumeric() Rule { return Rule{Name: rulename.IsNumeric, Value: true} }

// IsFloat checks that the value is a float.
func IsFloat() Rule { return Rule{Name: rulename.IsFloat, Value: true} }

// IsInt checks that the value is an integer.
func IsInt() Rule { return Rule{Name: rulename.IsInt, Value: true} }

// IsAlphaNumeric checks that the value is alphanumeric.
func IsAlphaNumeric() Rule { return Rule{Name: rulename.IsAlphaNumeric, Value: true} }

// IsAlphaNumericDash checks that the value is alphanumeric and/or contains dashes.
func IsAlphaNumericDash() Rule { return Rule{Name: rulename.IsAlphaNumericDash, Value: true} }

// Regex checks that the value matches the given pattern.
func Regex(pattern string) Rule { return Rule{Name: rulename.Regex, Value: pattern} }

// IsOneOf checks that the value is one of the given values.
func IsOneOf(values ...string) Rule { return Rule{Name: rulename.IsOneOf, Value: values} }

// IsBool checks that the value is a boolean.
func IsBool() Rule { return Rule{Name: rulename.IsBool, Value: true} }

// IsPassword checks that the value is a password of at least the given length.
func IsPassword(minLength int) Rule { return Rule{Name: rulename.IsPassword, Value: minLength} }

// StartsWith checks that the value begins with the given prefix.
func StartsWith(prefix string) Rule { return Rule{Name: rulename.StartsWith, Value: prefix} }

// EndsWith checks that the value ends with the given suffix.
func EndsWith(suffix string) Rule { return Rule{Name: rulename.EndsWith, Value: suffix} }

// Contains checks that the value contains the given substring.
func Contains(substring string) Rule { return Rule{Name: rulename.Contains, Value: substring} }

// IsTime causes the value to be parsed into a time component.
func IsTime() Rule { return Rule{Name: rulename.IsTime, Value: true} }

// TimeFormat defines the time format used to parse a time value.
func TimeFormat(format string) Rule { return Rule{Name: rulename.TimeFormat, Value: format} }
