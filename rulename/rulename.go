// Package rulename holds the canonical rule-name strings shared between the
// validate package and its rules subpackage. It exists purely to break the
// import cycle: validate.F consumes rules.Rule (so validate imports rules),
// which means rules cannot import validate back to reach these constants.
// Keeping them in this dependency-free leaf package lets both sides reference
// one source of truth.
package rulename

const (
	IsTime             = "is_time"               // causes it to be converted to a time.Time component on map
	TimeFormat         = "time_format"           // define the time format
	Nullable           = "nullable"              // allows incoming key to be nullable
	Required           = "required"              // checks to see if a value is set for the key
	Email              = "email"                 // checks if the incoming value is an email address
	Min                = "min"                   // for array, it's min length, for a string, min length, for a numeric value, min size
	Max                = "max"                   // for array, it's max length, for a string, max length, for a numeric value, max size
	IsString           = "is_string"             // checks if the incoming value is a string
	IsArray            = "is_array"              // checks if the incoming key is an array
	IsObject           = "is_object"             // checks if is object
	HasKeys            = "has_keys"              // checks if the incoming key has the specified array keys
	IsNumeric          = "is_numeric"            // checks if the incoming value is numeric, float or int
	IsFloat            = "is_float"              // checks if the incoming value is a float
	IsInt              = "is_int"                // checks if the incoming value is an integer
	IsAlphaNumeric     = "is_alpha_numeric"      // checks if the incoming value is alphanumeric
	IsAlphaNumericDash = "is_alpha_numeric_dash" // checks if the incoming value is alphanumeric or/and has dashes
	Regex              = "regex"                 // pattern matches to regex
	IsOneOf            = "is_one_of"             // checks if the incoming value is one of a set of values
	IsBool             = "is_bool"               // checks if the incoming value is a boolean
	IsPassword         = "is_password"           // checks if the incoming value is a password
	RequiredIf         = "required_if"           // field is required when another field equals one of the given values
	StartsWith         = "starts_with"           // checks the value begins with the given prefix
	EndsWith           = "ends_with"             // checks the value ends with the given suffix
	Contains           = "contains"              // checks the value contains the given substring
)
