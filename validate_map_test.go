package validate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// These tests define the contract for Validator.Map and its companion Or
// type. None of this is implemented yet — the tests pin down the API
// shape so the implementation can follow.
//
// API expected:
//
//   v.Map(targets []any, opts ...MapOption)
//
// Targets are passed as a single slice (each entry is either a *Struct or
// a *Or). Options are package-level functions that return a MapOption:
//
//   UseCase(Snake)   // "AdminToken" -> "admin_token"
//   UseCase(Pascal)  // "AdminToken" -> "AdminToken"  (verbatim, case-sensitive)
//   UseCase(Any)     // tries Pascal then snake_case; first matching key wins
//
// Snake/Pascal/Any are typed values of CaseEnum.
//
// Lookup keys come from exported field names and nesting only. Struct tags
// are ignored entirely.
//
// Or holds multiple struct pointer branches; Map picks the first branch
// whose mapped fields are all present in ValidatedFields and stores it
// for Matched().
//
// Map panics (programmer bug, not runtime failure) when:
//   - ValidatedFields is nil (caller didn't check HasErrors)
//   - A validated value can't be assigned to its destination field
//   - No Or branch's fields are all covered by the validated data

func mustValidate(t *testing.T, formValues map[string]string, rules ...Field) Validator {
	t.Helper()
	v, err := Validate(formValues, rules...)
	assert.NoError(t, err)
	assert.False(t, bool(v.ValidationMessages.HasErrors()), "expected no validation errors, got: %v", v.ValidationMessages)
	return v
}

// ---------- UseCase(Snake) ----------

func TestMap_Snake_SingleWord(t *testing.T) {
	type User struct {
		Name  string
		Email string
	}

	v := mustValidate(t,
		map[string]string{"name": "John Doe", "email": "john.doe@example.com"},
		R("name", []string{"is_string"}),
		R("email", []string{"email"}),
	)

	var u User
	v.Map([]any{&u}, UseCase(Snake))

	assert.Equal(t, "John Doe", u.Name)
	assert.Equal(t, "john.doe@example.com", u.Email)
}

func TestMap_Snake_PascalCaseToSnake(t *testing.T) {
	type User struct {
		AdminToken   string
		EmailAddress string
	}

	v := mustValidate(t,
		map[string]string{
			"admin_token":   "abc123",
			"email_address": "john.doe@example.com",
		},
		R("admin_token", []string{"is_string"}),
		R("email_address", []string{"is_string"}),
	)

	var u User
	v.Map([]any{&u}, UseCase(Snake))

	assert.Equal(t, "abc123", u.AdminToken)
	assert.Equal(t, "john.doe@example.com", u.EmailAddress)
}

func TestMap_Snake_BasicTypes(t *testing.T) {
	type Row struct {
		Name          string
		StockQuantity int64
		Score         float64
		Active        bool
	}

	v := mustValidate(t,
		map[string]string{
			"name":           "John Doe",
			"stock_quantity": "42",
			"score":          "9.5",
			"active":         "true",
		},
		R("name", []string{"is_string"}),
		R("stock_quantity", []string{"is_int"}),
		R("score", []string{"is_float"}),
		R("active", []string{"is_bool"}),
	)

	var row Row
	v.Map([]any{&row}, UseCase(Snake))

	assert.Equal(t, "John Doe", row.Name)
	assert.Equal(t, int64(42), row.StockQuantity)
	assert.Equal(t, 9.5, row.Score)
	assert.Equal(t, true, row.Active)
}

// ---------- UseCase(Pascal) ----------

func TestMap_Pascal_UsesFieldNameVerbatim(t *testing.T) {
	type Row struct {
		Name       string
		AdminToken string
	}

	v := mustValidate(t,
		map[string]string{
			"Name":       "John Doe",
			"AdminToken": "abc123",
		},
		R("Name", []string{"is_string"}),
		R("AdminToken", []string{"is_string"}),
	)

	var row Row
	v.Map([]any{&row}, UseCase(Pascal))

	assert.Equal(t, "John Doe", row.Name)
	assert.Equal(t, "abc123", row.AdminToken)
}

func TestMap_Pascal_IsCaseSensitive(t *testing.T) {
	type Row struct {
		Name string
	}

	// Validated key is lowercase "name"; Pascal mode looks for "Name".
	// No match means the field stays zero.
	v := mustValidate(t,
		map[string]string{"name": "John Doe"},
		R("name", []string{"is_string"}),
	)

	var row Row
	v.Map([]any{&row}, UseCase(Pascal))

	assert.Equal(t, "", row.Name)
}

// ---------- UseCase(Any) ----------
//
// Any tries the field name verbatim (Pascal) and then snake_case,
// and uses whichever key actually exists in ValidatedFields. Useful
// when the form keys came from a mixed-style source or you're not
// sure which convention upstream uses.

func TestMap_Any_MatchesSnakeKey(t *testing.T) {
	type Row struct {
		AdminToken string
	}

	v := mustValidate(t,
		map[string]string{"admin_token": "abc123"},
		R("admin_token", []string{"is_string"}),
	)

	var row Row
	v.Map([]any{&row}, UseCase(Any))

	assert.Equal(t, "abc123", row.AdminToken)
}

func TestMap_Any_MatchesPascalKey(t *testing.T) {
	type Row struct {
		AdminToken string
	}

	v := mustValidate(t,
		map[string]string{"AdminToken": "abc123"},
		R("AdminToken", []string{"is_string"}),
	)

	var row Row
	v.Map([]any{&row}, UseCase(Any))

	assert.Equal(t, "abc123", row.AdminToken)
}

func TestMap_Any_MixedKeyStyles(t *testing.T) {
	type Row struct {
		Name       string
		AdminToken string
	}

	// Form happens to mix styles. Any matches whichever exists.
	v := mustValidate(t,
		map[string]string{
			"Name":        "John Doe",
			"admin_token": "abc123",
		},
		R("Name", []string{"is_string"}),
		R("admin_token", []string{"is_string"}),
	)

	var row Row
	v.Map([]any{&row}, UseCase(Any))

	assert.Equal(t, "John Doe", row.Name)
	assert.Equal(t, "abc123", row.AdminToken)
}

// ---------- nested structs without tags ----------

func TestMap_NestedStructs_WithoutTags(t *testing.T) {
	type Seller struct {
		Email  string
		Handle string
	}
	type Product struct {
		Title string
		Price float64
	}
	type Checkout struct {
		Seller  Seller
		Product Product
	}

	v := mustValidate(t,
		map[string]string{
			"seller.email":  "john.doe@example.com",
			"seller.handle": "john-doe",
			"product.title": "Trail Runner Jacket",
			"product.price": "89.99",
		},
		R("seller.email", []string{"required", "email"}),
		R("seller.handle", []string{"required", "is_string"}),
		R("product.title", []string{"required", "is_string"}),
		R("product.price", []string{"required", "is_float"}),
	)

	var checkout Checkout
	v.Map([]any{&checkout}, UseCase(Snake))

	assert.Equal(t, "john.doe@example.com", checkout.Seller.Email)
	assert.Equal(t, "john-doe", checkout.Seller.Handle)
	assert.Equal(t, "Trail Runner Jacket", checkout.Product.Title)
	assert.Equal(t, 89.99, checkout.Product.Price)
}

// ---------- numeric coercion, time, slice ----------

func TestMap_NumericConversion(t *testing.T) {
	type Box struct {
		StockQuantity int     // validated as int64; struct wants int
		Ratio         float32 // validated as float64; struct wants float32
	}

	v := mustValidate(t,
		map[string]string{"stock_quantity": "7", "ratio": "0.25"},
		R("stock_quantity", []string{"is_int"}),
		R("ratio", []string{"is_float"}),
	)

	var b Box
	v.Map([]any{&b}, UseCase(Snake))

	assert.Equal(t, 7, b.StockQuantity)
	assert.Equal(t, float32(0.25), b.Ratio)
}

func TestMap_TimeField(t *testing.T) {
	type Event struct {
		At time.Time
	}

	v := mustValidate(t,
		map[string]string{"at": "2026-05-25"},
		R("at", []string{"required", "is_time", "time_format:2006-01-02"}),
	)

	var e Event
	v.Map([]any{&e}, UseCase(Snake))

	assert.Equal(t, 2026, e.At.Year())
	assert.Equal(t, time.Month(5), e.At.Month())
	assert.Equal(t, 25, e.At.Day())
}

func TestMap_SliceFromIsArray(t *testing.T) {
	type Doc struct {
		Tags []string
	}

	v := mustValidate(t,
		map[string]string{
			"tags.0": "go",
			"tags.1": "validation",
			"tags.2": "structs",
		},
		R("tags", []string{"is_array"}),
		R("tags.*", []string{"is_string"}),
	)

	var d Doc
	v.Map([]any{&d}, UseCase(Snake))

	assert.Equal(t, []string{"go", "validation", "structs"}, d.Tags)
}

// ---------- missing keys ----------

func TestMap_MissingKeyLeavesZeroValue(t *testing.T) {
	type User struct {
		Name     string
		Nickname string
	}

	v := mustValidate(t,
		map[string]string{"name": "John Doe", "nickname": ""},
		R("name", []string{"is_string"}),
		R("nickname", []string{"nullable", "is_string"}),
	)

	var u User
	v.Map([]any{&u}, UseCase(Snake))

	assert.Equal(t, "John Doe", u.Name)
	assert.Equal(t, "", u.Nickname)
}

// ---------- Or ----------

func TestMap_Or_FirstBranchWins(t *testing.T) {
	type User struct {
		Name  string
		Email string
	}
	type Admin struct {
		Name       string
		Email      string
		AdminToken string
	}

	v := mustValidate(t,
		map[string]string{"name": "John Doe", "email": "john.doe@example.com"},
		R("name", []string{"required", "is_string"}),
		R("email", []string{"required", "email"}),
	)

	u, a := &User{}, &Admin{}
	or := NewOr(u, a)
	v.Map([]any{or}, UseCase(Snake))

	assert.Same(t, u, or.Matched())
	assert.Equal(t, "John Doe", u.Name)
	assert.Equal(t, "john.doe@example.com", u.Email)
	assert.Equal(t, "", a.Name, "admin branch should not have been populated")
}

func TestMap_Or_SkipsBranchWithMissingField(t *testing.T) {
	type User struct {
		Name       string
		Email      string
		AdminToken string
	}
	type Admin struct {
		Name  string
		Email string
	}

	// admin_token is not in the validated data, so the first branch
	// can't be fully covered. The second branch matches.
	v := mustValidate(t,
		map[string]string{"name": "John Doe", "email": "john.doe@example.com"},
		R("name", []string{"required", "is_string"}),
		R("email", []string{"required", "email"}),
	)

	u, a := &User{}, &Admin{}
	or := NewOr(u, a)
	v.Map([]any{or}, UseCase(Snake))

	assert.Same(t, a, or.Matched())
	assert.Equal(t, "John Doe", a.Name)
	assert.Equal(t, "john.doe@example.com", a.Email)
}

func TestMap_Or_PascalMode_FirstBranchWins(t *testing.T) {
	type Lower struct {
		Name string
	}
	type Upper struct {
		Name string
	}

	v := mustValidate(t,
		map[string]string{"Name": "John Doe"},
		R("Name", []string{"is_string"}),
	)

	l, u := &Lower{}, &Upper{}
	or := NewOr(l, u)
	v.Map([]any{or}, UseCase(Pascal))

	// Both branches cover "Name"; Or picks the first one.
	assert.Same(t, l, or.Matched())
	assert.Equal(t, "John Doe", l.Name)
}

func TestMap_Or_NoBranchMatches_Panics(t *testing.T) {
	type A struct {
		X string
	}
	type B struct {
		Y string
	}

	v := mustValidate(t,
		map[string]string{"z": "hello"},
		R("z", []string{"is_string"}),
	)

	or := NewOr(&A{}, &B{})
	assert.Panics(t, func() {
		v.Map([]any{or}, UseCase(Snake))
	})
}

// ---------- mixed targets ----------

func TestMap_MixedTargets(t *testing.T) {
	type User struct {
		Name string
	}
	type Address struct {
		City string
	}

	v := mustValidate(t,
		map[string]string{"name": "John Doe", "city": "London"},
		R("name", []string{"required", "is_string"}),
		R("city", []string{"required", "is_string"}),
	)

	u, addr := &User{}, &Address{}
	or := NewOr(u)
	v.Map([]any{or, addr}, UseCase(Snake))

	assert.Same(t, u, or.Matched())
	assert.Equal(t, "John Doe", u.Name)
	assert.Equal(t, "London", addr.City)
}

// ---------- required_if ----------
//
// required_if makes a field required when another field equals a specific
// value. From Map's perspective, this matters because:
//   - If required_if triggered and the field is present → field is in
//     ValidatedFields and should map normally.
//   - If required_if not triggered and the field is absent → field is NOT
//     in ValidatedFields → the struct field should stay zero.
//   - If required_if not triggered and the field has a value → field IS
//     in ValidatedFields and should map normally.
//
// The Or case below is the interesting one: required_if creates natural
// discriminated-union branches, where which branch matches depends on the
// value of the discriminator field.

func TestMap_RequiredIf_Triggered_FieldPresent_Maps(t *testing.T) {
	type Payment struct {
		PaymentType string
		CardNumber  string
	}

	v := mustValidate(t,
		map[string]string{
			"payment_type": "card",
			"card_number":  "4111111111111111",
		},
		R("payment_type", []string{"required", "is_string"}),
		R("card_number", []string{"required_if:payment_type,card", "is_string"}),
	)

	var p Payment
	v.Map([]any{&p}, UseCase(Snake))

	assert.Equal(t, "card", p.PaymentType)
	assert.Equal(t, "4111111111111111", p.CardNumber)
}

func TestMap_RequiredIf_NotTriggered_FieldAbsent_StaysZero(t *testing.T) {
	type Payment struct {
		PaymentType string
		CardNumber  string
	}

	// payment_type=bank, so card_number is not required and not present.
	// CardNumber should remain "" in the struct.
	v := mustValidate(t,
		map[string]string{
			"payment_type": "bank",
		},
		R("payment_type", []string{"required", "is_string"}),
		R("card_number", []string{"required_if:payment_type,card", "is_string"}),
	)

	var p Payment
	v.Map([]any{&p}, UseCase(Snake))

	assert.Equal(t, "bank", p.PaymentType)
	assert.Equal(t, "", p.CardNumber)
}

func TestMap_RequiredIf_NotTriggered_FieldPresent_StillMaps(t *testing.T) {
	type Payment struct {
		PaymentType string
		CardNumber  string
	}

	// payment_type=bank → card_number isn't required, but the form
	// happens to include it anyway. It should still map.
	v := mustValidate(t,
		map[string]string{
			"payment_type": "bank",
			"card_number":  "4111111111111111",
		},
		R("payment_type", []string{"required", "is_string"}),
		R("card_number", []string{"required_if:payment_type,card", "is_string"}),
	)

	var p Payment
	v.Map([]any{&p}, UseCase(Snake))

	assert.Equal(t, "bank", p.PaymentType)
	assert.Equal(t, "4111111111111111", p.CardNumber)
}

func TestMap_Or_RequiredIf_PicksCardBranch(t *testing.T) {
	type CardPayment struct {
		PaymentType string
		CardNumber  string
	}
	type BankPayment struct {
		PaymentType   string
		AccountNumber string
	}

	v := mustValidate(t,
		map[string]string{
			"payment_type": "card",
			"card_number":  "4111111111111111",
		},
		R("payment_type", []string{"required", "is_string"}),
		R("card_number", []string{"required_if:payment_type,card", "is_string"}),
		R("account_number", []string{"required_if:payment_type,bank", "is_string"}),
	)

	card, bank := &CardPayment{}, &BankPayment{}
	or := NewOr(card, bank)
	v.Map([]any{or}, UseCase(Snake))

	assert.Same(t, card, or.Matched())
	assert.Equal(t, "card", card.PaymentType)
	assert.Equal(t, "4111111111111111", card.CardNumber)
	assert.Equal(t, "", bank.AccountNumber, "bank branch should not have been populated")
}

func TestMap_Or_RequiredIf_PicksBankBranch(t *testing.T) {
	type CardPayment struct {
		PaymentType string
		CardNumber  string
	}
	type BankPayment struct {
		PaymentType   string
		AccountNumber string
	}

	// Same rules as the previous test, different discriminator value.
	v := mustValidate(t,
		map[string]string{
			"payment_type":   "bank",
			"account_number": "GB29NWBK60161331926819",
		},
		R("payment_type", []string{"required", "is_string"}),
		R("card_number", []string{"required_if:payment_type,card", "is_string"}),
		R("account_number", []string{"required_if:payment_type,bank", "is_string"}),
	)

	card, bank := &CardPayment{}, &BankPayment{}
	or := NewOr(card, bank)
	v.Map([]any{or}, UseCase(Snake))

	assert.Same(t, bank, or.Matched())
	assert.Equal(t, "bank", bank.PaymentType)
	assert.Equal(t, "GB29NWBK60161331926819", bank.AccountNumber)
	assert.Equal(t, "", card.CardNumber, "card branch should not have been populated")
}

func TestMap_Or_RequiredIf_MultipleConditionalFields(t *testing.T) {
	// A branch with two required_if fields tied to the same discriminator.
	// Both conditional fields must be present for that branch to match.
	type CardPayment struct {
		PaymentType string
		CardNumber  string
		CardCVV     string
	}
	type BankPayment struct {
		PaymentType   string
		AccountNumber string
		SortCode      string
	}

	v := mustValidate(t,
		map[string]string{
			"payment_type": "card",
			"card_number":  "4111111111111111",
			"card_cvv":     "123",
		},
		R("payment_type", []string{"required", "is_string"}),
		R("card_number", []string{"required_if:payment_type,card", "is_string"}),
		R("card_cvv", []string{"required_if:payment_type,card", "is_string"}),
		R("account_number", []string{"required_if:payment_type,bank", "is_string"}),
		R("sort_code", []string{"required_if:payment_type,bank", "is_string"}),
	)

	card, bank := &CardPayment{}, &BankPayment{}
	or := NewOr(card, bank)
	v.Map([]any{or}, UseCase(Snake))

	assert.Same(t, card, or.Matched())
	assert.Equal(t, "card", card.PaymentType)
	assert.Equal(t, "4111111111111111", card.CardNumber)
	assert.Equal(t, "123", card.CardCVV)
}

// ---------- panics ----------

func TestMap_TypeMismatch_Panics(t *testing.T) {
	type Bad struct {
		// validator produces a string for "name", struct field is int.
		// Rules and struct shape are out of sync — programmer bug.
		Name int
	}

	v := mustValidate(t,
		map[string]string{"name": "not-a-number"},
		R("name", []string{"is_string"}),
	)

	assert.Panics(t, func() {
		v.Map([]any{&Bad{}}, UseCase(Snake))
	})
}

func TestMap_PanicsWhenValidationErrorsExist(t *testing.T) {
	type User struct {
		Name string
	}

	v, err := Validate(
		map[string]string{},
		R("name", []string{"required", "is_string"}),
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))

	assert.Panics(t, func() {
		v.Map([]any{&User{}}, UseCase(Snake))
	})
}
