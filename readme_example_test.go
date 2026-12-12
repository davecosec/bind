package validate_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/davecosec/bind"
	"github.com/davecosec/bind/rules"
)

type readmeSeller struct {
	Email   string
	Handle  string
	Bio     string
	Website string
}

type readmeProduct struct {
	Title         string
	Slug          string
	SKU           string
	Price         float64
	StockQuantity int
	Category      string
	Status        string
	PublishedAt   time.Time
	Tags          []string
}

type readmeShippingAddress struct {
	Street     string
	City       string
	PostalCode string
	Country    string
}

type readmeNotificationPrefs struct {
	Email bool
	SMS   bool
}

type readmeCardPayment struct {
	CardLast4  string
	CardExpiry string
}

type readmeBankPayment struct {
	BankName     string
	AccountLast4 string
}

type readmeCheckout struct {
	Seller        readmeSeller
	Product       readmeProduct
	Shipping      readmeShippingAddress
	Notifications readmeNotificationPrefs
}

func readmeExampleFormValues() map[string]string {
	return validate.FlattenMap(map[string]any{
		"seller": map[string]any{
			"email":    "john.doe@example.com",
			"password": "Sup3rSecret!",
			"handle":   "john-doe",
			"bio":      "I sell trail running gear.",
			"website":  "https://example.com",
		},
		"product": map[string]any{
			"title":          "Trail Runner Jacket",
			"slug":           "trail-runner-jacket",
			"sku":            "TRJ-2026",
			"price":          "89.99",
			"stock_quantity": "42",
			"category":       "outdoor",
			"status":         "published",
			"published_at":   "2026-12-05T09:30:00Z",
			"tags":           []string{"jackets", "running"},
			"attributes": map[string]any{
				"color": "black",
				"size":  "M",
			},
		},
		"variants": []map[string]any{
			{"sku": "TRJ-2026-S", "price": "89.99", "stock_quantity": "10"},
			{"sku": "TRJ-2026-M", "price": "94.99", "stock_quantity": "7"},
		},
		"coupon_code":      "SAVE10",
		"discount_percent": "15",
		"in_stock":         "true",
		"shipping": map[string]any{
			"street":      "1 High Street",
			"city":        "London",
			"postal_code": "SW1A 1AA",
			"country":     "GB",
		},
		"notifications": map[string]any{
			"email": "true",
			"sms":   "false",
		},
		"payment_method": "card",
		"card_last4":     "4242",
		"card_expiry":    "12/28",
	})
}

func readmeExampleFields() []validate.Field {
	return []validate.Field{
		validate.F("seller.email", rules.Required(), rules.Email()),
		validate.F("seller.password", rules.Required(), rules.IsPassword(12)),
		validate.F("seller.handle", rules.Required(), rules.IsAlphaNumericDash(), rules.Min(3), rules.Max(30)),
		validate.F("seller.bio", rules.Required(), rules.IsString(), rules.Contains("running")),
		validate.F("seller.website", rules.Nullable(), rules.Regex(`^https?://[^\s]+$`)),

		validate.F("product.title", rules.Required(), rules.IsString(), rules.Min(3), rules.Max(140)),
		validate.F("product.slug", rules.Required(), rules.Regex(`^[a-z0-9-]+$`).WithMessage("slug for ${field:seller.handle} must be lowercase letters, digits and dashes"), rules.Min(5), rules.Max(80)),
		validate.F("product.sku", rules.Required(), rules.IsAlphaNumericDash(), rules.Min(6), rules.Max(32)),
		validate.F("product.price", rules.Required(), rules.IsFloat(), rules.Min(0.01), rules.Max(10000)),
		validate.F("product.stock_quantity", rules.Required(), rules.IsInt(), rules.Min(0), rules.Max(100000)),
		validate.F("product.category", rules.Required(), rules.IsOneOf("outdoor", "home", "electronics")),
		validate.F("product.status", rules.Required(), rules.IsOneOf("draft", "review", "published")),
		validate.F("product.published_at", rules.IsTime(), rules.TimeFormat(time.RFC3339), rules.RequiredIf("product.status", "published")),
		validate.F("product.tags", rules.IsArray(), rules.Min(1), rules.Max(10)),
		validate.F("product.tags.*", rules.Required(), rules.Min(2), rules.Max(24)),
		validate.F("product.attributes", rules.IsObject(), rules.HasKeys("color", "size")),

		validate.F("variants", rules.IsArray(), rules.Min(1), rules.Max(50)),
		validate.F("variants.*.sku", rules.Required().WithMessage("variant ${1} needs a SKU"), rules.IsAlphaNumericDash(), rules.Min(6), rules.Max(32)),
		validate.F("variants.*.price", rules.Required(), rules.IsFloat(), rules.Min(0.01)),
		validate.F("variants.*.stock_quantity", rules.Required(), rules.IsInt(), rules.Min(0)),

		validate.F("coupon_code", rules.Nullable(), rules.IsAlphaNumeric(), rules.StartsWith("SAVE"), rules.EndsWith("10"), rules.Contains("VE"), rules.Max(32)),
		validate.F("discount_percent", rules.RequiredIf("coupon_code", "SAVE10", "WELCOME"), rules.IsNumeric(), rules.Min(1), rules.Max(90)),
		validate.F("in_stock", rules.IsBool()),

		validate.F("shipping", rules.IsObject(), rules.HasKeys("street", "city", "postal_code", "country")),
		validate.F("shipping.street", rules.Required(), rules.Min(5), rules.Max(120)),
		validate.F("shipping.city", rules.Required(), rules.Min(2), rules.Max(80)),
		validate.F("shipping.postal_code", rules.Required(), rules.Regex(`^[A-Z0-9][A-Z0-9 -]{2,9}$`)),
		validate.F("shipping.country", rules.Required(), rules.IsOneOf("GB", "US", "DE", "FR")),

		validate.R("notifications.{email,sms}", []string{"nullable", "is_bool"}),

		validate.F("payment_method", rules.Required(), rules.IsOneOf("card", "bank")),
		validate.F("card_last4", rules.RequiredIf("payment_method", "card"), rules.Regex(`^[0-9]{4}$`)),
		validate.F("card_expiry", rules.RequiredIf("payment_method", "card"), rules.Regex(`^(0[1-9]|1[0-2])/[0-9]{2}$`)),
		validate.F("bank_name", rules.RequiredIf("payment_method", "bank"), rules.Min(2)),
		validate.F("account_last4", rules.RequiredIf("payment_method", "bank"), rules.Regex(`^[0-9]{4}$`)),
	}
}

func TestREADMEExample_SellerProductCheckout(t *testing.T) {
	formValues := readmeExampleFormValues()

	v, err := validate.Validate(formValues, readmeExampleFields()...)
	assert.NoError(t, err)
	assert.False(t, bool(v.ValidationMessages.HasErrors()), "unexpected errors: %v", v.ValidationMessages)

	assert.Equal(t, float64(15), v.ValidatedFields["discount_percent"])
	assert.Equal(t, true, v.ValidatedFields["in_stock"])
	assert.Equal(t, int64(42), v.ValidatedFields["product.stock_quantity"])

	checkout := &readmeCheckout{}
	card, bank := &readmeCardPayment{}, &readmeBankPayment{}
	payment := validate.NewOr(card, bank)

	v.Map(
		[]any{checkout, payment},
		validate.UseCase(validate.Snake),
	)

	assert.Equal(t, "john.doe@example.com", checkout.Seller.Email)
	assert.Equal(t, "john-doe", checkout.Seller.Handle)
	assert.Equal(t, "I sell trail running gear.", checkout.Seller.Bio)
	assert.Equal(t, "https://example.com", checkout.Seller.Website)

	assert.Equal(t, "Trail Runner Jacket", checkout.Product.Title)
	assert.Equal(t, "trail-runner-jacket", checkout.Product.Slug)
	assert.Equal(t, "TRJ-2026", checkout.Product.SKU)
	assert.Equal(t, 89.99, checkout.Product.Price)
	assert.Equal(t, 42, checkout.Product.StockQuantity)
	assert.Equal(t, "outdoor", checkout.Product.Category)
	assert.Equal(t, "published", checkout.Product.Status)
	assert.True(t, checkout.Product.PublishedAt.Equal(time.Date(2026, 12, 5, 9, 30, 0, 0, time.UTC)))
	assert.Equal(t, []string{"jackets", "running"}, checkout.Product.Tags)

	assert.Equal(t, "1 High Street", checkout.Shipping.Street)
	assert.Equal(t, "London", checkout.Shipping.City)
	assert.Equal(t, "SW1A 1AA", checkout.Shipping.PostalCode)
	assert.Equal(t, "GB", checkout.Shipping.Country)

	assert.True(t, checkout.Notifications.Email)
	assert.False(t, checkout.Notifications.SMS)

	assert.Same(t, card, payment.Matched())
	assert.Equal(t, "4242", card.CardLast4)
	assert.Equal(t, "12/28", card.CardExpiry)

	nested := v.ToMap()
	productMap, ok := nested["product"].(map[string]any)
	assert.True(t, ok, "expected nested product map")
	assert.Equal(t, "Trail Runner Jacket", productMap["title"])
}

func TestREADMEExample_PaymentOrBranches(t *testing.T) {
	validateAndMapPayment := func(t *testing.T, formValues map[string]string) (any, *readmeCardPayment, *readmeBankPayment) {
		t.Helper()

		v, err := validate.Validate(formValues, readmeExampleFields()...)
		assert.NoError(t, err)
		assert.False(t, bool(v.ValidationMessages.HasErrors()), "unexpected errors: %v", v.ValidationMessages)

		card, bank := &readmeCardPayment{}, &readmeBankPayment{}
		payment := validate.NewOr(card, bank)
		v.Map([]any{payment}, validate.UseCase(validate.Snake))

		return payment.Matched(), card, bank
	}

	t.Run("card branch", func(t *testing.T) {
		matched, card, _ := validateAndMapPayment(t, readmeExampleFormValues())
		assert.Same(t, card, matched)
		assert.Equal(t, "4242", card.CardLast4)
	})

	t.Run("bank branch", func(t *testing.T) {
		formValues := readmeExampleFormValues()
		delete(formValues, "card_last4")
		delete(formValues, "card_expiry")
		formValues["payment_method"] = "bank"
		formValues["bank_name"] = "Example Bank"
		formValues["account_last4"] = "9876"

		matched, _, bank := validateAndMapPayment(t, formValues)
		assert.Same(t, bank, matched)
		assert.Equal(t, "Example Bank", bank.BankName)
		assert.Equal(t, "9876", bank.AccountLast4)
	})

	t.Run("both present picks the first branch", func(t *testing.T) {
		formValues := readmeExampleFormValues()
		formValues["bank_name"] = "Example Bank"
		formValues["account_last4"] = "9876"

		matched, card, _ := validateAndMapPayment(t, formValues)
		assert.Same(t, card, matched, "card is the first Or branch and wins when both are present")
	})
}

func TestREADMEExample_CustomMessageTokens(t *testing.T) {
	t.Run("positional token", func(t *testing.T) {
		formValues := readmeExampleFormValues()
		formValues["variants.0.sku"] = ""

		v, err := validate.Validate(formValues, readmeExampleFields()...)
		assert.NoError(t, err)
		assert.True(t, bool(v.ValidationMessages.HasMessageFor("variants.0.sku")))

		errs := validate.ExpandMessageTokens(v.ValidationMessages, formValues)
		msg, ok := errs.GetMessageFor("variants.0.sku")
		assert.True(t, bool(ok))
		assert.Equal(t, "variant 0 needs a SKU", msg)
	})

	t.Run("value token", func(t *testing.T) {
		formValues := readmeExampleFormValues()
		formValues["product.slug"] = "Not A Slug"

		v, err := validate.Validate(formValues, readmeExampleFields()...)
		assert.NoError(t, err)
		assert.True(t, bool(v.ValidationMessages.HasMessageFor("product.slug")))

		errs := validate.ExpandMessageTokens(v.ValidationMessages, formValues)
		msg, ok := errs.GetMessageFor("product.slug")
		assert.True(t, bool(ok))
		assert.Equal(t, "slug for john-doe must be lowercase letters, digits and dashes", msg)
	})
}
