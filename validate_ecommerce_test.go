package validate

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/davecosec/bind/rules"
)

func productListingFields() []Field {
	return []Field{
		F("product.title", rules.Required(), rules.IsString(), rules.Min(3), rules.Max(140)),
		F("product.sku", rules.Required(), rules.IsAlphaNumericDash(), rules.Min(6), rules.Max(32)),
		F("product.price", rules.Required(), rules.IsFloat(), rules.Min(0.01), rules.Max(10000)),
		F("product.stock_quantity", rules.Required(), rules.IsInt(), rules.Min(0), rules.Max(100000)),
		F("product.category", rules.Required(), rules.IsOneOf("outdoor", "home", "electronics")),
		F("product.description", rules.Nullable(), rules.IsString(), rules.Max(1000)),
		F("product.tags", rules.IsArray(), rules.Min(1), rules.Max(10)),
		F("product.tags.*", rules.Required(), rules.Min(2), rules.Max(24)),
		F("variants", rules.IsArray(), rules.Min(1), rules.Max(50)),
		F("variants.*.sku", rules.Required(), rules.IsAlphaNumericDash(), rules.Min(6), rules.Max(32)),
		F("variants.*.price", rules.Required(), rules.IsFloat(), rules.Min(0.01), rules.Max(10000)),
		F("variants.*.stock_quantity", rules.Required(), rules.IsInt(), rules.Min(0), rules.Max(100000)),
	}
}

func TestProductListing_ValidWithVariants(t *testing.T) {
	formValues := map[string]string{
		"product.title":             "Trail Runner Jacket",
		"product.sku":               "TRJ-2026",
		"product.price":             "89.99",
		"product.stock_quantity":    "42",
		"product.category":          "outdoor",
		"product.description":       "A lightweight running jacket for cold-weather training.",
		"product.tags.0":            "jackets",
		"product.tags.1":            "running",
		"variants.0.sku":            "TRJ-2026-S",
		"variants.0.price":          "89.99",
		"variants.0.stock_quantity": "10",
		"variants.1.sku":            "TRJ-2026-M",
		"variants.1.price":          "94.99",
		"variants.1.stock_quantity": "7",
	}

	v := mustValidate(t, formValues, productListingFields()...)

	assert.Equal(t, "Trail Runner Jacket", v.ValidatedFields["product.title"])
	assert.Equal(t, 89.99, v.ValidatedFields["product.price"])
	assert.Equal(t, int64(42), v.ValidatedFields["product.stock_quantity"])
	assert.Equal(t, 94.99, v.ValidatedFields["variants.1.price"])
	assert.Equal(t, int64(7), v.ValidatedFields["variants.1.stock_quantity"])
}

func TestProductListing_InvalidCoreFields(t *testing.T) {
	v, err := Validate(
		map[string]string{
			"product.title":          "Hi",
			"product.sku":            "",
			"product.price":          "free",
			"product.stock_quantity": "-1",
			"product.category":       "toys",
		},
		productListingFields()...,
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))

	for _, field := range []string{
		"product.title",
		"product.sku",
		"product.price",
		"product.stock_quantity",
		"product.category",
	} {
		assert.True(t, bool(v.ValidationMessages.HasMessageFor(field)), "expected an error for %s", field)
	}
}

func TestProductListing_InvalidVariant(t *testing.T) {
	v, err := Validate(
		map[string]string{
			"product.title":             "Trail Runner Jacket",
			"product.sku":               "TRJ-2026",
			"product.price":             "89.99",
			"product.stock_quantity":    "42",
			"product.category":          "outdoor",
			"product.tags.0":            "jackets",
			"product.tags.1":            "running",
			"variants.0.sku":            "bad sku",
			"variants.0.price":          "89.99",
			"variants.0.stock_quantity": "10",
		},
		productListingFields()...,
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("variants.0.sku")))
}

func TestProductListing_TagsMustBePresent(t *testing.T) {
	v, err := Validate(
		map[string]string{
			"product.title":             "Trail Runner Jacket",
			"product.sku":               "TRJ-2026",
			"product.price":             "89.99",
			"product.stock_quantity":    "42",
			"product.category":          "outdoor",
			"variants.0.sku":            "TRJ-2026-S",
			"variants.0.price":          "89.99",
			"variants.0.stock_quantity": "10",
		},
		productListingFields()...,
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("product.tags")))
}

func TestProductListing_OptionalDescriptionMayBeEmpty(t *testing.T) {
	formValues := map[string]string{
		"product.title":             "Trail Runner Jacket",
		"product.sku":               "TRJ-2026",
		"product.price":             "89.99",
		"product.stock_quantity":    "42",
		"product.category":          "outdoor",
		"product.description":       "",
		"product.tags.0":            "jackets",
		"product.tags.1":            "running",
		"variants.0.sku":            "TRJ-2026-S",
		"variants.0.price":          "89.99",
		"variants.0.stock_quantity": "10",
	}

	mustValidate(t, formValues, productListingFields()...)
}

func checkoutDiscountFields() []Field {
	return []Field{
		F("coupon_code", rules.Nullable(), rules.IsAlphaNumericDash(), rules.Max(32)),
		F("discount_percent", rules.RequiredIf("coupon_code", "SAVE10", "WELCOME"), rules.IsInt(), rules.Min(1), rules.Max(90)),
	}
}

func TestCheckout_CouponRequiresDiscountPercent(t *testing.T) {
	v := mustValidate(t, map[string]string{
		"coupon_code":      "SAVE10",
		"discount_percent": "15",
	}, checkoutDiscountFields()...)
	assert.Equal(t, int64(15), v.ValidatedFields["discount_percent"])

	v, err := Validate(map[string]string{
		"coupon_code": "SAVE10",
	}, checkoutDiscountFields()...)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("discount_percent")))
}

func TestCheckout_NoCouponNeedsNoDiscount(t *testing.T) {
	mustValidate(t, map[string]string{}, checkoutDiscountFields()...)
	mustValidate(t, map[string]string{"coupon_code": ""}, checkoutDiscountFields()...)
}

func cartFields() []Field {
	return []Field{
		F("items", rules.IsArray(), rules.Min(1), rules.Max(20)),
		F("items.*.sku", rules.Required(), rules.IsAlphaNumericDash()),
		F("items.*.quantity", rules.Required(), rules.IsInt(), rules.Min(1), rules.Max(99)),
	}
}

func TestCart_ValidLineItems(t *testing.T) {
	v := mustValidate(t, map[string]string{
		"items.0.sku":      "TRJ-2026-S",
		"items.0.quantity": "2",
		"items.1.sku":      "SOC-2026",
		"items.1.quantity": "3",
	}, cartFields()...)

	assert.Equal(t, int64(2), v.ValidatedFields["items.0.quantity"])
	assert.Equal(t, int64(3), v.ValidatedFields["items.1.quantity"])
}

func TestCart_RejectsZeroQuantity(t *testing.T) {
	v, err := Validate(map[string]string{
		"items.0.sku":      "TRJ-2026-S",
		"items.0.quantity": "0",
	}, cartFields()...)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("items.0.quantity")))
}

func TestCart_RejectsMissingAndNonIntegerQuantity(t *testing.T) {
	v, err := Validate(map[string]string{
		"items.0.sku":      "TRJ-2026-S",
		"items.0.quantity": "two",
	}, cartFields()...)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("items.0.quantity")))
}

func shippingFields() []Field {
	return []Field{
		F("shipping.street", rules.Required(), rules.Min(5), rules.Max(120)),
		F("shipping.city", rules.Required(), rules.Min(2), rules.Max(80)),
		F("shipping.postal_code", rules.Required(), rules.Regex(`^[A-Z0-9][A-Z0-9 -]{2,9}$`)),
		F("shipping.country", rules.Required(), rules.IsOneOf("GB", "US", "DE", "FR")),
		F("shipping.email", rules.Required(), rules.Email()),
	}
}

func TestShipping_ValidAddress(t *testing.T) {
	formValues := map[string]string{
		"shipping.street":      "1 High Street",
		"shipping.city":        "London",
		"shipping.postal_code": "SW1A 1AA",
		"shipping.country":     "GB",
		"shipping.email":       "john.doe@example.com",
	}
	mustValidate(t, formValues, shippingFields()...)
}

func TestShipping_RejectsInvalidPostalCodeAndCountry(t *testing.T) {
	v, err := Validate(map[string]string{
		"shipping.street":      "1 High Street",
		"shipping.city":        "London",
		"shipping.postal_code": "!!",
		"shipping.country":     "XX",
		"shipping.email":       "john.doe@example.com",
	}, shippingFields()...)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("shipping.postal_code")))
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("shipping.country")))
}

func productAttributeFields() []Field {
	return []Field{
		F("attributes", rules.IsObject(), rules.HasKeys("color", "size")),
	}
}

func TestProductAttributes_RequiredKeys(t *testing.T) {
	mustValidate(t, map[string]string{
		"attributes.color": "black",
		"attributes.size":  "M",
	}, productAttributeFields()...)

	v, err := Validate(map[string]string{
		"attributes.color": "black",
	}, productAttributeFields()...)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("attributes")))
}
