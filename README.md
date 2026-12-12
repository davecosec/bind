# bind

A standalone, dependency-free form/JSON validator for Go — it validates input
then maps (binds) the coerced values into your structs. The module path is
`github.com/davecosec/bind`; the package itself is named `validate`. The first
beta release is **`v0.1.0-beta`**.

Add it like any other Go module:

```bash
go get github.com/davecosec/bind
```

```go
import (
    "github.com/davecosec/bind"
    "github.com/davecosec/bind/rules"
)
```

You describe the shape of your data as a list of
**fields**, each carrying a set of **rules**, then run `Validate` against a flat
`map[string]string` of incoming values. The result tells you what failed (with
messages) and gives you back the validated values, type-coerced and ready to map
into structs.

```
formValues ──▶ Validate(rules…) ──▶ Validator{ ValidationMessages, ValidatedFields }
                                          │                  │
                                          │                  └─▶ .Map(&struct) / .ToMap()
                                          └─▶ .HasErrors() / .GetMessagesFor("field")
```

---

## Quick start

```go
import (
	"github.com/davecosec/bind"
	"github.com/davecosec/bind/rules"
)

formValues := map[string]string{
    "title":         "A practical guide to article validation",
    "slug":          "practical-guide-article-validation",
    "body":          "This article explains how to validate article submissions with realistic rules.",
    "author_email":  "john.doe@example.com",
    "status":        "published",
    "published_at":  "2026-12-05T09:30:00Z",
    "tags.0":        "validation",
    "tags.1":        "go",
}

v, err := validate.Validate(
    formValues,
    validate.F("title", rules.Required(), rules.IsString(), rules.Min(10), rules.Max(120)),
    validate.F("slug", rules.Required(), rules.Regex(`^[a-z0-9-]+$`), rules.Min(5), rules.Max(80)),
    validate.F("body", rules.Required(), rules.IsString(), rules.Min(50), rules.Max(5000)),
    validate.F("author_email", rules.Required(), rules.Email()),
    validate.F("status", rules.Required(), rules.IsOneOf("draft", "review", "published")),
    validate.F("published_at", rules.IsTime(), rules.TimeFormat("2006-01-02T15:04:05Z07:00"), rules.RequiredIf("status", "published")),
    validate.F("tags", rules.IsArray(), rules.Min(1), rules.Max(5)),
    validate.F("tags.*", rules.Required(), rules.Min(2), rules.Max(24)),
)
if err != nil {
    // err is non-nil only for *programmer* faults (e.g. a malformed regex
    // pattern), never for ordinary validation failures.
}

if v.ValidationMessages.HasErrors() {
    msgs, _ := v.ValidationMessages.GetMessagesFor("title") // []string of failures for "title"
    _ = msgs
    return
}

// All good — typed values are in v.ValidatedFields.
title := v.ValidatedFields["title"] // string
```

> Incoming values are always **strings** (that's how form posts and flattened
> JSON arrive). Rules like `is_int` / `is_float` / `is_bool` / `is_time` both
> validate the string *and* control what Go type comes back in
> `ValidatedFields`.

---

## More domain examples

### Blog comment moderation

```go
formValues := map[string]string{
    "commenter_name":  "John Doe",
    "commenter_email": "john.doe@example.com",
    "comment":         "This article helped me understand wildcard validation.",
    "website":         "https://example.com",
    "notify_on_reply": "true",
    "status":          "approved",
}

v, _ := validate.Validate(formValues,
    validate.F("commenter_name", rules.Required(), rules.Min(2), rules.Max(80)),
    validate.F("commenter_email", rules.Required(), rules.Email()),
    validate.F("comment", rules.Required(), rules.Min(10), rules.Max(2000)),
    validate.F("website", rules.Nullable(), rules.Regex(`^https?://[^\s]+$`)),
    validate.F("notify_on_reply", rules.Nullable(), rules.IsBool()),
    validate.F("status", rules.IsOneOf("pending", "approved", "spam")),
)
```

### Ecommerce product listing

```go
formValues := map[string]string{
    "product.title":             "Trail Runner Jacket",
    "product.price":             "89.99",
    "product.stock_quantity":    "42",
    "product.category":          "outdoor",
    "product.tags.0":            "jackets",
    "product.tags.1":            "running",
    "variants.0.sku":            "TRJ-2026-S",
    "variants.0.price":          "89.99",
    "variants.0.stock_quantity": "10",
}

v, _ := validate.Validate(formValues,
    validate.F("product.title", rules.Required(), rules.Min(3), rules.Max(140)),
    validate.F("product.price", rules.Required(), rules.IsFloat(), rules.Min(0.01)),
    validate.F("product.stock_quantity", rules.Required(), rules.IsInt(), rules.Min(0)),
    validate.F("product.category", rules.Required(), rules.IsOneOf("outdoor", "home", "electronics")),
    validate.F("product.tags", rules.IsArray(), rules.Min(1), rules.Max(10)),
    validate.F("product.tags.*", rules.Required(), rules.Min(2), rules.Max(24)),
    validate.F("variants", rules.IsArray(), rules.Min(1)),
    validate.F("variants.*.sku", rules.Required(), rules.IsAlphaNumericDash()),
    validate.F("variants.*.price", rules.Required(), rules.IsFloat(), rules.Min(0.01)),
    validate.F("variants.*.stock_quantity", rules.Required(), rules.IsInt(), rules.Min(0)),
)
```

---

## Two ways to declare a field

Every field can be written in two equivalent styles. Pick whichever you prefer;
they produce the **exact same** `validate.Field`.

### `F` — typed constructors (compile-time safe, recommended)

```go
validate.F("title", rules.Required(), rules.IsString(), rules.Min(10), rules.Max(120))
```

### `R` — string DSL

```go
validate.R("title", []string{"required", "is_string", "min:10", "max:120"})
```

The string form is handy when rules come from config/tags; the typed form gives
you autocomplete and stops typos at compile time. The string DSL is also the
**only** way to express `required_if` today (see below).

---

## Rule reference

Each rule below is shown in both forms. The "Checks" column describes what makes
a value *fail*.

| Rule | `F` constructor | `R` string | Checks |
|------|-----------------|------------|--------|
| Required | `rules.Required()` | `"required"` | value present and non-empty |
| Nullable | `rules.Nullable()` | `"nullable"` | *modifier* — empty/absent passes, skips other rules |
| Min | `rules.Min(3)` | `"min:3"` | string length / array count / numeric value ≥ N |
| Max | `rules.Max(20)` | `"max:20"` | string length / array count / numeric value ≤ N |
| IsString | `rules.IsString()` | `"is_string"` | *type hint* — treat value as a string (the default) |
| IsInt | `rules.IsInt()` | `"is_int"` | value parses as an integer; output is `int64` |
| IsFloat | `rules.IsFloat()` | `"is_float"` | value parses as a float; output is `float64` |
| IsNumeric | `rules.IsNumeric()` | `"is_numeric"` | numeric handling for min/max; output is `float64` |
| IsBool | `rules.IsBool()` | `"is_bool"` | value is `true`/`false`/`1`/`0`; output is `bool` |
| IsArray | `rules.IsArray()` | `"is_array"` | keys form a contiguous `0..n` index set |
| IsObject | `rules.IsObject()` | `"is_object"` | has at least one nested key (`field.something`) |
| HasKeys | `rules.HasKeys("a","b")` | `"has_keys:a,b"` | object contains each named key |
| IsAlphaNumeric | `rules.IsAlphaNumeric()` | `"is_alpha_numeric"` | matches `^[a-zA-Z0-9]+$` |
| IsAlphaNumericDash | `rules.IsAlphaNumericDash()` | `"is_alpha_numeric_dash"` | alphanumeric and/or dashes |
| Regex | `rules.Regex("^x$")` | `"regex:^x$"` | matches the given pattern |
| IsOneOf | `rules.IsOneOf("a","b")` | `"is_one_of:a,b"` | value is one of the listed values |
| IsPassword | `rules.IsPassword(8)` | `"is_password:8"` | length ≥ N **and** has a number, a letter and a special char |
| IsTime | `rules.IsTime()` | `"is_time"` | *flag* — parse value into `time.Time` (pair with `TimeFormat`) |
| TimeFormat | `rules.TimeFormat("2006-01-02")` | `"time_format:2006-01-02"` | value parses against the Go reference layout |
| Email | `rules.Email()` | `"email"` | value looks like an email address |
| RequiredIf | `rules.RequiredIf("other", "val")` | `"required_if:other,val"` | required when another field equals a value |
| StartsWith | `rules.StartsWith("SAVE")` | `"starts_with:SAVE"` | value starts with the given prefix |
| EndsWith | `rules.EndsWith("10")` | `"ends_with:10"` | value ends with the given suffix |
| Contains | `rules.Contains("VE")` | `"contains:VE"` | value contains the given substring |

Rules are type-checked before any data is read. Using a rule on a field type it
does not belong to panics with a message naming the rule and the type(s) it is
defined for:

```text
validate: rule "min" is known, but it is defined for string/number/array fields, not for object field "opening_times"
```

Lifecycle rules (`required`, `nullable`, `required_if`) are allowed on every
type. A rule name that does not exist at all also panics rather than being
ignored.

### Worked examples per rule

**Required**
```go
validate.F("title", rules.Required())
validate.R("product.title", []string{"required"})
```

**Nullable** — when the value is empty or absent, validation for that field is
skipped entirely (no error, and remaining rules don't run):
```go
validate.F("seo_description", rules.Nullable(), rules.IsString())
validate.R("product.subtitle", []string{"nullable", "is_string"})
```

**Min / Max** — meaning depends on the companion type rule:
```go
// string: article title between 10 and 120 characters
validate.F("title", rules.IsString(), rules.Min(10), rules.Max(120))

// number: stock quantity and product price
validate.F("stock_quantity", rules.IsInt(), rules.Min(0), rules.Max(100000))
validate.F("price", rules.IsFloat(), rules.Min(0.01), rules.Max(10000))

// array: between 1 and 5 tags
validate.F("tags", rules.IsArray(), rules.Min(1), rules.Max(5))

validate.R("stock_quantity", []string{"is_int", "min:0", "max:100000"})
```

**IsInt / IsFloat / IsNumeric / IsBool** — type checks that also drive output typing:
```go
validate.F("stock_quantity", rules.IsInt())     // ValidatedFields["stock_quantity"] -> int64
validate.F("price",          rules.IsFloat())   // ValidatedFields["price"]          -> float64
validate.F("discount_rate",  rules.IsNumeric()) // ValidatedFields["discount_rate"]  -> float64
validate.F("in_stock",       rules.IsBool())    // ValidatedFields["in_stock"]       -> bool
```

**IsAlphaNumeric / IsAlphaNumericDash**
```go
validate.F("product.sku", rules.IsAlphaNumericDash()) // e.g. TRJ-2026
validate.F("promo_code", rules.IsAlphaNumeric())      // e.g. SAVE10
validate.R("product.sku", []string{"is_alpha_numeric_dash"})
```

**Regex** — the value after `regex:` is taken verbatim, so colons and `|`
alternation inside the pattern are fine:
```go
validate.F("slug", rules.Regex("^[a-z0-9-]+$"))      // article URL slug
validate.F("product.sku", rules.Regex("^[A-Z0-9-]+$")) // uppercase SKU
validate.R("slug", []string{"regex:^[a-z0-9-]+$"})
validate.R("sku", []string{"regex:^(TRJ|SOC)-[0-9]+$"}) // | belongs to the pattern
```

**IsOneOf**
```go
validate.F("status", rules.IsOneOf("draft", "review", "published"))
validate.F("product.category", rules.IsOneOf("outdoor", "home", "electronics"))
validate.R("status", []string{"is_one_of:draft,review,published"})
```

**IsPassword** — argument is the minimum length; also requires at least one
digit, one letter and one special character:
```go
validate.F("password", rules.IsPassword(8))
validate.R("password", []string{"is_password:8"})
```

**IsTime / TimeFormat** — `time_format` does the actual parsing (Go reference
layout); `is_time` makes the output a `time.Time`:
```go
validate.F("published_at", rules.IsTime(), rules.TimeFormat("2006-01-02T15:04:05Z07:00"))
validate.R("published_at", []string{"is_time", "time_format:2006-01-02T15:04:05Z07:00"})
// ValidatedFields["published_at"] -> time.Time (falls back to the raw string if unparseable)
```

**Email**
```go
validate.F("author_email", rules.Email())
validate.R("commenter_email", []string{"email"})
```

**IsObject / HasKeys** — for nested objects (dotted keys):
```go
// product.attributes.color / product.attributes.size must exist
validate.F("product.attributes", rules.IsObject(), rules.HasKeys("color", "size"))
validate.R("product.attributes", []string{"is_object", "has_keys:color,size"})
```

**IsArray** — keys must be a contiguous, zero-based index set (`tags.0`,
`tags.1`, …):
```go
validate.F("variants", rules.IsArray())
validate.F("tags", rules.IsArray())
validate.R("variants", []string{"is_array"})
```

> **A note on enforcement.** A few rules are *hints* rather than hard checks:
> `nullable` is a modifier; `is_string` is the default treatment; `is_numeric`,
> `is_time` and `email` mainly influence type coercion / routing. The rules that
> actively reject bad input are `required`, `required_if`, `min`, `max`,
> `is_int`, `is_float`, `is_bool`, `is_array`, `is_object`, `has_keys`,
> `is_alpha_numeric`, `is_alpha_numeric_dash`, `regex`, `is_one_of`,
> `is_password` and `time_format`.

---

## Custom error messages

Attach a message at the **field level**. Whichever rule on the field fails, this
message is what surfaces.

**Typed form** — `.WithMessage(...)` on any rule:
```go
validate.F("title",
    rules.Required(),
    rules.Min(10).WithMessage("title must be at least 10 characters"),
)
```

**String form** — backtick-delimited, hinged with `|`:
```go
validate.R("title", []string{"required", "min:10|`title must be at least 10 characters`"})
```

The `` |` `` opener and closing `` ` `` are the delimiters, so a message can sit
next to a regex that itself contains `|`:
```go
validate.R("product.sku", []string{"regex:^(TRJ|SOC)-[0-9]+$|`SKU must look like TRJ-123`"})
```

The message is stored once per field (`Field.CustomMessage`). If several rules
carry a message, the last non-empty one wins.

### Tokens inside custom messages

A custom message can embed tokens that are filled in *after* validation by
`ExpandMessageTokens`. There are two kinds:

- **Positional** — `${N}` is replaced by the Nth dot-segment of the **field
  path** (zero-based). Great for wildcard/brace fields where the path differs
  per element.
- **Value-based** — `${field:key}` is replaced by the value of another form
  field (`formValues[key]`).

`Validate` does **not** expand tokens on its own — you run the messages through
`ExpandMessageTokens` afterwards. Positional tokens need no extra input;
value-based tokens need the form values passed in.

**Positional `${N}` with a brace/wildcard field.** The field path drives the
substitution, so each expanded entry gets its own address label:

```go
v, _ := validate.Validate(
    map[string]string{
        "shipping.billing.line1":  "",
        "shipping.delivery.line1": "",
    },
    validate.R("shipping.{billing,delivery}.line1",
        []string{"required|`${1} address line 1 is required`"}),
)

errs := validate.ExpandMessageTokens(v.ValidationMessages, nil) // no form values needed
msg, _ := errs.GetMessageFor("shipping.billing.line1")
// "billing address line 1 is required"
// path = [shipping, billing, line1] -> ${1}=billing
```

**Value-based `${field:key}`.** Reference another submitted value — pass
`formValues` so the lookup can resolve:

```go
formValues := map[string]string{
    "title": "A practical guide to article validation",
    "slug":  "",
}

v, _ := validate.Validate(formValues,
    validate.F("slug",
        rules.Required().WithMessage("slug is required for ${field:title}"),
    ),
)

errs := validate.ExpandMessageTokens(v.ValidationMessages, formValues) // <- form values required
msg, _ := errs.GetMessageFor("slug")
// "slug is required for A practical guide to article validation"
```

The key can itself be dotted (it's a literal form-value key, not a path index):
`${field:product.variants.0.sku}`.

**Both kinds in one message.**

```go
formValues := map[string]string{
    "product_id":       "TRJ-2026",
    "variants.0.color": "",
}

v, _ := validate.Validate(formValues,
    validate.R("variants.*.{color,size}",
        []string{"required|`product ${field:product_id}: ${2} is required`"}),
)

errs := validate.ExpandMessageTokens(v.ValidationMessages, formValues)
msg, _ := errs.GetMessageFor("variants.0.color")
// "product TRJ-2026: color is required"
//   ${field:product_id} -> TRJ-2026
//   path = [variants, 0, color] -> ${2}=color
```

Tokens that can't be resolved are left as literal text (out-of-range index like
`${9}`, a missing `${field:...}` key, or malformed syntax such as an unclosed
`${`). Substitution is single-pass: a value pulled in via `${field:...}` is not
re-scanned for further tokens.

---

## `required_if` — conditional requirement

`required_if:<otherField>,<value>[,<value>…]` makes the field required only when
`otherField` equals one of the listed values. Comparison is **string-based**
(`"03"` ≠ `"3"`, leading/trailing spaces matter):

```go
// discount_percent is required when coupon_code is SAVE10 or WELCOME
validate.R("discount_percent", []string{"required_if:coupon_code,SAVE10,WELCOME"})

// published_at is required when status is published
validate.R("published_at", []string{"required_if:status,published"})
```

When the condition is **not** met, the field is optional — but any other rules
still apply if a value is present:
```go
validate.R("discount_percent", []string{"required_if:coupon_code,SAVE10,WELCOME", "is_int", "min:1", "max:90"})
```

`required_if` beats `nullable`: if the condition is met, an empty value still
fails. The typed form is available too:

```go
validate.F("discount_percent", rules.RequiredIf("coupon_code", "SAVE10", "WELCOME"), rules.IsInt())
```

---

## Nested keys, arrays, wildcards and brace sets

Incoming data is **flat**, using dot notation for nesting and numeric segments
for array indices:

```go
map[string]string{
    "product.title":             "Trail Runner Jacket",
    "product.tags.0":            "jackets",
    "product.tags.1":            "running",
    "variants.0.sku":            "TRJ-2026-S",
    "variants.0.stock_quantity": "10",
    "replies.0.author.email":    "john.doe@example.com",
}
```

### Wildcards (`*`) — apply one rule to every array element

```go
validate.R("variants.*.sku", []string{"required", "min:6"})
```
At validation time the wildcard expands against the actual form keys
(`variants.0.sku`, `variants.1.sku`, …) and the rule (and its custom message)
is applied to each. Multiple wildcards work too:
```go
validate.R("variants.*.dimensions.*", []string{"required"})
```

### Brace sets (`{a,b,c}`) — expand to a fixed set of keys

```go
validate.R("notifications.{email,sms}", []string{"required"})
// => notifications.email, notifications.sms
```
Multiple sets form a cartesian product, and sets combine with wildcards:
```go
validate.R("variants.*.{color,size}", []string{"required"})
```
Whitespace inside braces is trimmed (`{ one , two }`), and a single-member set
behaves like a literal.

---

## Reading the result

`Validate` returns a `Validator`:

```go
type Validator struct {
    ValidationMessages ValidationErrors // per-field messages
    ValidatedFields    ValidatedFields  // map[string]any, nil when there are errors
}
```

### Inspecting errors

```go
v.ValidationMessages.HasErrors()                 // bool-ish (HasErrors type)
v.ValidationMessages.HasMessageFor("product.sku")      // any error for this field?
msgs, ok := v.ValidationMessages.GetMessagesFor("product.sku") // []string, all messages
msg,  ok := v.ValidationMessages.GetMessageFor("product.sku")  // string, first message
first := validate.FirstError(v.ValidationMessages, "product.sku") // "" if none
```

`ValidationErrors` also marshals to JSON as `map[string][]string` (field →
messages), so it can be returned straight to an API client.

### Message tokens

Messages may contain `${N}` (the Nth dot-segment of the field path) and
`${field:key}` (another form value), expanded with `ExpandMessageTokens`:

```go
errs := validate.ExpandMessageTokens(v.ValidationMessages, formValues)
// "${1} address line 1 is required" on "shipping.billing.line1" -> "billing address line 1 is required"
// "product ${field:product_id}" -> "product TRJ-2026"
```
Unresolvable tokens (out-of-range index, missing key, malformed) are left as
literal text; substituted values are **not** re-scanned.

### Getting the validated values

```go
v.ValidatedFields["stock_quantity"] // int64
v.ValidatedFields["price"]          // float64
v.ValidatedFields["in_stock"]       // bool
v.ValidatedFields["published_at"]   // time.Time

nested := v.ToMap() // rebuilds nested maps; contiguous 0..n maps become []any
```

---

## Mapping into structs — `Validator.Map`

`Map` populates struct pointers from `ValidatedFields`. Lookup keys come only
from exported field names, nesting and the selected case convention. Struct tags
are never consulted.

```go
type Article struct {
    Title       string
    AuthorEmail string
    ViewCount   int      // int64 -> int conversion handled
    Tags        []string // filled from tags.0, tags.1, …
}

var article Article
if !v.ValidationMessages.HasErrors() {
    v.Map([]any{&article}, validate.UseCase(validate.Snake))
}
```

Nested keys use nested structs. `Map` recurses and uses each field name as the
prefix:

```go
type Seller struct {
    Email string
}

type Product struct {
    Title string
}

type Checkout struct {
    Seller  Seller
    Product Product
}
```

With `UseCase(Snake)`:

- `Checkout.Seller.Email` reads `seller.email`
- `Checkout.Product.Title` reads `product.title`

No tags are needed anywhere.

Case modes:

| Mode | `AdminToken` looks up… |
|------|------------------------|
| `validate.Snake` (default) | `admin_token` |
| `validate.Pascal` | `AdminToken` (verbatim, case-sensitive) |
| `validate.Any` | tries `AdminToken`, then `admin_token` |

### `Or` — discriminated unions

`Or` holds several struct branches; `Map` fills the **first** branch whose fields
are all present in the validated data, and records it for `Matched()`. This pairs
naturally with `required_if`:

```go
card, bank := &CardPayment{}, &BankPayment{}
or := validate.NewOr(card, bank)
v.Map([]any{or}, validate.UseCase(validate.Snake))

switch or.Matched() {
case card: // payment_type was "card"
case bank: // payment_type was "bank"
}
```

`Map` **panics** (these are programmer errors, not validation failures) when:
called with nil `ValidatedFields` (you forgot to check `HasErrors`), a value
can't be assigned to its destination field, or no `Or` branch matches.

---

## Building the input map

Validation takes a flat `map[string]string`. Two helpers produce it:

**`FlattenMap`** — flatten a nested `map[string]any` (maps, slices) into dotted keys:
```go
flat := validate.FlattenMap(map[string]any{
    "product": map[string]any{"title": "Trail Runner Jacket"},
    "variants": []map[string]any{{"sku": "TRJ-2026-S"}, {"sku": "TRJ-2026-M"}},
})
// product.title=Trail Runner Jacket
// variants.0.sku=TRJ-2026-S, variants.1.sku=TRJ-2026-M
```

**`NormaliseFormValues`** — convert `map[string][]string` (e.g. `url.Values`) to
flat dotted keys. `name[]` becomes indexed (`name.0`, `name.1`), and `[...]`
bracket notation is converted to dots:
```go
flat := validate.NormaliseFormValues(map[string][]string{
    "tags[]":             {"go", "validation"}, // -> tags.0, tags.1
    "product[title]":     {"Trail Runner Jacket"}, // -> product.title
    "commenter[email]":   {"john.doe@example.com"}, // -> commenter.email
})
```

---

## Full example: seller onboarding, product listing and checkout

This example exercises the full API: typed and string rules, arrays and nested
objects, wildcards, brace sets, custom messages with tokens, conditional
requirements, input flattening, error expansion, `ToMap`, and mapping one form
into multiple structs plus an `Or` payment branch.

```go
package main

import (
	"fmt"
	"time"

	"github.com/davecosec/bind"
	"github.com/davecosec/bind/rules"
)

// No struct tags: Map derives keys from field names and nesting.
type Seller struct {
	Email   string
	Handle  string
	Bio     string
	Website string
}

type Product struct {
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

type ShippingAddress struct {
	Street     string
	City       string
	PostalCode string
	Country    string
}

type NotificationPrefs struct {
	Email bool
	SMS   bool
}

type CardPayment struct {
	CardLast4  string
	CardExpiry string
}

type BankPayment struct {
	BankName     string
	AccountLast4 string
}

type Checkout struct {
	Seller        Seller
	Product       Product
	Shipping      ShippingAddress
	Notifications NotificationPrefs
}

func main() {
	// Build the flat map from a realistic nested payload.
	formValues := validate.FlattenMap(map[string]any{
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

	v, err := validate.Validate(formValues,
		// Seller account: string, email, password, alpha/dash, nullable URL.
		validate.F("seller.email", rules.Required(), rules.Email()),
		validate.F("seller.password", rules.Required(), rules.IsPassword(12)),
		validate.F("seller.handle", rules.Required(), rules.IsAlphaNumericDash(), rules.Min(3), rules.Max(30)),
		validate.F("seller.bio", rules.Required(), rules.IsString(), rules.Contains("running")),
		validate.F("seller.website", rules.Nullable(), rules.Regex(`^https?://[^\s]+$`)),

		// Product listing: string lengths, slug regex, SKU, price, stock,
		// category, status, time, tags array and attributes object.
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

		// Variants: array of nested objects, wildcards and a positional token.
		validate.F("variants", rules.IsArray(), rules.Min(1), rules.Max(50)),
		validate.F("variants.*.sku", rules.Required().WithMessage("variant ${1} needs a SKU"), rules.IsAlphaNumericDash(), rules.Min(6), rules.Max(32)),
		validate.F("variants.*.price", rules.Required(), rules.IsFloat(), rules.Min(0.01)),
		validate.F("variants.*.stock_quantity", rules.Required(), rules.IsInt(), rules.Min(0)),

		// Discount: alpha promo code; required_if and numeric bounds.
		validate.F("coupon_code", rules.Nullable(), rules.IsAlphaNumeric(), rules.StartsWith("SAVE"), rules.EndsWith("10"), rules.Contains("VE"), rules.Max(32)),
		validate.F("discount_percent", rules.RequiredIf("coupon_code", "SAVE10", "WELCOME"), rules.IsNumeric(), rules.Min(1), rules.Max(90)),
		validate.F("in_stock", rules.IsBool()),

		// Shipping: object keys plus per-field rules.
		validate.F("shipping", rules.IsObject(), rules.HasKeys("street", "city", "postal_code", "country")),
		validate.F("shipping.street", rules.Required(), rules.Min(5), rules.Max(120)),
		validate.F("shipping.city", rules.Required(), rules.Min(2), rules.Max(80)),
		validate.F("shipping.postal_code", rules.Required(), rules.Regex(`^[A-Z0-9][A-Z0-9 -]{2,9}$`)),
		validate.F("shipping.country", rules.Required(), rules.IsOneOf("GB", "US", "DE", "FR")),

		// Brace set + string DSL.
		validate.R("notifications.{email,sms}", []string{"nullable", "is_bool"}),

		// Payment: required_if selects the card or bank fields.
		validate.F("payment_method", rules.Required(), rules.IsOneOf("card", "bank")),
		validate.F("card_last4", rules.RequiredIf("payment_method", "card"), rules.Regex(`^[0-9]{4}$`)),
		validate.F("card_expiry", rules.RequiredIf("payment_method", "card"), rules.Regex(`^(0[1-9]|1[0-2])/[0-9]{2}$`)),
		validate.F("bank_name", rules.RequiredIf("payment_method", "bank"), rules.Min(2)),
		validate.F("account_last4", rules.RequiredIf("payment_method", "bank"), rules.Regex(`^[0-9]{4}$`)),
	)
	if err != nil {
		panic(err)
	}

	if v.ValidationMessages.HasErrors() {
		errs := validate.ExpandMessageTokens(v.ValidationMessages, formValues)
		for field := range errs {
			msgs, _ := errs.GetMessagesFor(field)
			fmt.Printf("%s: %s %v\n", field, validate.FirstError(errs, field), msgs)
		}
		return
	}

	// Map one validated form into a nested object graph.
	checkout := &Checkout{}
	card, bank := &CardPayment{}, &BankPayment{}
	payment := validate.NewOr(card, bank)

	v.Map(
		[]any{checkout, payment},
		validate.UseCase(validate.Snake),
	)

	fmt.Printf("%s (%s) sells %s at %.2f\n", checkout.Seller.Handle, checkout.Seller.Email, checkout.Product.Title, checkout.Product.Price)
	fmt.Printf("stock=%d tags=%v published=%s\n", checkout.Product.StockQuantity, checkout.Product.Tags, checkout.Product.PublishedAt.Format(time.RFC3339))
	fmt.Printf("ship to %s, %s %s, %s\n", checkout.Shipping.Street, checkout.Shipping.City, checkout.Shipping.PostalCode, checkout.Shipping.Country)
	fmt.Printf("notifications: email=%v sms=%v\n", checkout.Notifications.Email, checkout.Notifications.SMS)

	// Or checks branches in order. Card wins when card fields are present;
	// otherwise the bank branch matches when card_last4/card_expiry are absent.
	switch payment.Matched() {
	case card:
		fmt.Printf("paid by card ending %s\n", card.CardLast4)
	case bank:
		fmt.Printf("paid by %s account ending %s\n", bank.BankName, bank.AccountLast4)
	}

	// Rebuild nested maps when you need the original object shape.
	nested := v.ToMap()
	fmt.Println(nested["product"].(map[string]any)["title"])
}
```

For HTML forms, replace `FlattenMap` with `NormaliseFormValues`:

```go
formValues := validate.NormaliseFormValues(url.Values{
	"product[title]":  {"Trail Runner Jacket"},
	"variants[0][sku]": {"TRJ-2026-S"},
	"tags[]":           {"jackets", "running"},
})
```

---

## Package layout

- `validate` (`github.com/davecosec/bind`) — `Validate`, `F`, `R`, the
  `Validator`/`Field` types, `Map`, helpers.
- `rules` (`github.com/davecosec/bind/rules`) — typed rule constructors used
  with `F` (`rules.Required()`, …).
- `rulename` (`github.com/davecosec/bind/rulename`) — the canonical rule-name
  strings, shared by the two packages above. It exists only to avoid an import
  cycle (`validate` imports `rules`, so `rules` can't import `validate` back for
  the constants).
