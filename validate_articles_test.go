package validate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/davecosec/bind/rules"
)

// articleFields models a blog/article publishing form. It exercises string
// lengths, slugs, arrays with wildcards, conditional requirements, time
// parsing and optional SEO metadata.
func articleFields() []Field {
	return []Field{
		F("title", rules.Required(), rules.IsString(), rules.Min(10), rules.Max(120)),
		F("slug", rules.Required(), rules.Regex(`^[a-z0-9-]+$`), rules.Min(5), rules.Max(80)),
		F("body", rules.Required(), rules.IsString(), rules.Min(50), rules.Max(5000)),
		F("author.email", rules.Required(), rules.Email()),
		F("status", rules.Required(), rules.IsOneOf("draft", "review", "published")),
		F("published_at", rules.IsTime(), rules.TimeFormat(time.RFC3339), rules.RequiredIf("status", "published")),
		F("tags", rules.IsArray(), rules.Min(1), rules.Max(5)),
		F("tags.*", rules.Required(), rules.Min(2), rules.Max(24)),
		F("seo.title", rules.Nullable(), rules.Max(60)),
	}
}

func TestArticle_PublishReady(t *testing.T) {
	formValues := map[string]string{
		"title":        "A practical guide to article validation",
		"slug":         "practical-guide-article-validation",
		"body":         "This article explains how to validate article submissions with realistic rules.",
		"author.email": "john.doe@example.com",
		"status":       "published",
		"published_at": "2026-12-05T09:30:00Z",
		"tags.0":       "validation",
		"tags.1":       "go",
		"seo.title":    "Article validation guide",
	}

	v := mustValidate(t, formValues, articleFields()...)

	assert.Equal(t, "A practical guide to article validation", v.ValidatedFields["title"])
	assert.Equal(t, "published", v.ValidatedFields["status"])
	assert.Equal(t, "validation", v.ValidatedFields["tags.0"])
	assert.IsType(t, time.Time{}, v.ValidatedFields["published_at"])
}

func TestArticle_InvalidPublishPayload(t *testing.T) {
	v, err := Validate(
		map[string]string{
			"title":        "How",
			"slug":         "How To Validate",
			"body":         "Too short",
			"author.email": "",
			"status":       "archived",
			"tags.0":       "x",
		},
		articleFields()...,
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasErrors()))

	for _, field := range []string{
		"title",
		"slug",
		"body",
		"author.email",
		"status",
		"tags.0",
	} {
		assert.True(t, bool(v.ValidationMessages.HasMessageFor(field)), "expected an error for %s", field)
	}
}

func TestArticle_PublishedRequiresPublishedAt(t *testing.T) {
	v, err := Validate(
		map[string]string{
			"title":        "A practical guide to article validation",
			"slug":         "practical-guide-article-validation",
			"body":         "This article explains how to validate article submissions with realistic rules.",
			"author.email": "john.doe@example.com",
			"status":       "published",
			"tags.0":       "validation",
			"tags.1":       "go",
		},
		articleFields()...,
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("published_at")))
}

func TestArticle_DraftDoesNotRequirePublishedAt(t *testing.T) {
	formValues := map[string]string{
		"title":        "Draft article title",
		"slug":         "draft-article-title",
		"body":         "This is a draft article body that is long enough to pass validation.",
		"author.email": "john.doe@example.com",
		"status":       "draft",
		"tags.0":       "draft",
		"tags.1":       "writing",
	}

	v := mustValidate(t, formValues, articleFields()...)
	assert.Equal(t, "draft", v.ValidatedFields["status"])
	_, hasPublishedAt := v.ValidatedFields["published_at"]
	assert.False(t, hasPublishedAt)
}

func TestArticle_TagRulesExpandAcrossArray(t *testing.T) {
	v, err := Validate(
		map[string]string{
			"title":        "A practical guide to article validation",
			"slug":         "practical-guide-article-validation",
			"body":         "This article explains how to validate article submissions with realistic rules.",
			"author.email": "john.doe@example.com",
			"status":       "draft",
			"tags.0":       "go",
			"tags.1":       "x",
		},
		articleFields()...,
	)
	assert.NoError(t, err)
	assert.False(t, bool(v.ValidationMessages.HasMessageFor("tags.0")))
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("tags.1")))
}

func TestArticle_SlugRejectsSpacesAndUppercase(t *testing.T) {
	v, err := Validate(
		map[string]string{"slug": "Not A Valid Slug"},
		F("slug", rules.Required(), rules.Regex(`^[a-z0-9-]+$`)),
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("slug")))
}

func TestArticle_SeoTitleIsOptionalButBounded(t *testing.T) {
	fields := []Field{
		F("title", rules.Required(), rules.Min(10), rules.Max(120)),
		F("seo.title", rules.Nullable(), rules.Max(60)),
	}

	v := mustValidate(t, map[string]string{
		"title":     "A practical guide to article validation",
		"seo.title": "",
	}, fields...)
	assert.False(t, bool(v.ValidationMessages.HasErrors()))

	v, err := Validate(map[string]string{
		"title":     "A practical guide to article validation",
		"seo.title": "This SEO title is deliberately longer than sixty characters so it must fail.",
	}, fields...)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("seo.title")))
}
