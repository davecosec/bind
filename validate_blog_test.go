package validate

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/davecosec/bind/rules"
)

func blogCommentFields() []Field {
	return []Field{
		F("commenter.name", rules.Required(), rules.IsString(), rules.Min(2), rules.Max(80)),
		F("commenter.email", rules.Required(), rules.Email()),
		F("comment", rules.Required(), rules.IsString(), rules.Min(10), rules.Max(2000)),
		F("website", rules.Nullable(), rules.Regex(`^https?://[^\s]+$`)),
		F("notify_on_reply", rules.Nullable(), rules.IsBool()),
		F("status", rules.IsOneOf("pending", "approved", "spam")),
		F("replies", rules.Nullable(), rules.IsArray(), rules.Max(10)),
		F("replies.*.body", rules.Required(), rules.Min(5), rules.Max(1000)),
		F("replies.*.author.email", rules.Required(), rules.Email()),
	}
}

func TestBlogComment_ApprovedComment(t *testing.T) {
	formValues := map[string]string{
		"commenter.name":  "John Doe",
		"commenter.email": "john.doe@example.com",
		"comment":         "This article helped me understand wildcard validation.",
		"website":         "https://example.com",
		"notify_on_reply": "true",
		"status":          "approved",
	}

	v := mustValidate(t, formValues, blogCommentFields()...)
	assert.Equal(t, "John Doe", v.ValidatedFields["commenter.name"])
	assert.Equal(t, true, v.ValidatedFields["notify_on_reply"])
	assert.Equal(t, "approved", v.ValidatedFields["status"])
}

func TestBlogComment_OptionalWebsiteMayBeEmpty(t *testing.T) {
	formValues := map[string]string{
		"commenter.name":  "John Doe",
		"commenter.email": "john.doe@example.com",
		"comment":         "A comment without a website should still be accepted.",
		"website":         "",
		"status":          "pending",
	}

	mustValidate(t, formValues, blogCommentFields()...)
}

func TestBlogComment_RejectsMalformedWebsite(t *testing.T) {
	v, err := Validate(
		map[string]string{
			"commenter.name":  "John Doe",
			"commenter.email": "john.doe@example.com",
			"comment":         "This comment has a malformed website URL.",
			"website":         "not-a-url",
			"status":          "approved",
		},
		blogCommentFields()...,
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("website")))
}

func TestBlogComment_RejectsShortComment(t *testing.T) {
	v, err := Validate(
		map[string]string{
			"commenter.name":  "John Doe",
			"commenter.email": "john.doe@example.com",
			"comment":         "too short",
			"status":          "approved",
		},
		blogCommentFields()...,
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("comment")))
}

func TestBlogComment_RepliesAreValidatedPerEntry(t *testing.T) {
	formValues := map[string]string{
		"commenter.name":         "John Doe",
		"commenter.email":        "john.doe@example.com",
		"comment":                "A parent comment with two replies.",
		"status":                 "approved",
		"replies.0.body":         "This reply is long enough.",
		"replies.0.author.email": "jane.doe@example.com",
		"replies.1.body":         "ok",
		"replies.1.author.email": "",
	}

	v, err := Validate(formValues, blogCommentFields()...)
	assert.NoError(t, err)
	assert.False(t, bool(v.ValidationMessages.HasMessageFor("replies.0.body")))
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("replies.1.body")))
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("replies.1.author.email")))
}

func TestBlogComment_ReplyArrayMustBeContiguous(t *testing.T) {
	v, err := Validate(
		map[string]string{
			"commenter.name":         "John Doe",
			"commenter.email":        "john.doe@example.com",
			"comment":                "A parent comment with a reply.",
			"status":                 "approved",
			"replies.1.body":         "This reply is long enough.",
			"replies.1.author.email": "jane.doe@example.com",
		},
		blogCommentFields()...,
	)
	assert.NoError(t, err)
	assert.True(t, bool(v.ValidationMessages.HasMessageFor("replies")))
}
