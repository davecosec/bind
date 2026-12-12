package validate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestGetValidatedFields(t *testing.T) {
	tests := []struct {
		name           string
		formValues     map[string]string
		rules          []Field
		expectedFields map[string]any
	}{
		{
			name: "validates int successfully",
			formValues: map[string]string{
				"stock_quantity": "30",
			},
			rules: []Field{
				{
					Name: "stock_quantity",
					Rules: FieldValidationRules{
						IsInt: true,
					},
				},
			},
			expectedFields: map[string]any{
				"stock_quantity": int64(30),
			},
		},
		{
			name: "validates float successfully",
			formValues: map[string]string{
				"price": "10.5",
			},
			rules: []Field{
				{
					Name: "price",
					Rules: FieldValidationRules{
						IsFloat: true,
					},
				},
			},
			expectedFields: map[string]any{
				"price": 10.5,
			},
		},
		{
			name: "validates numeric as float successfully",
			formValues: map[string]string{
				"score": "99.9",
			},
			rules: []Field{
				{
					Name: "score",
					Rules: FieldValidationRules{
						IsNumeric: true,
					},
				},
			},
			expectedFields: map[string]any{
				"score": 99.9,
			},
		},
		{
			name: "validates time successfully",
			formValues: map[string]string{
				"event_date": "2023-10-27",
			},
			rules: []Field{
				{
					Name: "event_date",
					Rules: FieldValidationRules{
						IsTime:     true,
						TimeFormat: "2006-01-02",
					},
				},
			},
			expectedFields: map[string]any{
				"event_date": time.Date(2023, 10, 27, 0, 0, 0, 0, time.UTC),
			},
		},
		{
			name: "invalid int falls back to string",
			formValues: map[string]string{
				"stock_quantity": "not-an-int",
			},
			rules: []Field{
				{
					Name: "stock_quantity",
					Rules: FieldValidationRules{
						IsInt: true,
					},
				},
			},
			expectedFields: map[string]any{
				"stock_quantity": "not-an-int",
			},
		},
		{
			name: "invalid float falls back to string",
			formValues: map[string]string{
				"price": "expensive",
			},
			rules: []Field{
				{
					Name: "price",
					Rules: FieldValidationRules{
						IsFloat: true,
					},
				},
			},
			expectedFields: map[string]any{
				"price": "expensive",
			},
		},
		{
			name: "invalid time falls back to string",
			formValues: map[string]string{
				"event_date": "invalid-date",
			},
			rules: []Field{
				{
					Name: "event_date",
					Rules: FieldValidationRules{
						IsTime:     true,
						TimeFormat: "2006-01-02",
					},
				},
			},
			expectedFields: map[string]any{
				"event_date": "invalid-date",
			},
		},
		{
			name: "has keys validation includes field as string",
			formValues: map[string]string{
				"user.name": "John",
			},
			rules: []Field{
				{
					Name: "user",
					Rules: FieldValidationRules{
						HasKeys: []string{"name"},
					},
				},
			},
			expectedFields: map[string]any{
				"user.name": "John",
			},
		},
		{
			name: "no matching rule keeps string value",
			formValues: map[string]string{
				"description": "some text",
			},
			rules: []Field{
				{
					Name: "description",
					Rules: FieldValidationRules{
						Required: true,
					},
				},
			},
			expectedFields: map[string]any{
				"description": "some text",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getValidatedFields(tt.formValues, tt.rules)
			assert.Equal(t, tt.expectedFields, result)
		})
	}
}
