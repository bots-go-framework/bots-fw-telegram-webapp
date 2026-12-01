package twainitdata

import (
	"net/url"
	"testing"
)

func TestParsePreservesLegacyJSONCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name     string
		user     string
		wantID   int64
		wantName string
	}{
		{"duplicate member uses last value", `{"id":1,"id":2,"first_name":"retained"}`, 2, "retained"},
		{"case insensitive names", `{"ID":3,"FIRST_NAME":"retained"}`, 3, "retained"},
		{"invalid UTF8 is replaced", "{\"id\":4,\"first_name\":\"\xff\"}", 4, "\ufffd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(url.Values{"user": {tc.user}}.Encode())
			if err != nil {
				t.Fatal(err)
			}
			if got.User.ID != tc.wantID || got.User.FirstName != tc.wantName {
				t.Fatalf("legacy user changed: %#v", got.User)
			}
		})
	}
	if _, err := Parse(url.Values{"user": {`{"id":1} {"id":2}`}}.Encode()); err == nil {
		t.Fatal("accepted trailing JSON values")
	}
}
