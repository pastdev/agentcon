package problem

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidName(t *testing.T) {
	type testCase struct {
		name string
		err  string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		err := ValidName(tc.name)
		if tc.err == "" {
			assert.NoError(t, err)
			return
		}
		require.ErrorIs(t, err, ErrInvalidName)
		assert.Contains(t, err.Error(), tc.err)
	}

	t.Run("plain", func(t *testing.T) { tester(t, testCase{name: "retry_header"}) })
	t.Run("mixed case and digits", func(t *testing.T) { tester(t, testCase{name: "aB3"}) })
	for _, name := range []string{"type", "title", "status", "detail", "instance"} {
		t.Run("reserved "+name, func(t *testing.T) { tester(t, testCase{name: name, err: "standard member"}) })
	}
	t.Run("too short", func(t *testing.T) { tester(t, testCase{name: "ab", err: "shorter than 3"}) })
	t.Run("leading digit", func(t *testing.T) { tester(t, testCase{name: "1abc", err: "start with a letter"}) })
	t.Run("leading underscore", func(t *testing.T) { tester(t, testCase{name: "_abc", err: "start with a letter"}) })
	t.Run("dash", func(t *testing.T) { tester(t, testCase{name: "retry-header", err: "letter, digit, or underscore"}) })
	t.Run("non-ascii", func(t *testing.T) { tester(t, testCase{name: "grüße", err: "letter, digit, or underscore"}) })
}

func TestMarshal(t *testing.T) {
	type testCase struct {
		p    Problem
		want string
		err  string
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		b, err := json.Marshal(tc.p)
		if tc.err != "" {
			require.ErrorIs(t, err, ErrInvalidName)
			assert.Contains(t, err.Error(), tc.err)
			return
		}
		require.NoError(t, err)
		assert.Equal(t, tc.want, string(b))
	}

	t.Run("empty type is blank", func(t *testing.T) {
		tester(t, testCase{p: Problem{Title: "Request denied", Status: 403, Detail: "no"},
			want: `{"type":"about:blank","title":"Request denied","status":403,"detail":"no"}`})
	})
	t.Run("extensions follow the standard members sorted", func(t *testing.T) {
		tester(t, testCase{
			p: Problem{Type: "https://example.com/p", Title: "T", Status: 428, Detail: "d",
				Extensions: map[string]any{"zeta": 1, "alpha": []string{"a"}, "nested": map[string]any{"k": true}}},
			want: `{"type":"https://example.com/p","title":"T","status":428,"detail":"d","alpha":["a"],"nested":{"k":true},"zeta":1}`,
		})
	})
	t.Run("reserved extension fails", func(t *testing.T) {
		tester(t, testCase{p: Problem{Extensions: map[string]any{"status": 200}}, err: "standard member"})
	})
	t.Run("invalid extension name fails", func(t *testing.T) {
		tester(t, testCase{p: Problem{Extensions: map[string]any{"a-b": 1}}, err: "letter, digit"})
	})
}

func TestUnmarshal(t *testing.T) {
	type testCase struct {
		body string
		want Problem
		err  bool
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		var p Problem
		err := json.Unmarshal([]byte(tc.body), &p)
		if tc.err {
			assert.Error(t, err)
			return
		}
		require.NoError(t, err)
		assert.Equal(t, tc.want, p)
	}

	t.Run("collects extensions", func(t *testing.T) {
		tester(t, testCase{
			body: `{"type":"https://example.com/p","title":"T","status":428,"detail":"d","instance":"/x","retry_header":"X-Ask","n":2}`,
			want: Problem{Type: "https://example.com/p", Title: "T", Status: 428, Detail: "d",
				Extensions: map[string]any{"retry_header": "X-Ask", "n": float64(2)}},
		})
	})
	t.Run("missing type is blank", func(t *testing.T) {
		tester(t, testCase{body: `{"status":403}`, want: Problem{Type: Blank, Status: 403}})
	})
	t.Run("ill-typed standard members are ignored", func(t *testing.T) {
		tester(t, testCase{
			body: `{"type":5,"title":5,"status":"403","detail":{"x":1},"retry_header":"X-Ask"}`,
			want: Problem{Type: Blank, Extensions: map[string]any{"retry_header": "X-Ask"}},
		})
	})
	t.Run("fractional status is ignored", func(t *testing.T) {
		tester(t, testCase{body: `{"status":403.5,"title":"T"}`, want: Problem{Type: Blank, Title: "T"}})
	})
	t.Run("null type keeps blank", func(t *testing.T) {
		tester(t, testCase{body: `{"type":null}`, want: Problem{Type: Blank}})
	})
	for name, body := range map[string]string{"array": `[]`, "null": `null`, "string": `"x"`, "number": `5`, "empty": ` `} {
		t.Run(name+" body fails", func(t *testing.T) { tester(t, testCase{body: body, err: true}) })
	}
}

func TestWriteParse(t *testing.T) {
	type testCase struct {
		p          Problem
		wantStatus int
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Length", "5")
		require.NoError(t, Write(rec, tc.p))
		assert.Equal(t, tc.wantStatus, rec.Code)
		assert.Equal(t, ContentType, rec.Header().Get("Content-Type"))
		assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
		assert.Empty(t, rec.Header().Get("Content-Length"))
		got, ok := Parse(rec.Header().Get("Content-Type"), rec.Body.Bytes())
		require.True(t, ok)
		want := tc.p
		if want.Type == "" {
			want.Type = Blank
		}
		assert.Equal(t, want, got)
	}

	t.Run("round trip", func(t *testing.T) {
		tester(t, testCase{p: Problem{Title: "Request denied", Status: 403, Detail: "no",
			Extensions: map[string]any{"denied_by": "filter:x"}}, wantStatus: 403})
	})
	t.Run("zero status is 500", func(t *testing.T) {
		tester(t, testCase{p: Problem{Title: "Internal error"}, wantStatus: http.StatusInternalServerError})
	})
}

func TestParse(t *testing.T) {
	type testCase struct {
		contentType string
		body        string
		ok          bool
	}
	tester := func(t *testing.T, tc testCase) {
		t.Helper()
		_, ok := Parse(tc.contentType, []byte(tc.body))
		assert.Equal(t, tc.ok, ok)
	}

	body := `{"type":"about:blank","status":403}`
	t.Run("problem", func(t *testing.T) { tester(t, testCase{contentType: ContentType, body: body, ok: true}) })
	t.Run("with parameters", func(t *testing.T) {
		tester(t, testCase{contentType: "application/problem+json; charset=utf-8", body: body, ok: true})
	})
	t.Run("plain text", func(t *testing.T) { tester(t, testCase{contentType: "text/plain", body: body}) })
	t.Run("plain json", func(t *testing.T) { tester(t, testCase{contentType: "application/json", body: body}) })
	t.Run("malformed body", func(t *testing.T) { tester(t, testCase{contentType: ContentType, body: "agent-bouncer: no"}) })
	t.Run("null body", func(t *testing.T) { tester(t, testCase{contentType: ContentType, body: "null"}) })

	t.Run("ill-typed title keeps the rest", func(t *testing.T) {
		p, ok := Parse(ContentType, []byte(`{"type":"https://example.com/approval","title":5,"status":428,"retry_header":"X-Ask"}`))
		require.True(t, ok)
		assert.Equal(t, Problem{Type: "https://example.com/approval", Status: 428,
			Extensions: map[string]any{"retry_header": "X-Ask"}}, p)
	})
	t.Run("no content type", func(t *testing.T) { tester(t, testCase{body: body}) })
}
