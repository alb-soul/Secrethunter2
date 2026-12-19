package main

// assignguards_test.go — uji unit helper v2.7.0 (assignguards.go, preLineToken).

import (
	"math/rand"
	"strings"
	"testing"
)

func TestCredKeyBefore(t *testing.T) {
	for _, c := range []struct{ content, value, want string }{
		{`password = "letmeinplease"`, "letmeinplease", "password"},
		{`{"db_password":"letmeinplease"}`, "letmeinplease", "db_password"},
		{"DB_PASSWORD=letmeinplease\n", "letmeinplease", "DB_PASSWORD"},
		{`$pwd = 'letmeinplease';`, "letmeinplease", "pwd"},
		{`{\"password\":\"letmeinplease\"}`, "letmeinplease", "password"},
		{`const adminPassword:"letmeinplease"`, "letmeinplease", "adminPassword"},
		{`data-password="letmeinplease"`, "letmeinplease", ""}, // atribut HTML
		{`password("letmeinplease")`, "letmeinplease", ""},     // bukan assignment
		{`"letmeinplease"`, "letmeinplease", ""},
	} {
		i := strings.Index(c.content, c.value)
		if got := credKeyBefore(c.content, i); got != c.want {
			t.Errorf("credKeyBefore(%q) = %q, mau %q", c.content, got, c.want)
		}
	}
}

func TestStrongCredKey(t *testing.T) {
	strong := []string{"password", "PASSWORD", "passwd", "pwd", "pass", "passphrase", "db_password",
		"DB_PASSWORD", "adminPassword", "mysql_root_password", "smtpPass", "jwtSecret", "JWT_SECRET",
		"jwt_secret_key", "jwtSigningKey"}
	weak := []string{"", "forgotPassword", "passwordHint", "newPassword", "confirm_password", "showPassword",
		"password_label", "secret", "client_secret", "jwtKey", "jwt", "userpass", "token", "apiKey"}
	for _, k := range strong {
		if !strongCredKey(k) {
			t.Errorf("strongCredKey(%q) = false, mau true", k)
		}
	}
	for _, k := range weak {
		if strongCredKey(k) {
			t.Errorf("strongCredKey(%q) = true, mau false", k)
		}
	}
}

func TestPlausibleLowerSecret(t *testing.T) {
	for _, v := range []string{"letmeinplease", "correcthorse", "mysecretkey", "sunshineforever", "swordfish"} {
		if !plausibleLowerSecret(v) {
			t.Errorf("%q harus dianggap password masuk akal", v)
		}
	}
	for _, v := range []string{"letmein", "Letmeinplease", "required", "wachtwoord", "newpassword", "userpwd",
		"changeme", "undefined", "confirmed", "letmein123", "placeholder"} {
		if plausibleLowerSecret(v) {
			t.Errorf("%q tidak boleh dianggap password", v)
		}
	}
}

func TestAssignValueGuards(t *testing.T) {
	for _, c := range []struct {
		fn   func(string) bool
		v    string
		drop bool
	}{
		{jwtBareValueFP, "mysecretkey", false},
		{jwtBareValueFP, "Zt8sQ1xVp3LmK9", false},
		{jwtBareValueFP, "your-256-bit-secret", true},
		{jwtBareValueFP, "CHANGE_ME_IN_PRODUCTION", true},
		{jwtBareValueFP, "please-change-me-now", true},
		{jwtBareValueFP, "jwt_secret", true},
		{xAPIKeyHexFP, "3f2a9c1e4b7d4e2a9c1e3f2a9c1e4b7d", false},
		{xAPIKeyHexFP, "deadbeefdeadbeefdeadbeefdeadbeef", true},
		{xAPIKeyHexFP, "0123456789abcdef0123456789abcdef", true},
		{xAPIKeyHexFP, "12345678901234567890123456789012", true},
		{xAPIKeyHexFP, "abcdefabcdefabcdefabcdefabcdefab", true},
		{yamlTokenValueFP, "8f3kLm2Qz9xYt7RwP4vNs6Bq1", false},
		{yamlTokenValueFP, "a1b2c3d4e5f60718293a4b5c6d7e8f90", false},
		{yamlTokenValueFP, "tokenFromEnvironment2024", true},
		{yamlTokenValueFP, "release_2024_build_candidate_07", true},
		{yamlTokenValueFP, "/api/v1/auth/token/refresh2", true},
		{yamlTokenValueFP, "a1a1a1a1a1a1a1a1a1a1a1", true},
		{yamlTokenValueFP, "your-token-goes-here-123", true},
	} {
		if got := c.fn(c.v); got != c.drop {
			t.Errorf("guard(%q) = %v, mau %v", c.v, got, c.drop)
		}
	}
}

// preLineToken harus superset regex pola `token:`: setiap teks yang cocok
// dengan regex wajib lolos prefilter (kalau tidak, temuan hilang diam-diam).
func TestPreLineTokenIsSuperset(t *testing.T) {
	re := patterns[patternIndex[yamlTokenPatternName]].Regex
	pieces := []string{"token", "TOKEN", "Token", "tok", " ", "\t", "-", "- ", "\"", "'", ":", "=", "\n", "\r\n",
		"#c", "8f3kLm2Qz9xYt7RwP4vNs6Bq1", "abc", "x", "{{", "}}", "/"}
	rng := rand.New(rand.NewSource(1))
	hits := 0
	for n := 0; n < 200000; n++ {
		var b strings.Builder
		for k := 0; k < 2+rng.Intn(10); k++ {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		s := b.String()
		if re.MatchString(s) {
			hits++
			if !preLineToken(s) {
				t.Fatalf("preLineToken menolak teks yang cocok regex: %q", s)
			}
		}
	}
	if hits < 100 {
		t.Fatalf("generator terlalu jarang menghasilkan match (%d) — uji tidak bermakna", hits)
	}
	if preLineToken("var accessToken = csrfToken;\nx.token=1") || !preLineToken("a: 1\n  - 'TOKEN' = x") {
		t.Fatal("preLineToken salah klasifikasi")
	}
}

func TestAssignGuardMapsReferenceRealPatterns(t *testing.T) {
	for n := range assignValueGuards {
		if _, ok := patternIndex[n]; !ok {
			t.Errorf("assignValueGuards merujuk pola yang tidak ada: %q", n)
		}
		if !genericPatterns[n] {
			t.Errorf("%q harus generik (kalah dari pola lama di dedupe)", n)
		}
	}
}
