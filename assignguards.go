package main

// assignguards.go — v2.7.0 (butir 17): pelonggaran recall pola assignment +
// guard noise-nya. Uji: audit4_recall_test.go.
//
// A1  isHumanCredFP membuang nilai "lemah" (huruf kecil semua, tanpa digit,
//     < 16 char) — termasuk password nyata seperti `letmeinplease`. Nilai seperti
//     itu kini DIPERTAHANKAN bila kuncinya kunci password kuat (password, passwd,
//     pwd, pass, passphrase, db_password, adminPassword, …) atau kunci secret JWT
//     (jwtSecret, JWT_SECRET_KEY) — lihat strongCredKey — dan nilainya masuk akal
//     sebagai password (plausibleLowerSecret). Tidak berlaku di baris JS
//     minified (bundle i18n) dan untuk atribut HTML (`data-password=`).
// A2  guard nilai untuk tiga pola tanpa kutip di patterns_2026c.go.

import (
	"math"
	"regexp"
	"strings"
)

// credKeyBefore mengembalikan nama kunci assignment tepat di kiri nilai yang
// dimulai di content[start]: `password = "x"`, `"db_password": "x"`,
// `PASSWORD=x`, `$pwd = 'x'`, `{\"password\":\"x\"}`. "" bila kiri nilai bukan
// `kunci [=:] nilai`, atau kunci adalah atribut ber-tanda-hubung (`data-password=`).
func credKeyBefore(content string, start int) string {
	lo := start - 96
	if lo < 0 {
		lo = 0
	}
	i := start
	skipQuote := func() {
		if i > lo && (content[i-1] == '"' || content[i-1] == '\'') {
			i--
			if i > lo && content[i-1] == '\\' {
				i--
			}
		}
	}
	skipSpace := func() {
		for i > lo && (content[i-1] == ' ' || content[i-1] == '\t') {
			i--
		}
	}
	skipQuote() // kutip pembuka nilai
	skipSpace()
	if i <= lo || (content[i-1] != '=' && content[i-1] != ':') {
		return ""
	}
	i--
	skipSpace()
	skipQuote() // kutip penutup kunci
	end := i
	for i > lo && (isAlnumByte(content[i-1]) || content[i-1] == '_') {
		i--
	}
	if i == end || (i > 0 && content[i-1] == '-') {
		return ""
	}
	return content[i:end]
}

// credKeyTokens memecah nama kunci menjadi kata huruf kecil:
// DB_PASSWORD → [db password], adminPassword → [admin password].
func credKeyTokens(key string) []string {
	var out []string
	start := 0
	flush := func(end int) {
		if end > start {
			out = append(out, strings.ToLower(key[start:end]))
		}
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c == '_':
			flush(i)
			start = i + 1
		case c >= 'A' && c <= 'Z' && i > start && (key[i-1] >= 'a' && key[i-1] <= 'z' || key[i-1] >= '0' && key[i-1] <= '9'):
			flush(i)
			start = i
		}
	}
	flush(len(key))
	return out
}

// credKeyUIWords: kata di depan "password" yang menandai kunci UI/i18n/validasi
// (forgotPassword, passwordHint tidak berakhir "password" jadi tak perlu),
// bukan kredensial: nilainya label/pesan, bukan password.
var credKeyUIWords = map[string]bool{
	"forgot": true, "lost": true, "reset": true, "change": true, "update": true,
	"new": true, "old": true, "current": true, "confirm": true, "confirmation": true,
	"repeat": true, "retype": true, "verify": true, "verification": true,
	"show": true, "hide": true, "toggle": true, "enter": true, "label": true,
	"placeholder": true, "hint": true, "help": true, "tooltip": true, "error": true,
	"errors": true, "invalid": true, "wrong": true, "incorrect": true, "mismatch": true,
	"title": true, "text": true, "msg": true, "message": true, "field": true,
	"input": true, "policy": true, "strength": true, "min": true, "max": true,
	"length": true, "rule": true, "rules": true, "regex": true, "pattern": true,
	"visibility": true, "visible": true, "mask": true, "icon": true, "btn": true,
	"button": true, "link": true, "url": true, "page": true, "form": true,
	"modal": true, "dialog": true, "required": true, "valid": true, "validation": true,
	"type": true, "name": true, "id": true, "i18n": true, "lang": true, "locale": true,
}

// strongCredKey: kunci yang nilainya hampir pasti kredensial — kata terakhir
// password/passwd/pwd/pass/passphrase (tanpa kata UI di depannya), atau secret
// penandatangan JWT (jwt…secret, jwt…secret key, jwt…signing key).
func strongCredKey(key string) bool {
	toks := credKeyTokens(key)
	if len(toks) == 0 {
		return false
	}
	last := toks[len(toks)-1]
	switch last {
	case "password", "passwd", "pwd", "pass", "passphrase":
		for _, t := range toks[:len(toks)-1] {
			if credKeyUIWords[t] {
				return false
			}
		}
		return true
	case "secret", "key":
		hasJWT := false
		for _, t := range toks {
			if t == "jwt" {
				hasJWT = true
			}
		}
		if !hasJWT {
			return false
		}
		if last == "secret" {
			return true
		}
		prev := ""
		if len(toks) >= 2 {
			prev = toks[len(toks)-2]
		}
		return prev == "secret" || prev == "signing"
	}
	return false
}

// weakValueNoise: kata huruf kecil ≥8 char yang lazim menjadi NILAI kunci
// password tetapi bukan password: terjemahan "password" (label i18n), aturan
// validasi (Laravel/vee-validate), dan kata UI/status.
var weakValueNoise = map[string]bool{
	// terjemahan "password" (ASCII, huruf kecil)
	"kennwort": true, "wachtwoord": true, "wagwoord": true, "contrasena": true,
	"contrasenya": true, "contrasinal": true, "salasana": true, "tunnussana": true,
	"adgangskode": true, "losenord": true, "lykilord": true, "slaptazodis": true,
	"katasandi": true, "katalaluan": true, "nenosiri": true, "pasahitza": true,
	"kupuhipa": true, "jelszavak": true, "wachtwoorden": true,
	// aturan validasi / status
	"confirmed": true, "nullable": true, "sometimes": true, "mandatory": true,
	"different": true, "plaintext": true, "encrypted": true, "protected": true,
	"invisible": true, "obscured": true, "unchanged": true, "required": true,
	"optional": true, "invalid": true, "incorrect": true, "mismatch": true,
	"notrequired": true, "minlength": true, "maxlength": true, "alphanum": true,
	"sensitive": true, "security": true, "settings": true, "personal": true,
	"account": true, "accounts": true, "profile": true, "register": true,
	"registration": true, "username": true, "usernames": true, "credential": true,
	"credentials": true, "authentication": true, "authenticate": true,
	"authorization": true, "continue": true, "remember": true, "rememberme": true,
	"forgotten": true, "recovery": true, "strength": true, "textfield": true,
	"inputfield": true, "formfield": true, "hidden": true, "visible": true,
	"disabled": true, "readonly": true, "autocomplete": true, "placeholder": true,
	"variable": true, "property": true, "argument": true, "parameter": true,
	"undefined": true, "nothing": true, "notset": true, "unknown": true,
	"redacted": true, "censored": true, "sanitized": true, "filtered": true,
	"hashedvalue": true, "encoded": true, "masked": true,
}

// plausibleLowerSecret: nilai huruf kecil ASCII 8–64 char yang masuk akal
// sebagai password nyata (bukan label, nama field, aturan validasi, placeholder).
func plausibleLowerSecret(v string) bool {
	if len(v) < 8 || len(v) > 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 'a' || v[i] > 'z' {
			return false
		}
	}
	if uiNoiseWords[v] || jsPropNoise[v] || credPlaceholderWords[v] || weakValueNoise[v] || isPlaceholder(v) {
		return false
	}
	// nama field / label: newpassword, passwordfield, userpwd, passwort, passcode
	return !strings.Contains(v, "pass") && !strings.Contains(v, "pwd")
}

// ─── A2: guard nilai pola tanpa kutip ───────────────────────────────────────

// assignValueGuards: nama pola → true bila nilai harus dibuang.
var assignValueGuards = map[string]func(string) bool{
	jwtBarePatternName:   jwtBareValueFP,
	xAPIKeyPatternName:   xAPIKeyHexFP,
	yamlTokenPatternName: yamlTokenValueFP,
}

// reEnvVarName: nilai yang sendiri berbentuk nama variabel env
// (`JWT_SECRET=CHANGE_ME_IN_PRODUCTION`, `JWT_SECRET=VAULT_JWT_SECRET`).
var reEnvVarName = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)

func lowerHasAny(lv string, subs ...string) bool {
	for _, s := range subs {
		if strings.Contains(lv, s) {
			return true
		}
	}
	return false
}

// jwtBareValueFP: placeholder khas file contoh .env (`your-256-bit-secret`
// = default jwt.io, `change-me`, `CHANGE_ME_IN_PRODUCTION`) dan nilai yang
// sama dengan nama kuncinya. Secret lemah tetap dilaporkan (`mysecretkey`).
func jwtBareValueFP(v string) bool {
	lv := strings.ToLower(v)
	if strings.HasPrefix(lv, "your") || strings.HasPrefix(lv, "<") || reEnvVarName.MatchString(v) {
		return true
	}
	if lowerHasAny(lv, "change_me", "change-me", "changethis", "change_this", "change-this", "set_me", "set-me", "todo") {
		return true
	}
	k := strings.NewReplacer("_", "", "-", "", ".", "").Replace(lv)
	return k == "jwtsecret" || k == "jwtsecretkey" || k == "jwtsigningkey"
}

// periodic: s adalah pengulangan unit pendek (≤8 char): deadbeefdeadbeef….
func periodic(s string) bool {
	for p := 1; p <= 8 && p < len(s); p++ {
		ok := true
		for i := p; i < len(s); i++ {
			if s[i] != s[i-p] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// xAPIKeyHexFP: hex contoh dokumentasi — tanpa digit atau tanpa huruf a-f,
// urutan 0123456789abcdef, atau pengulangan unit pendek.
func xAPIKeyHexFP(v string) bool {
	lv := strings.ToLower(v)
	if !hasDigit(lv) || strings.Trim(lv, "0123456789") == "" {
		return true
	}
	return periodic(lv) || lowerHasAny(lv, "0123456789abcdef", "abcdef0123456789", "123456789abcdef")
}

// letterDigitTransitions menghitung pergantian huruf↔digit antar karakter
// bersebelahan. Token acak berganti kelas berkali-kali; identifier/slug
// (`tokenFromEnvironment2024`, `release_2024_build_07`) hampir tidak pernah.
func letterDigitTransitions(s string) int {
	n := 0
	for i := 1; i < len(s); i++ {
		a, b := s[i-1], s[i]
		da, db := a >= '0' && a <= '9', b >= '0' && b <= '9'
		la := a >= 'a' && a <= 'z' || a >= 'A' && a <= 'Z'
		lb := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
		if (da && lb) || (la && db) {
			n++
		}
	}
	return n
}

// shannonBits: entropi Shannon per karakter.
func shannonBits(s string) float64 {
	if s == "" {
		return 0
	}
	var cnt [256]int
	for i := 0; i < len(s); i++ {
		cnt[s[i]]++
	}
	h, n := 0.0, float64(len(s))
	for _, c := range cnt {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// yamlTokenValueFP: nilai `token:` harus tampak acak — ada huruf dan digit,
// ≥3 pergantian huruf↔digit, entropi ≥3 bit/char; path (`/api/…`), placeholder
// (`your-token-…`) dan slug kata dibuang.
func yamlTokenValueFP(v string) bool {
	lv := strings.ToLower(v)
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, ".") || strings.HasPrefix(lv, "your") || lowerHasAny(lv, "token", "change", "replace") {
		return true
	}
	if !hasDigit(v) || letterDigitTransitions(v) < 3 || shannonBits(v) < 3.0 {
		return true
	}
	return wordSegments(v, 3) || periodic(v)
}
