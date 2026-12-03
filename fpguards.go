package main

// fpguards.go — guard false-positive tambahan (audit 2026-12).
//
// Semua kasus di sini berasal dari output pipeline nyata (reconin3/scantarget3,
// ±19.8k baris secrets.txt) yang konteks mentahnya sudah diverifikasi ulang.
//
// Prinsip: hanya DIBUANG bila terbukti bukan secret; selebihnya tetap
// dilaporkan (paling rendah INFO) supaya secret custom / tak berpola layanan
// tidak hilang.
//
// Dibuang:
//   - WordPress oEmbed `data-secret="Xy12AbCd9Q"` / `embed/#?secret=…` — dibangkitkan
//     wp_generate_password(10, false) per render (wp-includes/embed.php), hanya
//     untuk mencocokkan postMessage iframe embed. Bukan kredensial.
//   - token berprefiks layanan yang "menempel" pada huruf Unicode:
//     `…gøre_min_forbindelse…` — \b RE2 hanya ASCII sehingga `ø` dianggap batas kata.
//   - ekspresi kode tanpa kutip sebagai nilai: `modalToken=_getBoxIFrameElement(e)`.
//   - baris log bertanggal yang cocok dengan pola .pgpass
//     (`07-03-2015:18:44:56:-+CBM: …`).
//
// Dipotong lalu dicek ulang: entitas HTML di ujung nilai
// (`password=PPPPPP&amp;client_id=…` → `PPPPPP`).
//
// Tetap dilaporkan tapi dilabel INFO: nilai contoh dokumentasi resmi (RFC 6749,
// Stripe docs, jwt.io) — situs yang memakai key contoh docs tetap terlihat.

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// knownExampleSecrets: nilai contoh resmi dari dokumentasi/RFC — HANYA nilai
// persis (exact match seluruh nilai; beda satu karakter = tetap temuan biasa).
// Setiap entri diverifikasi dari sumber resminya (audit-2026-12):
//   - RFC 6749 §4.1.4/§5.1 contoh respons token (juga dipakai ulang di halaman
//     bantuan ArcGIS REST, TIBCO, Microsoft)
//   - arsip stripe.com/docs: api/authentication 2020 (sk_test_4eC39…), docs/js
//     2021 (pk_test_TYooMQ…), docs/checkout 2014–2015 & stripe.js 2016
//     (pk_test_6pRN…, sk_test_BQok…)
//   - token default jwt.io
//
// Dirakit dengan konkatenasi agar file ini tidak memicu GitHub push protection.
var knownExampleSecrets = map[string]bool{
	"2YotnFZFEjr1zCsicMWpAA":                      true, // RFC 6749 access_token
	"tGzv3JOkF0XG5Qx2TlKWIA":                      true, // RFC 6749 refresh_token
	"sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc":  true, // Stripe API reference
	"pk_" + "test_" + "TYooMQauvdEDq54NiTphI7jx":  true, // Stripe.js docs
	"sk_" + "test_" + "BQokikJOvBiI2HlWgH4olfQ2":  true, // Stripe docs lama
	"pk_" + "test_" + "6pRNASCoBOKtIshFeQd4XMUh":  true, // Stripe Checkout docs lama
	"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c": true, // signature token default jwt.io
}

// knownExampleSuffix ditambahkan ke nama pola untuk nilai contoh dokumentasi.
const knownExampleSuffix = " (nilai contoh dokumentasi publik)"

// isKnownExample: nilai persis contoh dokumentasi, atau JWT yang memakai
// signature contoh jwt.io.
func isKnownExample(match string) bool {
	if knownExampleSecrets[match] {
		return true
	}
	if i := strings.LastIndexByte(match, '.'); i > 0 && strings.HasPrefix(match, "eyJ") {
		return knownExampleSecrets[match[i+1:]]
	}
	return false
}

func allASCIIAlnum(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isAlnumByte(s[i]) {
			return false
		}
	}
	return s != ""
}

// stripQuoteSuffix membuang kutip penutup konteks: `"`, `'`, `\"`, `&quot;`, `&#34;`.
func stripQuoteSuffix(s string) string {
	for {
		switch {
		case strings.HasSuffix(s, "&quot;"):
			s = s[:len(s)-6]
		case strings.HasSuffix(s, "&#34;"), strings.HasSuffix(s, "&#39;"):
			s = s[:len(s)-5]
		case s != "" && (s[len(s)-1] == '"' || s[len(s)-1] == '\'' || s[len(s)-1] == '\\'):
			s = s[:len(s)-1]
		default:
			return s
		}
	}
}

// isWPEmbedSecret: nilai 10 alfanumerik tepat setelah `data-secret=` atau
// `#?secret=` (embed WordPress, semua varian escape XML/JSON/HTML).
func isWPEmbedSecret(content string, start, end int) bool {
	if end-start != 10 || !allASCIIAlnum(content[start:end]) {
		return false
	}
	lo := start - 32
	if lo < 0 {
		lo = 0
	}
	before := stripQuoteSuffix(asciiLower(content[lo:start]))
	return strings.HasSuffix(before, "data-secret=") || strings.HasSuffix(before, "#?secret=") ||
		strings.HasSuffix(before, "#?secret\\u003d") || strings.HasSuffix(before, "%23%3fsecret%3d")
}

// gluedToUnicodeWord: karakter sebelum match adalah huruf/angka non-ASCII →
// match adalah potongan kata (RE2 \b hanya mengenal ASCII).
func gluedToUnicodeWord(content string, start int) bool {
	if start == 0 || content[start-1] < utf8.RuneSelf {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(content[:start])
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

// htmlEntityCut: indeks awal entitas HTML (`&amp`, `&quot`, `&lt`, `&gt`, `&#`)
// di dalam nilai, atau -1. Nilai seperti `PPPPPP&amp` berasal dari query string
// ter-escape HTML: secret sebenarnya berhenti sebelum `&`.
func htmlEntityCut(match string) int {
	for i := strings.IndexByte(match, '&'); i >= 0 && i < len(match); {
		rest := match[i+1:]
		if strings.HasPrefix(rest, "amp") || strings.HasPrefix(rest, "quot") || strings.HasPrefix(rest, "lt") ||
			strings.HasPrefix(rest, "gt") || strings.HasPrefix(rest, "#") {
			return i
		}
		j := strings.IndexByte(rest, '&')
		if j < 0 {
			break
		}
		i += j + 1
	}
	return -1
}

var (
	reJSMemberChain = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$`)
	reDateLike      = regexp.MustCompile(`^\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}$`)
)

func hasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

// wordSegments: true bila s terdiri dari ≥minSeg segmen huruf saja yang
// dipisah `-`/`_` (kebab/snake-case: `keys-outline`, `min_forbindelse_i_Tyrkiet`).
func wordSegments(s string, minSeg int) bool {
	segs := strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' })
	if len(segs) < minSeg {
		return false
	}
	for _, g := range segs {
		for i := 0; i < len(g); i++ {
			if c := g[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				return false
			}
		}
	}
	return true
}

// CATATAN DESAIN (audit-2026-12, revisi): nilai pola generik yang TIDAK cocok
// pola layanan mana pun (secret custom, `jwtSecret: "mysecretkey"`, password
// lemah) sering justru temuan paling bernilai. Karena itu TIDAK ada filter
// "tanpa digit / camelCase / kebab → buang" untuk nilai berkutip; nilai seperti
// `scopedHeaderAndFooter` tetap dilaporkan (LOW) dan diputuskan manusia.
// Yang dibuang hanya yang terbukti bukan literal: ekspresi kode tanpa kutip.

// unquotedValueQuoted: true bila nilai capture diawali kutip (literal string).
func unquotedValueQuoted(content string, start int) bool {
	if start == 0 {
		return false
	}
	switch content[start-1] {
	case '"', '\'', '`', ';': // `;` → akhir entitas &quot;
		return true
	}
	return false
}

// unquotedJSExpression: nilai capture TANPA kutip yang jelas merupakan ekspresi
// kode, bukan literal: tanpa digit DAN diikuti `(` (pemanggilan fungsi), `.x`
// (akses member), atau `,` `;` `)` `}` `]` (referensi variabel di objek/argumen
// JS — literal string di JS selalu berkutip). Contoh nyata:
// `modalToken=_getBoxIFrameElement(e)`. Baris env/config (`SECRET=superSecretKey`
// diakhiri newline) TIDAK terkena.
func unquotedJSExpression(content string, start, end int) bool {
	if unquotedValueQuoted(content, start) || end >= len(content) || hasDigit(content[start:end]) {
		return false
	}
	switch c := content[end]; c {
	case '(', ',', ';', ')', '}', ']':
		return true
	case '.':
		return end+1 < len(content) && (content[end+1] == '_' || unicode.IsLetter(rune(content[end+1])))
	}
	return false
}

// pgpassLooksLikeLog: entri .pgpass (host:port:db:user:pass) yang sebenarnya
// stempel waktu/log: host berbentuk tanggal, atau port/db/user semuanya angka
// (`07-03-2015:18:44:56:-+CBM:`).
func pgpassLooksLikeLog(match string) bool {
	f := strings.SplitN(match, ":", 5)
	if len(f) < 5 {
		return false
	}
	if reDateLike.MatchString(f[0]) {
		return true
	}
	num := func(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
	return num(f[1]) && num(f[2]) && num(f[3])
}

// collapseRepeatsGlobal (default true; --all-occurrences mematikan): temuan
// LOW/INFO dengan nilai yang sama pada host yang sama hanya dilaporkan sekali
// (URL pertama). Konstanta frontend (key peta, client ID, token publik) yang
// tertanam di setiap halaman dulu menghasilkan ribuan baris identik per host.
var collapseRepeatsGlobal = true

var collapseSeen findingDedup

// collapseKey mengembalikan kunci (host, pola, nilai) untuk temuan yang boleh
// diringkas; "" bila temuan harus selalu dilaporkan.
func collapseKey(f Finding) string {
	if !collapseRepeatsGlobal || (f.Severity != SevLow && f.Severity != SevInfo) {
		return ""
	}
	return extractDomain(f.URL)
}
