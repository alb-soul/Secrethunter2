package main

// audit3_fp_test.go — regresi audit 2026-12: false positive dari output pipeline
// nyata (reconin3/scantarget3). Setiap kasus diambil dari konteks mentah halaman
// aslinya; sisi positif memastikan secret sungguhan di konteks serupa tetap lolos.

import (
	"bytes"
	"testing"
)

func TestAudit3WordPressEmbedSecret(t *testing.T) {
	// oEmbed format=xml (kutip literal di dalam XML) — persis bentuk respons WordPress
	xml := `<oembed><height>338</height><html>&lt;blockquote class="wp-embedded-content" data-secret="PprkGQ3R2y"&gt;&lt;a href="https://x.test/"&gt;Home&lt;/a&gt;&lt;/blockquote&gt;&lt;iframe sandbox="allow-scripts" security="restricted" src="https://x.test/embed/#?secret=PprkGQ3R2y" width="600" height="338" data-secret="PprkGQ3R2y" class="wp-embedded-content"&gt;&lt;/iframe&gt;</html></oembed>`
	mustNotFire(t, xml, "Generic Secret / Password in code")
	// format json / HTML ter-escape
	mustNotFire(t, `{"html":"<blockquote class=\"wp-embedded-content\" data-secret=\"w2R0vMEhOy\">"}`, "Generic Secret / Password in code")
	mustNotFire(t, `&lt;iframe data-secret=&quot;O1GZvpFIjX&quot; src=&quot;https://x/embed/#?secret=O1GZvpFIjX&quot;`, "Generic Secret / Password in code")
	// secret 10 char sungguhan di konteks lain tetap terdeteksi
	mustFire(t, `const cfg = {client_secret: "Ab12Cd34Ef"};`, "Generic Secret / Password in code")
	if !isWPEmbedSecret(`data-secret="PprkGQ3R2y"`, 13, 23) || isWPEmbedSecret(`api_secret="PprkGQ3R2y"`, 12, 22) {
		t.Fatal("isWPEmbedSecret salah klasifikasi")
	}
}

// Nilai contoh dokumentasi resmi TIDAK dibuang: tetap dilaporkan, dilabel INFO
// (exact match saja — beda satu karakter = temuan biasa).
func TestAudit3KnownDocExamples(t *testing.T) {
	cases := []struct{ content, pattern string }{
		{`{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"example"}`, "Generic Secret / Password in code"},
		{cat(`stripe.setPublishableKey("pk_`, "test_", "6pRNASCoBOKtIshFeQd4XMUh", `")`), "Stripe Test Publishable Key"},
		{cat(`curl https://api.stripe.com/v1/charges -u sk_`, "test_", "4eC39HqLyjWDarjtT1zdp7dc:"), "Stripe Test Secret Key"},
		{`token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.` + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" + `"`, "JSON Web Token (JWT)"},
	}
	for _, c := range cases {
		if got := sevOf(c.content, c.pattern+knownExampleSuffix); got != SevInfo {
			t.Fatalf("%s: contoh docs harus tetap dilaporkan sebagai INFO berlabel, got %q (fired=%v)", c.pattern, got, patternsFired(c.content))
		}
	}
	// exact match: satu karakter berbeda → temuan biasa dengan severity aslinya
	if got := sevOf(cat(`STRIPE=sk_`, "test_", "4eC39HqLyjWDarjtT1zdp7dX"), "Stripe Test Secret Key"); got != SevMedium {
		t.Fatalf("variasi key contoh docs harus tetap MEDIUM, got %q", got)
	}
	// --no-public menyembunyikannya (sama seperti temuan publik lain)
	noPublicGlobal = true
	defer func() { noPublicGlobal = false }()
	mustNotFire(t, cases[0].content, "Generic Secret / Password in code")
}

func TestAudit3AppleMapKitJWT(t *testing.T) {
	hdr := b64u(`{"kid":"73GJDLBP4H","typ":"JWT","alg":"ES256"}`)
	sig := rep("F6ur_8R8qrn2P6NC5MQNejyUrwtmIBOi2XT715RY9BnU8LoKjmhHk8ZzzEvQ4oV33f3nFGeCcBMfMLjAsG_o6Q", 86)
	mapkit := hdr + "." + b64u(`{"iss":"D6GJQHWNYB","iat":1756566564,"origin":"www.bmkg.go.id"}`) + "." + sig
	if got := sevOf(`window.__NUXT__.config={public:{mapKit:"`+mapkit+`"}}`, "Apple MapKit JS Token (JWT, origin-bound — cek quota abuse)"); got != SevLow {
		t.Fatalf("token MapKit JS harus LOW (lead quota abuse), got %q (fired=%v)", got, patternsFired(mapkit))
	}
	// tanpa klaim origin / alg lain → tetap JWT biasa (LOW)
	noOrigin := hdr + "." + b64u(`{"iss":"D6GJQHWNYB","iat":1756566564}`) + "." + sig
	if got := sevOf(noOrigin, "JSON Web Token (JWT)"); got != SevLow {
		t.Fatalf("ES256 tanpa origin harus tetap JWT LOW, got %q", got)
	}
}

func TestAudit3PublicFrontendKeys(t *testing.T) {
	// Weglot: publik by design, tapi yang dicari miskonfigurasi whitelist domain
	// (quota abuse) → LOW sebagai lead, bukan INFO
	if got := sevOf(`Weglot.initialize({ api_key: 'wg_1f87ba946d7ac5046b8a0bb7d5ff5bca8' });`, "Weglot API Key"); got != SevLow {
		t.Fatalf("Weglot api_key harus LOW, got %q", got)
	}
	if got := sevOf(cat(`Stripe("pk_`, "test_", "51H7s9XAbCdEfGhIjKlMnOpQr2026", `")`), "Stripe Test Publishable Key"); got != SevInfo {
		t.Fatalf("pk_test_ harus INFO, got %q", got)
	}
	if got := sevOf(cat(`RK="rk_`, "test_", "51H7s9XAbCdEfGhIjKlMnOpQr2026", `"`), "Stripe Test Restricted Key"); got != SevMedium {
		t.Fatalf("rk_test_ harus MEDIUM, got %q", got)
	}
}

func TestAudit3UnicodeGluedToken(t *testing.T) {
	// slug Denmark di data-title: RE2 \b menganggap `ø` batas kata
	mustNotFire(t, `<a data-toggle="collapse" data-title="Vil_en_VPN_gøre_min_forbindelse_i_Tyrkiet_langsommere?">`, "Resend API Key (re_)")
	mustNotFire(t, `x="ståre_Ab12Cd34_EfGh56IjKl78MnOp90QrStUv"`, "Resend API Key (re_)")
	// token setelah tanda baca full-width (bukan huruf) tetap terdeteksi
	mustFire(t, cat("令牌：re_", "Ab12Cd34_EfGh56IjKl78MnOp90QrStUv"), "Resend API Key (re_)")
}

func TestAudit3PgpassLogLines(t *testing.T) {
	mustNotFire(t, "example:\n\n07-03-2015:18:44:56:-+CBM: 1872,50,1,1,154545 Talktime\n", "PostgreSQL .pgpass entry")
	mustNotFire(t, "2024/01/31:10:22:33:deploy-ok\n", "PostgreSQL .pgpass entry")
	mustFire(t, "db.internal:5432:appdb:svc_app:Zt8sQ1xVp3\n", "PostgreSQL .pgpass entry")
}

func TestAudit3HTMLEntityInValue(t *testing.T) {
	forum := `https://eu.example.net/api/oauth/token?grant_type=password&amp;username=ABC@DDDDD.CCCC&amp;password=PPPPPP&amp;client_id=IIIIIIII`
	mustNotFire(t, forum, "Password assignment bare (env/config)")
	// password yang tampak contoh tapi bukan placeholder persis tetap dilaporkan
	// (bisa saja nyata) — hanya ekor entitasnya yang dipotong
	for _, f := range scanContent("t://x", `url=/login?user=a&amp;password=myPassword!&amp;next=/`) {
		if f.Pattern == "Password assignment bare (env/config)" && f.Match != "myPassword!" {
			t.Fatalf("nilai harus dipotong sebelum &amp, got %q", f.Match)
		}
	}
	// password nyata di query ter-escape → dilaporkan TANPA ekor &amp
	fs := scanContent("t://x", `/token?grant_type=password&amp;password=Zt8sQ1xVp3&amp;client_id=x`)
	for _, f := range fs {
		if f.Pattern == "Password assignment bare (env/config)" {
			if f.Match != "Zt8sQ1xVp3" {
				t.Fatalf("nilai harus dipotong sebelum entitas, got %q", f.Match)
			}
			return
		}
	}
	t.Fatalf("password nyata di query ter-escape tidak terdeteksi: %v", patternsFired(`password=Zt8sQ1xVp3&amp;client_id=x`))
}

// Hanya ekspresi kode TANPA kutip yang dibuang; nilai berkutip (secret custom,
// walau tanpa digit / camelCase / kebab) dan baris env tetap dilaporkan.
func TestAudit3JSExpressionValues(t *testing.T) {
	// dibuang: pemanggilan fungsi / referensi variabel JS
	mustNotFire(t, `var modalToken=_getBoxIFrameElement(e),t=1;`, "Modal API Key (context)")
	mustNotFire(t, `this.modalKey = getModalConfigurationValue(a);`, "Modal API Key (context)")
	mustNotFire(t, `x={modalKey:someModalConfigurationValue};`, "Modal API Key (context)")
	mustNotFire(t, `password=widgetData.widget.data.templateData.password;`, "Password assignment bare (env/config)")

	// tetap dilaporkan: literal berkutip & baris env/config tanpa kutip
	mustFire(t, cat(`MODAL_TOKEN="ak-`, "Xk3Lm9Pq2Rs7Tv1Wx8Yz4", `"`), "Modal API Key (context)")
	mustFire(t, "MODAL_TOKEN=superSecretModalTokenValue\n", "Modal API Key (context)")
	for _, c := range []struct{ s, pattern string }{
		{`secret: "scopedHeaderAndFooter"`, "Generic Secret / Password in code"},
		{`apiKey: "keys-outline"`, "Generic API Key in code"},
		{`apiKey: "internalservicekey"`, "Generic API Key in code"},
		{`client_secret: "HiddenInPlainSight"`, "Generic Secret / Password in code"},
		{`apiKey: "a8f3k2m9x1q7"`, "Generic API Key in code"},
	} {
		if got := sevOf(c.s, c.pattern); got != SevLow {
			t.Fatalf("nilai custom berkutip harus tetap dilaporkan LOW: %q → %q (fired=%v)", c.s, got, patternsFired(c.s))
		}
	}
	if !unquotedJSExpression("k:fooBar,", 2, 8) || unquotedJSExpression("k:\"fooBar\",", 3, 9) || unquotedJSExpression("K=fooBarBaz\n", 2, 11) {
		t.Fatal("unquotedJSExpression salah klasifikasi")
	}
}

func TestAudit3CollapseRepeatedLowInfo(t *testing.T) {
	emitDedup, collapseSeen = findingDedup{}, findingDedup{}
	defer func() { emitDedup, collapseSeen, collapseRepeatsGlobal = findingDedup{}, findingDedup{}, true }()
	cfg := &Config{NoColor: true}
	var buf bytes.Buffer
	stats := newOutputStats()
	low := func(u string) Finding {
		return Finding{URL: u, Pattern: "Generic API Key in code", Match: "cb1_5fkb_1_abebe0694408a2cf07075209", Severity: SevLow}
	}
	high := func(u string) Finding {
		return Finding{URL: u, Pattern: "Google API Key", Match: "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7", Severity: SevHigh}
	}
	collapseRepeatsGlobal = true
	for _, u := range []string{"https://a.test/1", "https://a.test/2", "https://a.test/3", "https://b.test/1"} {
		emit(cfg, low(u), &buf, nil, stats)
		emit(cfg, high(u), &buf, nil, stats)
	}
	if n := bytes.Count(buf.Bytes(), []byte("cb1_5fkb")); n != 2 {
		t.Fatalf("LOW berulang harus 1 baris per host (2 host), got %d:\n%s", n, buf.String())
	}
	if n := bytes.Count(buf.Bytes(), []byte("AIzaSy")); n != 4 {
		t.Fatalf("HIGH tidak boleh diringkas, got %d", n)
	}
	// --all-occurrences
	buf.Reset()
	emitDedup, collapseSeen, collapseRepeatsGlobal = findingDedup{}, findingDedup{}, false
	for _, u := range []string{"https://a.test/1", "https://a.test/2"} {
		emit(cfg, low(u), &buf, nil, stats)
	}
	if n := bytes.Count(buf.Bytes(), []byte("cb1_5fkb")); n != 2 {
		t.Fatalf("--all-occurrences harus melaporkan semua URL, got %d", n)
	}
}
