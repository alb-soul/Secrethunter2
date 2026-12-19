package main

// audit4_recall_test.go — butir 17 (v2.7.0): pelonggaran recall pola assignment
// beserta uji noise-nya.
//
//   A1  password huruf kecil yang masuk akal (`letmeinplease`) tidak lagi dibuang
//       bila kuncinya kunci password kuat (password/passwd/pwd/pass/passphrase,
//       db_password, adminPassword, …) atau kunci secret JWT (jwtSecret).
//   A2  pola assignment TANPA kutip: `JWT_SECRET=…` (.env/shell/compose/Spring),
//       `x-api-key: <hex panjang>` (header/config), `token: <nilai berentropi>`
//       (YAML/INI/.env).
//
// Sisi noise: label i18n, skema OpenAPI, placeholder/kata umum, JS minified, CSS,
// form HTML, dan `token:` berisi nama variabel / template. Semua sampel noise
// harus menghasilkan NOL temuan (bukan hanya nol dari pola baru), dan sampel
// positif harus terdeteksi oleh pola yang disebut.
//
// Semua nilai di sini sintetis.

import (
	"strings"
	"testing"
)

type recallCase struct {
	name    string
	content string
	pattern string // "" = noise: tidak boleh ada temuan sama sekali
}

const (
	patPwQuoted  = "Password assignment (quoted or bare)"
	patPwBare    = "Password assignment bare (env/config)"
	patPassPwd   = "Password assignment (pass/pwd)"
	patGeneric   = "Generic Secret / Password in code"
	patJWTBare   = "JWT Secret assignment bare (env/config)"
	patXAPIKey   = "X-API-Key header value (hex)"
	patYAMLToken = "Token assignment (YAML/config)"
)

func recallPositives() []recallCase {
	return []recallCase{
		// ── A1: password huruf kecil di konteks kunci password kuat ──
		{"A1 quoted", `password = "letmeinplease"`, patPwQuoted},
		{"A1 env bare", "DB_PASSWORD=letmeinplease\n", patPwBare},
		{"A1 json api", `{"user":"svc_backup","password":"letmeinplease"}`, patGeneric},
		{"A1 php", `$db_password = 'correcthorsebattery';`, patGeneric},
		{"A1 yaml admin", "admin_password: \"sunshineforever\"\n", patGeneric},
		{"A1 camel", `const adminPassword = "trustnoonehere";`, patGeneric},
		{"A1 jwtSecret", `jwtSecret = "mysecretkey"`, patGeneric},
		{"kontrol pass/pwd", `PASS='trustnoone'`, patPassPwd},
		// ── A2: JWT_SECRET tanpa kutip ──
		{"A2 env", "JWT_SECRET=mysecretkey\n", patJWTBare},
		{"A2 export", "export JWT_SECRET=Zt8sQ1xVp3LmK9\n", patJWTBare},
		{"A2 compose", "    environment:\n      - JWT_SECRET=s3cr3t-signing-k3y\n", patJWTBare},
		{"A2 yaml", "  APP_JWT_SECRET_KEY: Zt8sQ1xVp3LmK9aB\n", patJWTBare},
		{"A2 spring", "jwt.secret=Zt8sQ1xVp3LmK9aB\n", patJWTBare},
		{"A2 docker inspect", `"Env":["PATH=/usr/bin","JWT_SECRET=Zt8sQ1xVp3LmK9aB"]`, patJWTBare},
		// ── A2: x-api-key hex tanpa kutip ──
		{"A2 header", "x-api-key: 3f2a9c1e4b7d4e2a9c1e3f2a9c1e4b7d\r\n", patXAPIKey},
		{"A2 curl", `curl -H "X-Api-Key: 9b1f7c2e8d4a6b3c5e7f9a1b2c3d4e5f6a7b8c9d" https://api.example.test/v1`, patXAPIKey},
		{"A2 config", "X-API-KEY = 5e8d1c7a9b3f2e6d4c8a0b1f7e3d9c2a5b6f8e1d\n", patXAPIKey},
		// ── A2: token: berentropi (YAML/INI/.env) ──
		{"A2 yaml token", "auth:\n  token: 8f3kLm2Qz9xYt7RwP4vNs6Bq1\n", patYAMLToken},
		{"A2 yaml token quoted", "  token: \"Zt8sQ1xVp3LmK9aB7cD5eF3gH\"\n", patYAMLToken},
		{"A2 env token", "TOKEN=Zt8sQ1xVp3LmK9aB7cD5eF3gH\n", patYAMLToken},
		{"A2 ini token hex", "[api]\ntoken = a1b2c3d4e5f60718293a4b5c6d7e8f90\n", patYAMLToken},
		{"A2 yaml list token", "- token: Qm9vN2tLm3Pz8XyT4wRv6Ns1\n", patYAMLToken},
	}
}

func recallNoise() []recallCase {
	minified := `!function(e){var t={};function n(r){return t[r]}n.d=function(e,t,r){Object.defineProperty(e,t,{enumerable:!0,get:r})},` +
		`e.exports={login:"Anmelden",password:"wachtwoord",passwordHint:"Mindestens acht Zeichen",token:e.token,jwtSecret:n.jwtSecret,` +
		`headers:{"x-api-key":r.apiKey,Authorization:"Bearer "+o},auth:{password:i.password,token:a}},` +
		`n(n.s=12)}([function(e,t){e.exports={submit:"Absenden",cancel:"Abbrechen",required:"Pflichtfeld"}}]);`
	n := []recallCase{
		// ── label i18n ──
		{"i18n en", `{"login":"Login","password":"Password","forgot":"Forgot password?"}`, ""},
		{"i18n nl", "{\n  \"password\": \"wachtwoord\",\n  \"username\": \"gebruikersnaam\"\n}", ""},
		{"i18n de", "password: \"kennwort\"\n", ""},
		{"i18n fi", `"password":"salasana"`, ""},
		{"i18n id", "{\n  \"password\": \"katasandi\"\n}", ""},
		{"i18n id spasi", `{"password": "Kata sandi"}`, ""},
		{"i18n forgot", `forgotPassword: "lupasandi"`, ""},
		// ── skema OpenAPI ──
		{"openapi json", `"password": {"type": "string", "format": "password", "example": "string"}`, ""},
		{"openapi yaml", "password:\n  type: string\n  format: password\ntoken:\n  type: string\n  description: Access token\n", ""},
		{"openapi token json", `"token": {"type": "string", "minLength": 20}`, ""},
		// ── placeholder / kata umum ──
		{"ph required", `password: "required"`, ""},
		{"ph changeme", `password = "changeme"`, ""},
		{"ph undefined", "PASSWORD=undefined\n", ""},
		{"ph null", `password: "null"`, ""},
		{"ph string", `"password": "string"`, ""},
		{"ph confirmed", `password: "confirmed"`, ""},
		{"ph nullable", `password: "nullable"`, ""},
		{"ph field name", `password: "newpassword"`, ""},
		{"ph field name 2", `password: "currentpassword"`, ""},
		{"jwt template", "JWT_SECRET=${JWT_SECRET}\n", ""},
		{"jwt var", "JWT_SECRET=$JWT_SECRET\n", ""},
		{"jwt changeme", "JWT_SECRET=changeme\n", ""},
		{"jwt jwt.io", "JWT_SECRET=your-256-bit-secret\n", ""},
		{"jwt your_", "JWT_SECRET=your_jwt_secret_here\n", ""},
		{"jwt angle", "JWT_SECRET=<your-secret>\n", ""},
		{"jwt secret", "JWT_SECRET=secret\n", ""},
		{"jwt caps", "JWT_SECRET=CHANGE_ME_IN_PRODUCTION\n", ""},
		{"jwt empty", "JWT_SECRET=\nOTHER=1\n", ""},
		{"jwt undefined", "JWT_SECRET=undefined\n", ""},
		{"jwt ts type", "interface Env {\n  JWT_SECRET: string;\n}\n", ""},
		{"jwt process.env", "const JWT_SECRET = process.env.JWT_SECRET;\n", ""},
		{"jwt zod", "  JWT_SECRET: z.string().min(32),\n", ""},
		{"jwt joi", "  JWT_SECRET: Joi.string().required()\n", ""},
		{"xkey template", "x-api-key: {{apiKey}}\n", ""},
		{"xkey angle", "x-api-key: <your-api-key>\n", ""},
		{"xkey xxx", "x-api-key: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n", ""},
		{"xkey zeros", "x-api-key: 00000000000000000000000000000000\n", ""},
		{"xkey seq", "x-api-key: 0123456789abcdef0123456789abcdef\n", ""},
		{"xkey repeat", "x-api-key: deadbeefdeadbeefdeadbeefdeadbeef\n", ""},
		{"xkey short", "x-api-key: 3f2a9c1e4b7d\n", ""},
		{"xkey var", "  'x-api-key': apiKey,\n", ""},
		// ── token: nama variabel / template ──
		{"tok helm", "token: {{ .Values.token }}\n", ""},
		{"tok gha", "        token: ${{ secrets.GITHUB_TOKEN }}\n", ""},
		{"tok env ref", "token: ${TOKEN}\n", ""},
		{"tok ident", "token: tokenFromEnvironmentVariable\n", ""},
		{"tok ident digit", "token: tokenFromEnvironment2024\n", ""},
		{"tok member", "  token: this.props.authenticationToken\n", ""},
		{"tok process.env", "  token: process.env.API_TOKEN_VALUE\n", ""},
		{"tok call", "  token: getAuthenticationToken()\n", ""},
		{"tok null", "token: null\n", ""},
		{"tok string", "token: string\n", ""},
		{"tok label", "token: \"Token\"\n", ""},
		{"tok path", "token: /api/v1/auth/token/refresh2\n", ""},
		{"tok snake", "token: my_super_long_token_name_here\n", ""},
		{"tok snake digit", "token: release_2024_build_candidate_07\n", ""},
		{"tok letters", "token: abcdefghijklmnopqrstuvwxyz\n", ""},
		{"tok js prop", "  token: accessTokenValue2,\n", ""},
		{"tok angle", "token: <YOUR_TOKEN_HERE>\n", ""},
		{"tok mustache", "token: \"{{token}}\"\n", ""},
		{"tok percent", "token: '%TOKEN%'\n", ""},
		{"tok placeholder", "token: your-token-goes-here-123\n", ""},
		{"tok dup x", "token: xxxxxxxxxxxxxxxxxxxxxxxxxxxx\n", ""},
		// ── JS minified / CSS / form HTML ──
		{"js minified", minified, ""},
		{"css", `.password-field{color:red}input[type=password]{border:1px solid #ccc}.token:hover{opacity:.8}`, ""},
		{"html form", `<form><label for="password">Password</label><input type="password" name="password" id="password" autocomplete="current-password" placeholder="Enter your password" required></form>`, ""},
		// (`data-password="togglevisibility"` — ≥16 huruf kecil — sudah dilaporkan
		// sejak sebelum v2.7.0 dan sengaja tidak diubah di sini; lihat AUDIT.md.)
		{"html data attr", `<button class="toggle" data-password="toggleview">Show</button>`, ""},
		{"html csrf", `<input name="token" type="hidden" value="{{csrf_token}}">`, ""},
	}
	return n
}

// TestAudit4RecallAndNoise: angka TP/FN/FP dicatat (go test -v) untuk laporan.
func TestAudit4RecallAndNoise(t *testing.T) {
	tp, fn, fp := 0, 0, 0
	var misses, fps []string
	for _, c := range recallPositives() {
		ok := false
		for _, f := range scanContent("t://x", c.content) {
			if f.Pattern == c.pattern {
				ok = true
			}
		}
		if ok {
			tp++
		} else {
			fn++
			misses = append(misses, c.name+" → "+strings.Join(patternsFired(c.content), ","))
		}
	}
	noiseFindings := 0
	for _, c := range recallNoise() {
		fs := scanContent("t://x", c.content)
		if len(fs) > 0 {
			fp++
			noiseFindings += len(fs)
			for _, f := range fs {
				fps = append(fps, c.name+" → "+f.Pattern+" | "+f.Match)
			}
		}
	}
	t.Logf("positif=%d noise=%d | TP=%d FN=%d | sampel noise ber-temuan (FP)=%d (%d temuan)",
		len(recallPositives()), len(recallNoise()), tp, fn, fp, noiseFindings)
	for _, m := range misses {
		t.Logf("FN: %s", m)
	}
	for _, m := range fps {
		t.Logf("FP: %s", m)
	}
	if fn > 0 || fp > 0 {
		t.Fatalf("recall/noise tidak sesuai: FN=%d FP=%d", fn, fp)
	}
}

// Severity pola baru: secret penandatangan JWT = HIGH (pemalsuan sesi),
// x-api-key/token tak dikenal = MEDIUM, password lemah ikut severity polanya.
func TestAudit4Severity(t *testing.T) {
	for _, c := range []struct{ content, pattern, sev string }{
		{"JWT_SECRET=mysecretkey\n", patJWTBare, SevHigh},
		{"x-api-key: 3f2a9c1e4b7d4e2a9c1e3f2a9c1e4b7d\n", patXAPIKey, SevMedium},
		{"token: 8f3kLm2Qz9xYt7RwP4vNs6Bq1\n", patYAMLToken, SevMedium},
		{`password = "letmeinplease"`, patPwQuoted, SevMedium},
		{`jwtSecret = "mysecretkey"`, patGeneric, SevLow},
	} {
		if got := sevOf(c.content, c.pattern); got != c.sev {
			t.Fatalf("%q: severity %s = %q, mau %q (fired=%v)", c.content, c.pattern, got, c.sev, patternsFired(c.content))
		}
	}
}

// Pola baru tidak mengubah temuan lama: nilai berkutip tetap milik pola lama,
// pola layanan spesifik tetap menang atas pola generik baru.
func TestAudit4NoTakeoverOfOldFindings(t *testing.T) {
	cases := []struct{ content, pattern string }{
		// nilai berkutip → tetap Generic Secret (LOW) seperti v2.6.0
		{`JWT_SECRET="Zt8sQ1xVp3LmK9aB"`, patGeneric},
		// x-api-key berkutip → tetap Generic API Key in code
		{`headers: {"x-api-key": "3f2a9c1e4b7d4e2a9c1e3f2a9c1e4b7d"}`, "Generic API Key in code"},
		// token berprefiks layanan → pola layanan
		{cat("token: gh", "p_", "Hk2Lm9Pq4Rs7Tv1Wx3Yz5Ab8Cd0Ef6Gh2Ij4K\n"), "GitHub Personal Access Token (ghp_)"},
		// x-api-key berisi key Anthropic → pola Anthropic (gencorpus memakai bentuk ini)
		{cat("x-api-key: sk-ant-api03-", rep("Ab3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z", 93), "AA\n"), "Anthropic API Key"},
	}
	for _, c := range cases {
		fs := scanContent("t://x", c.content)
		got := patternsFired(c.content)
		found := false
		for _, f := range fs {
			if strings.HasPrefix(f.Pattern, c.pattern) {
				found = true
			}
			switch f.Pattern {
			case patJWTBare, patXAPIKey, patYAMLToken:
				t.Fatalf("%q: pola baru %q mengambil alih temuan lama (fired=%v)", c.content, f.Pattern, got)
			}
		}
		if !found {
			t.Fatalf("%q: pola lama %q harus tetap fire (fired=%v)", c.content, c.pattern, got)
		}
	}
}
