package main

import "regexp"

// ============================================================
// patterns_2026c.go — v2.7.0 (butir 17): assignment TANPA kutip yang
// sebelumnya tidak punya pola (celah tercatat di AUDIT.md §0-B).
//
// Aturan supaya temuan lama tidak berubah:
//   - nilai BERKUTIP sengaja tidak ditangkap di sini — itu sudah milik
//     "Generic Secret / Password in code" / "Generic API Key in code";
//   - ketiganya masuk genericPatterns dan di-append PALING AKHIR di init(),
//     jadi di dedupeOverlapping pola layanan spesifik maupun pola generik lama
//     selalu menang atas pola di sini.
//
// Guard noise per pola ada di assignguards.go (assignValueGuards), prefilter
// baris `token:` di engine.go (preLineToken). Uji: audit4_recall_test.go.
// ============================================================

const (
	jwtBarePatternName   = "JWT Secret assignment bare (env/config)"
	xAPIKeyPatternName   = "X-API-Key header value (hex)"
	yamlTokenPatternName = "Token assignment (YAML/config)"
)

var assignPatterns2026c = []Pattern{
	{
		// .env / shell / docker-compose / docker inspect: `JWT_SECRET=…`,
		// `export APP_JWT_SECRET_KEY=…`, `- JWT_SECRET=…`, `JWT_SECRET: …`;
		// Spring: `jwt.secret=…`, `app.jwt.secret-key: …`. Kunci env wajib
		// UPPER_SNAKE (case-sensitive) — `jwtSecret: x` (JS) tidak tercakup.
		// Nilai: tanpa kutip, tidak diawali `$ % # & =` (referensi variabel/
		// template), diakhiri spasi/akhir baris/`;&'",`.
		Name:       jwtBarePatternName,
		Regex:      regexp.MustCompile(`(?m)(?:^|[\s;&"'])(?:(?:export[ \t]+)?(?:[A-Z][A-Z0-9_]*_)?JWT_(?:SECRET(?:_KEY)?|SIGNING_KEY)|(?:[a-z0-9-]+\.)*jwt\.(?:secret|secret-key|signing-key))[ \t]*[=:][ \t]*([A-Za-z0-9+/_\-.!@*~^][A-Za-z0-9+/=_\-.!@#$%^*~]{7,255})(?:[\s;&'",]|$)`),
		Severity:   SevHigh,
		MatchGroup: 1,
	},
	{
		// header/config: `x-api-key: <hex ≥32>` tanpa kutip (curl -H "X-Api-Key: …",
		// header mentah, file config). Bentuk berkutip `"x-api-key":"…"` tetap
		// milik "Generic API Key in code".
		Name:       xAPIKeyPatternName,
		Regex:      regexp.MustCompile(`(?i)(?:^|[^\w-])x-api-key["']?[ \t]*[:=][ \t]*([0-9a-f]{32,128})\b`),
		Severity:   SevMedium,
		MatchGroup: 1,
	},
	{
		// YAML/INI/.env: kunci `token` di AWAL baris (indentasi/`- ` boleh) dan
		// nilainya mengisi sisa baris (komentar `#` boleh). Baris JS (`token: x,`),
		// skema OpenAPI (`token:\n  type: string`), template (`{{…}}`, `${…}`) dan
		// referensi variabel tidak cocok di sini; nilai tanpa entropi dibuang guard.
		Name:       yamlTokenPatternName,
		Regex:      regexp.MustCompile(`(?im)^[ \t]{0,16}(?:-[ \t]{1,4})?["']?token["']?[ \t]{0,8}[:=][ \t]{0,8}["']?([A-Za-z0-9+/=_\-.~]{20,256})["']?[ \t]{0,8}(?:#[^\n]{0,200})?\r?$`),
		Severity:   SevMedium,
		MatchGroup: 1,
	},
}
