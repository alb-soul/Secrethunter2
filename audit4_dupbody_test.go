package main

// audit4_dupbody_test.go — B1 (v2.7.0): body identik di --httpx-json dipindai
// sekali; hasil per record tetap sama persis dengan pemindaian per record.
// Uji ini hanya memakai API yang sudah ada sebelum v2.7.0 (scanHTTPXJSON,
// scanRecord, emit), jadi juga bisa dijalankan pada kode lama.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hexEscapeTest(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, `\x%02x`, s[i])
	}
	return b.String()
}

// dupTestBody: shell SPA ±size byte, padat sinyal decode (atob, \x/\u, concat,
// propagasi var, fromCharCode) dengan secret yang hanya terlihat setelah decode.
func dupTestBody(size int) (body, secret string) {
	secret = cat("gh", "p_", tk(csA62, 36, 901))
	var b strings.Builder
	b.WriteString(`<!doctype html><html><body><div id="root"></div><script>`)
	for i := uint32(1); b.Len() < size; i++ {
		switch i % 6 {
		case 0:
			cfg := `{"theme":"dark","build":"` + tk(csHex, 12, i) + `"}`
			fmt.Fprintf(&b, `window.__C%d=JSON.parse(atob("%s"));`, i, base64.StdEncoding.EncodeToString([]byte(cfg)))
		case 1:
			fmt.Fprintf(&b, `var m%d="\x68\x65\x6c\x6c\x6f\u0020\u0077\u006f\u0072\u006c\u0064";`, i)
		case 2:
			fmt.Fprintf(&b, `t.msg%d="%s"+"%s";`, i, tk(csLower, 6, i), tk(csLower, 5, i+7))
		case 3:
			fmt.Fprintf(&b, `var v%d="%s";o.p%d={k:v%d};`, i, tk(csA62, 12, i), i, i)
		case 4:
			fmt.Fprintf(&b, `x.v%d=String.fromCharCode(104,101,108,108,111,32,97,98);`, i)
		default:
			b.WriteString(`function r(e,t){return e.dispatch(t)}var ab=12345;` + "\n")
		}
		if i == 40 {
			fmt.Fprintf(&b, `var gk="%s";`, hexEscapeTest(secret))
		}
	}
	b.WriteString(`</script></body></html>`)
	return b.String(), secret
}

type dupRec struct{ url, body, hdr string }

func dupRecords(n int, body, hdrSecret string) []dupRec {
	recs := make([]dupRec, n)
	for i := range recs {
		hdr := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Request-Id: req-%04d\r\n", i)
		if i == 2 {
			hdr += "X-Debug-Token: " + hdrSecret + "\r\n"
		}
		recs[i] = dupRec{fmt.Sprintf("https://h%d.target.test/spa/%d", i%5, i), body, hdr + "\r\n"}
	}
	return recs
}

func writeDupJSONL(t *testing.T, recs []dupRec) string {
	t.Helper()
	var in bytes.Buffer
	for _, r := range recs {
		b, _ := json.Marshal(map[string]any{"url": r.url, "status_code": 200, "body": r.body, "raw_header": r.hdr, "content_type": "text/html"})
		in.Write(b)
		in.WriteByte('\n')
	}
	p := filepath.Join(t.TempDir(), "dup.jsonl")
	if err := os.WriteFile(p, in.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func resetEmitState() {
	emitDedup, collapseSeen = findingDedup{}, findingDedup{}
}

// runHTTPXJSON menjalankan mode kontrak (-t threads, teks tanpa warna).
func runHTTPXJSON(t *testing.T, path string, threads int, asJSON bool) (string, time.Duration) {
	t.Helper()
	resetEmitState()
	defer resetEmitState()
	var out bytes.Buffer
	cfg := &Config{HTTPXJSON: path, Scope: "target.test", Threads: threads, Silent: true, NoColor: true, MaxBodyBytes: 10 << 20, OutputJSON: asJSON}
	var js *jsonStream
	if asJSON {
		js = &jsonStream{w: &out}
	}
	start := time.Now()
	if err := scanHTTPXJSON(cfg, &out, js, newOutputStats()); err != nil {
		t.Fatal(err)
	}
	if js != nil {
		js.end()
	}
	return out.String(), time.Since(start)
}

// oracleOutput: keluaran yang diharapkan = setiap record dipindai sendiri-sendiri
// (scanRecord, perilaku v2.6.0) lalu lewat emit yang sama, berurutan (-t 1).
func oracleOutput(recs []dupRec) string {
	resetEmitState()
	defer resetEmitState()
	var out bytes.Buffer
	cfg := &Config{NoColor: true}
	for _, r := range recs {
		for _, f := range scanRecord(r.url, r.body, r.hdr) {
			emit(cfg, f, &out, nil, nil)
		}
	}
	return out.String()
}

func TestHTTPXJSONDuplicateBodyScannedOnce(t *testing.T) {
	body, secret := dupTestBody(40 << 10)
	hdrSecret := cat("gh", "p_", tk(csA62, 36, 902))
	const n = 15
	recs := dupRecords(n, body, hdrSecret)

	// kebenaran: identik byte-per-byte dengan pemindaian per record
	got, _ := runHTTPXJSON(t, writeDupJSONL(t, recs), 1, false)
	if want := oracleOutput(recs); got != want {
		t.Fatalf("keluaran berbeda dari pemindaian per record\n got:\n%s\nwant:\n%s", got, want)
	}
	if c := strings.Count(got, secret); c != n {
		t.Fatalf("secret hasil decode harus dilaporkan di %d URL, got %d:\n%s", n, c, got)
	}
	if !strings.Contains(got, hdrSecret+" | "+recs[2].url) {
		t.Fatalf("secret di header record #2 tidak terdeteksi:\n%s", got)
	}

	// biaya: 15 record ber-body sama ≈ biaya 1 record (dulu ≈ 15×)
	one := writeDupJSONL(t, recs[:1])
	_, t1 := runHTTPXJSON(t, one, 1, false)
	if _, again := runHTTPXJSON(t, one, 1, false); again < t1 {
		t1 = again
	}
	_, tn := runHTTPXJSON(t, writeDupJSONL(t, recs), 1, false)
	t.Logf("1 record: %v, %d record ber-body sama: %v (%.1fx)", t1, n, tn, float64(tn)/float64(t1))
	if tn > 5*t1 {
		t.Fatalf("%d record ber-body identik butuh %v (%.1fx satu record %v) — body dipindai ulang per record",
			n, tn, float64(tn)/float64(t1), t1)
	}
}
