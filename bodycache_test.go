package main

// bodycache_test.go — kebenaran cache body (bodycache.go, v2.7.0).

import (
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"unsafe"
)

func cacheTestBodies() []string {
	bodies := append([]string{}, engineSamples()...)
	for _, c := range append(recallPositives(), recallNoise()...) {
		bodies = append(bodies, c.content)
	}
	b, _ := dupTestBody(20 << 10)
	// (body ≥1 MB / jalur paralel: diverifikasi end-to-end di korpus gencorpus
	// default — 3 body 5–9 MB — output byte-identik dengan v2.6.0.)
	return append(bodies, b, "", "x")
}

// Hasil cache (miss lalu hit, URL berbeda) == scanContent langsung: urutan,
// pola, nilai, severity, Line — semuanya.
func TestBodyCacheEquivalentToDirectScan(t *testing.T) {
	c := newBodyCache(bodyCacheMaxBytes)
	bodies := cacheTestBodies()
	if os.Getenv("SH2_CORPUS") != "" { // opsional: body corpus gencorpus
		bodies = append(bodies, loadCorpusBodies(t, 400)...)
	}
	for i, body := range bodies {
		// URL pertama = miss (dipindai), kedua = hit (dari cache, URL lain)
		for k, u := range []string{"https://a.test/1", "https://b.test/x?y=1"} {
			want := scanContent(u, body)
			got := c.scan(u, body)
			if len(want) == 0 && len(got) == 0 {
				continue
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("body#%d url#%d: cache != scanContent\n got: %+v\nwant: %+v", i, k, got, want)
			}
		}
	}
	if c.hits.Load() == 0 || c.misses.Load() == 0 {
		t.Fatalf("hits=%d misses=%d — cache tidak terpakai", c.hits.Load(), c.misses.Load())
	}
}

// Hasil yang dikembalikan boleh diubah pemanggil tanpa merusak isi cache, dan
// cache tidak menahan string body (Match di-clone).
func TestBodyCacheResultsAreIndependent(t *testing.T) {
	c := newBodyCache(bodyCacheMaxBytes)
	body := `const t="` + cat("gh", "p_", tk(csA62, 36, 77)) + `"; password = "letmeinplease"`
	first := c.scan("u1", body)
	if len(first) < 2 {
		t.Fatalf("butuh ≥2 temuan, got %v", first)
	}
	first[0].Match = "RUSAK"
	second := c.scan("u2", body)
	second[1].Pattern = "RUSAK"
	third := c.scan("u3", body)
	want := scanContent("u3", body)
	if !reflect.DeepEqual(third, want) {
		t.Fatalf("isi cache ikut berubah:\n got %+v\nwant %+v", third, want)
	}
	e := c.m[c.key(body)]
	lo := uintptr(unsafe.Pointer(unsafe.StringData(body)))
	for _, f := range e.fs {
		if f.URL != "" {
			t.Fatalf("entri cache menyimpan URL %q", f.URL)
		}
		if p := uintptr(unsafe.Pointer(unsafe.StringData(f.Match))); p >= lo && p < lo+uintptr(len(body)) {
			t.Fatalf("Match %q masih menunjuk ke memori body (body tidak bisa di-GC)", f.Match)
		}
	}
}

// Memori cache terbatas: entri lama dibuang (FIFO), hasil tetap benar.
func TestBodyCacheEvictionBounded(t *testing.T) {
	const limit = 8 << 10
	c := newBodyCache(limit)
	var bodies []string
	for i := 0; i < 300; i++ {
		bodies = append(bodies, fmt.Sprintf(`const t%d="%s";`, i, cat("gh", "p_", tk(csA62, 36, uint32(1000+i)))))
	}
	for i, b := range bodies {
		c.scan(fmt.Sprintf("https://x.test/%d", i), b)
		c.mu.Lock()
		bytes, n := c.bytes, len(c.m)
		c.mu.Unlock()
		if bytes > limit+2048 || n > 100 {
			t.Fatalf("setelah %d body: bytes=%d entri=%d — cache tidak dibatasi", i+1, bytes, n)
		}
	}
	// body yang sudah ter-evict dipindai ulang dengan hasil yang sama
	for _, i := range []int{0, 1, 150, 299} {
		u := fmt.Sprintf("https://y.test/%d", i)
		if got, want := c.scan(u, bodies[i]), scanContent(u, bodies[i]); !reflect.DeepEqual(got, want) {
			t.Fatalf("body#%d setelah eviksi: got %+v want %+v", i, got, want)
		}
	}
}

// Body sama dari banyak worker sekaligus: dipindai sekali, semua hasil benar.
// (Jalankan dengan -race.)
func TestBodyCacheConcurrentSameBody(t *testing.T) {
	c := newBodyCache(bodyCacheMaxBytes)
	body, _ := dupTestBody(16 << 10)
	var wg sync.WaitGroup
	res := make([][]Finding, 16)
	for g := range res {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			res[g] = c.scan(fmt.Sprintf("https://h.test/%d", g), body)
		}(g)
	}
	wg.Wait()
	if c.misses.Load() != 1 || c.hits.Load() != 15 {
		t.Fatalf("misses=%d hits=%d, mau 1/15", c.misses.Load(), c.hits.Load())
	}
	for g, fs := range res {
		u := fmt.Sprintf("https://h.test/%d", g)
		if want := scanContent(u, body); !reflect.DeepEqual(fs, want) {
			t.Fatalf("worker %d: hasil berbeda", g)
		}
	}
}

// Keluaran mode kontrak dengan cache == tanpa cache (--no-body-cache):
// -t 1 byte-identik (teks dan --json); -t 4 sama setelah diurutkan
// (urutan antar-worker memang tidak deterministik sejak dulu).
func TestHTTPXJSONBodyCacheOnOffIdentical(t *testing.T) {
	spa, _ := dupTestBody(16 << 10)
	stub := `<html><head><title>301 Moved Permanently</title></head><body><center><h1>301 Moved Permanently</h1></center></body></html>`
	lowInfo := `sb.k="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.` + b64u(`{"iss":"supabase","ref":"abcdefghij","role":"anon"}`) + `.` + tk(csB64URL, 43, 5) + `";apiKey: "internalservicekey"`
	var recs []dupRec
	for i := 0; i < 60; i++ {
		body := []string{spa, stub, lowInfo, fmt.Sprintf(`const u%d="%s";`, i, cat("gh", "p_", tk(csA62, 36, uint32(2000+i))))}[i%4]
		hdr := fmt.Sprintf("HTTP/1.1 200 OK\r\nX-Request-Id: r%d\r\n", i)
		if i%7 == 0 {
			hdr += "X-Debug-Token: " + cat("gh", "p_", tk(csA62, 36, uint32(3000+i))) + "\r\n"
		}
		recs = append(recs, dupRec{fmt.Sprintf("https://h%d.target.test/p/%d", i%3, i), body, hdr + "\r\n"})
	}
	path := writeDupJSONL(t, recs)
	run := func(threads int, asJSON, cache, allOcc bool) string {
		noBodyCacheGlobal, collapseRepeatsGlobal = !cache, !allOcc
		defer func() { noBodyCacheGlobal, collapseRepeatsGlobal = false, true }()
		out, _ := runHTTPXJSON(t, path, threads, asJSON)
		return out
	}
	for _, asJSON := range []bool{false, true} {
		on, off := run(1, asJSON, true, false), run(1, asJSON, false, false)
		if on != off {
			t.Fatalf("json=%v -t 1: cache != tanpa cache\n on:\n%s\noff:\n%s", asJSON, on, off)
		}
		if strings.Count(on, "\n") < 20 && !asJSON {
			t.Fatalf("terlalu sedikit temuan untuk uji yang bermakna:\n%s", on)
		}
	}
	sorted := func(s string) string {
		l := strings.Split(strings.TrimSpace(s), "\n")
		sort.Strings(l)
		return strings.Join(l, "\n")
	}
	if on, off := run(4, false, true, true), run(4, false, false, true); sorted(on) != sorted(off) {
		t.Fatalf("-t 4 --all-occurrences: himpunan baris berbeda\n on:\n%s\noff:\n%s", sorted(on), sorted(off))
	}
}
