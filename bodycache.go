package main

// bodycache.go — v2.7.0 (B1): cache temuan per hash body untuk --httpx-json.
//
// Host nyata pipeline Recon-wild: ±92% record ber-body identik (stub redirect,
// shell SPA yang sama di ratusan URL). Dulu setiap record memindai body-nya dari
// nol, termasuk pass decode yang mahal.
//
// Kenapa hasilnya identik: scanContent(url, body) adalah fungsi murni dari isi
// body (+ flag global yang tetap selama proses: --no-decode/--no-window/
// --no-public). URL hanya ditulis ke Finding.URL, dan dedupeOverlapping di
// dalamnya hanya membandingkan temuan ber-URL sama. Jadi temuan body yang sama
// cukup dihitung sekali lalu URL-nya ditulis ulang per record — urutan, field,
// Line, dan severity tidak berubah. Header TETAP dipindai per record (header
// berbeda tiap respons), lalu digabung + dedupe persis seperti scanRecord.
//
// Kunci: dua maphash 64-bit berseed acak per proses + panjang body (≈128 bit;
// tabrakan praktis mustahil dan tidak bisa direkayasa dari luar). Nilai cache
// tidak menahan body: Match di-clone (substring body 10 MB akan menahan seluruh
// body di memori). Memori dibatasi bodyCacheMaxBytes (eviksi FIFO). Record
// dengan body sama yang tiba bersamaan menunggu pemindaian pertama selesai
// (tidak memindai dua kali). --no-body-cache mematikan cache (debug/pembanding).

import (
	"hash/maphash"
	"strings"
	"sync"
	"sync/atomic"
)

// noBodyCacheGlobal mematikan cache body (--no-body-cache).
var noBodyCacheGlobal bool

const (
	bodyCacheMaxBytes = 32 << 20 // batas perkiraan memori temuan yang di-cache
	bodyEntryOverhead = 160      // perkiraan byte per entri (map + struct + kunci)
	findingOverhead   = 64       // perkiraan byte per Finding di luar string
)

type bodyKey struct {
	h1, h2 uint64
	n      int
}

type bodyEntry struct {
	ready chan struct{} // ditutup setelah fs terisi
	fs    []Finding     // URL kosong; Match hasil clone
	cost  int
}

type bodyCache struct {
	seed1, seed2 maphash.Seed
	maxBytes     int

	mu    sync.Mutex
	m     map[bodyKey]*bodyEntry
	order []bodyKey // FIFO entri yang sudah siap (untuk eviksi)
	bytes int

	hits, misses atomic.Int64
}

func newBodyCache(maxBytes int) *bodyCache {
	return &bodyCache{
		seed1:    maphash.MakeSeed(),
		seed2:    maphash.MakeSeed(),
		maxBytes: maxBytes,
		m:        make(map[bodyKey]*bodyEntry, 1024),
	}
}

func (c *bodyCache) key(body string) bodyKey {
	return bodyKey{maphash.String(c.seed1, body), maphash.String(c.seed2, body), len(body)}
}

// scan mengembalikan hasil yang sama dengan scanContent(rawURL, body); body
// yang pernah dipindai diambil dari cache dengan URL diganti rawURL.
func (c *bodyCache) scan(rawURL, body string) []Finding {
	k := c.key(body)
	c.mu.Lock()
	if e, ok := c.m[k]; ok {
		c.mu.Unlock()
		<-e.ready
		c.hits.Add(1)
		return rebindFindings(e.fs, rawURL)
	}
	e := &bodyEntry{ready: make(chan struct{})}
	c.m[k] = e
	c.mu.Unlock()
	c.misses.Add(1)

	fs := scanContent(rawURL, body)
	e.fs, e.cost = detachFindings(fs)
	close(e.ready)

	c.mu.Lock()
	c.bytes += e.cost
	c.order = append(c.order, k)
	for c.bytes > c.maxBytes && len(c.order) > 1 {
		old := c.order[0]
		c.order = c.order[1:]
		if oe, ok := c.m[old]; ok {
			c.bytes -= oe.cost
			delete(c.m, old)
		}
	}
	c.mu.Unlock()
	return fs
}

// detachFindings menyalin temuan tanpa URL dan tanpa referensi ke body.
func detachFindings(fs []Finding) ([]Finding, int) {
	cost := bodyEntryOverhead
	if len(fs) == 0 {
		return nil, cost
	}
	out := make([]Finding, len(fs))
	for i, f := range fs {
		f.URL = ""
		f.Match = strings.Clone(f.Match)
		cost += findingOverhead + len(f.Match) + len(f.Pattern)
		out[i] = f
	}
	return out, cost
}

// rebindFindings: salinan baru (pemanggil boleh mengubahnya) dengan URL record ini.
func rebindFindings(fs []Finding, rawURL string) []Finding {
	if len(fs) == 0 {
		return nil
	}
	out := make([]Finding, len(fs))
	copy(out, fs)
	for i := range out {
		out[i].URL = rawURL
	}
	return out
}

// scanRecordCached = scanRecord dengan temuan body dari cache (c == nil → scanRecord).
func scanRecordCached(c *bodyCache, rawURL, body, header string) []Finding {
	if c == nil || body == "" {
		return scanRecord(rawURL, body, header)
	}
	out := c.scan(rawURL, body)
	if header != "" {
		out = append(out, scanContent(rawURL, header)...)
		out = dedupeOverlapping(out)
	}
	return out
}
