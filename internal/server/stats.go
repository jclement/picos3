package server

import (
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jclement/picos3/internal/store"
)

// The optional public /stats page: pre-computed store statistics and request
// counters rendered as a fully self-contained HTML page (inline CSS + SVG,
// no scripts, no external requests). Enabled with PICOS3_STATS; it reveals
// volumes and counts, never keys or object contents.

const (
	statsSnapshotTTL  = 10 * time.Second // page model recomputed at most this often
	statsHistogramTTL = 5 * time.Minute  // tree walk for the size histogram
)

// metrics holds process-lifetime request counters, all atomic.
type metrics struct {
	byMethod  [5]atomic.Int64 // GET HEAD PUT POST DELETE
	other     atomic.Int64
	status2xx atomic.Int64
	status3xx atomic.Int64
	status4xx atomic.Int64
	status5xx atomic.Int64
	authFail  atomic.Int64
	// Writes the store refused by policy — working as configured, so they
	// are surfaced separately from auth failures.
	immutableDenied atomic.Int64
	quotaDenied     atomic.Int64
	bytesIn         atomic.Int64
	bytesOut        atomic.Int64

	// 24 hourly buckets keyed by absolute unix hour, so stale buckets from a
	// previous day are recognizable and rendered as zero.
	hourStamp [24]atomic.Int64
	hourCount [24]atomic.Int64
}

var methodNames = []string{"GET", "HEAD", "PUT", "POST", "DELETE"}

func (m *metrics) record(method string, status int, bytesIn, bytesOut int64) {
	idx := -1
	for i, name := range methodNames {
		if name == method {
			idx = i
			break
		}
	}
	if idx >= 0 {
		m.byMethod[idx].Add(1)
	} else {
		m.other.Add(1)
	}
	switch {
	case status >= 500:
		m.status5xx.Add(1)
	case status >= 400:
		m.status4xx.Add(1)
	case status >= 300:
		m.status3xx.Add(1)
	default:
		m.status2xx.Add(1)
	}
	if bytesIn > 0 {
		m.bytesIn.Add(bytesIn)
	}
	m.bytesOut.Add(bytesOut)

	hour := time.Now().Unix() / 3600
	slot := int(hour % 24)
	if m.hourStamp[slot].Load() != hour {
		m.hourStamp[slot].Store(hour)
		m.hourCount[slot].Store(0)
	}
	m.hourCount[slot].Add(1)
}

func (m *metrics) total() int64 {
	t := m.other.Load()
	for i := range m.byMethod {
		t += m.byMethod[i].Load()
	}
	return t
}

// hourly returns the last 24 hourly counts, oldest first.
func (m *metrics) hourly(now time.Time) [24]int64 {
	var out [24]int64
	cur := now.Unix() / 3600
	for i := 0; i < 24; i++ {
		hour := cur - int64(23-i)
		slot := int(hour % 24)
		if m.hourStamp[slot].Load() == hour {
			out[i] = m.hourCount[slot].Load()
		}
	}
	return out
}

// ---- page model ----

type statTile struct {
	Label string
	Value string
	Sub   string
}

type histRow struct {
	Label string
	Count int64
	Pct   float64 // bar width 0..100
}

type hourBar struct {
	X, Y, H float64
	Count   int64
	Label   string
}

type capacityView struct {
	Show    bool
	Pct     float64
	Class   string // ok / warn / crit
	Word    string
	Used    string
	Limit   string
	BarPct  float64
	HasIcon string
}

type statsPage struct {
	Bucket     string
	Version    string
	Uptime     string
	Tiles      []statTile
	Capacity   capacityView
	Hist       []histRow
	HistMax    int64
	Hours      []hourBar
	HourMax    int64
	HourMaxIdx int
	Methods    []statTile
	Generated  string
}

type statsCache struct {
	mu    sync.Mutex
	page  []byte
	built time.Time
}

func humanBytes(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/float64(div)), ".0") + " " + string("KMGTPE"[exp]) + "B"
}

func humanCount(n int64) string {
	switch {
	case n >= 1_000_000:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/1e6), ".0") + "M"
	case n >= 10_000:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/1e3), ".0") + "k"
	default:
		return fmt.Sprintf("%d", n)
	}
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		if h := int(d.Hours()) % 24; h != 0 {
			return fmt.Sprintf("%dd %dh", int(d.Hours())/24, h)
		}
		return fmt.Sprintf("%dd", int(d.Hours())/24)
	case d >= time.Hour:
		if m := int(d.Minutes()) % 60; m != 0 {
			return fmt.Sprintf("%dh %dm", int(d.Hours()), m)
		}
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
}

func plural(n int64, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return humanCount(n) + " " + word + "s"
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	s.statsCache.mu.Lock()
	defer s.statsCache.mu.Unlock()
	if s.statsCache.page == nil || time.Since(s.statsCache.built) > statsSnapshotTTL {
		page, err := s.buildStatsPage()
		if err != nil {
			http.Error(w, "stats unavailable", http.StatusInternalServerError)
			return
		}
		s.statsCache.page = page
		s.statsCache.built = time.Now()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=10")
	w.Write(s.statsCache.page)
}

func (s *Server) buildStatsPage() ([]byte, error) {
	st := s.store.Stats()
	hist, err := s.store.Histogram(statsHistogramTTL)
	if err != nil {
		return nil, err
	}
	now := time.Now()

	page := statsPage{
		Bucket:    s.cfg.Bucket,
		Version:   s.cfg.Version,
		Uptime:    humanDuration(now.Sub(s.start)),
		Generated: now.UTC().Format("2006-01-02 15:04:05 UTC"),
	}

	page.Tiles = []statTile{
		{Label: "stored", Value: humanBytes(st.LiveBytes), Sub: plural(st.LiveObjects, "object")},
	}
	if st.Retain > 0 {
		page.Tiles = append(page.Tiles, statTile{
			Label: "in trash", Value: humanBytes(st.TrashBytes),
			Sub: plural(st.TrashVersions, "version") + " · " + humanDuration(st.Retain) + " retention",
		})
	}
	if up := s.store.UploadsInProgress(); up > 0 {
		page.Tiles = append(page.Tiles, statTile{
			Label: "uploads in flight", Value: fmt.Sprintf("%d", up),
			Sub: humanBytes(st.MultipartBytes) + " multipart data",
		})
	}
	if blocked := s.metrics.immutableDenied.Load() + s.metrics.quotaDenied.Load(); blocked > 0 {
		sub := ""
		if n := s.metrics.immutableDenied.Load(); n > 0 {
			sub = humanCount(n) + " append-only"
		}
		if n := s.metrics.quotaDenied.Load(); n > 0 {
			if sub != "" {
				sub += " · "
			}
			sub += humanCount(n) + " quota"
		}
		page.Tiles = append(page.Tiles, statTile{Label: "blocked writes", Value: humanCount(blocked), Sub: sub})
	}
	page.Tiles = append(page.Tiles,
		statTile{Label: "requests", Value: humanCount(s.metrics.total()), Sub: humanCount(s.metrics.authFail.Load()) + " auth failures"},
		statTile{Label: "traffic", Value: humanBytes(s.metrics.bytesIn.Load()) + " in", Sub: humanBytes(s.metrics.bytesOut.Load()) + " out"},
		statTile{Label: "uptime", Value: page.Uptime, Sub: "picos3 " + s.cfg.Version},
	)
	if st.AppendOnly {
		page.Tiles = append(page.Tiles, statTile{Label: "mode", Value: "append-only", Sub: "overwrites & deletes refused"})
	}
	if st.LastScrub != nil {
		sub := "no corruption"
		if n := len(st.LastScrub.Corrupt); n > 0 {
			sub = fmt.Sprintf("%d corrupt object(s)!", n)
		}
		page.Tiles = append(page.Tiles, statTile{
			Label: "last scrub", Value: humanDuration(now.Sub(st.LastScrubTime)) + " ago",
			Sub: humanCount(int64(st.LastScrub.Objects)) + " checked · " + sub,
		})
	}

	if st.MaxSize > 0 {
		used := st.LiveBytes + st.TrashBytes + st.MultipartBytes
		pct := float64(used) / float64(st.MaxSize) * 100
		cls, word := "ok", "healthy"
		if pct >= 90 {
			cls, word = "crit", "nearly full"
		} else if pct >= 70 {
			cls, word = "warn", "filling up"
		}
		page.Capacity = capacityView{
			Show: true, Pct: pct, Class: cls, Word: word,
			Used: humanBytes(used), Limit: humanBytes(st.MaxSize),
			BarPct: min(pct, 100),
		}
	}

	var histMax int64
	for _, c := range hist.Counts {
		if c > histMax {
			histMax = c
		}
	}
	page.HistMax = histMax
	for i, label := range store.HistogramBuckets {
		pct := 0.0
		if histMax > 0 {
			pct = float64(hist.Counts[i]) / float64(histMax) * 100
		}
		page.Hist = append(page.Hist, histRow{Label: label, Count: hist.Counts[i], Pct: pct})
	}

	hours := s.metrics.hourly(now)
	var hourMax int64
	maxIdx := 0
	for i, c := range hours {
		if c > hourMax {
			hourMax, maxIdx = c, i
		}
	}
	page.HourMax = hourMax
	page.HourMaxIdx = maxIdx
	for i, c := range hours {
		h := 0.0
		if hourMax > 0 {
			// max bar height 62 keeps the peak's direct label inside the viewBox
			h = float64(c) / float64(hourMax) * 62
		}
		t := now.Add(time.Duration(i-23) * time.Hour)
		page.Hours = append(page.Hours, hourBar{
			X: float64(i) * 27, Y: 76 - h, H: h, Count: c,
			Label: t.Format("15:00") + " · " + humanCount(c) + " requests",
		})
	}

	for i, name := range methodNames {
		page.Methods = append(page.Methods, statTile{Label: name, Value: humanCount(s.metrics.byMethod[i].Load())})
	}
	page.Methods = append(page.Methods,
		statTile{Label: "4xx", Value: humanCount(s.metrics.status4xx.Load())},
		statTile{Label: "5xx", Value: humanCount(s.metrics.status5xx.Load())})

	var buf strings.Builder
	if err := statsTemplate.Execute(&buf, page); err != nil {
		return nil, err
	}
	return []byte(buf.String()), nil
}

// handleMetrics serves the counters in Prometheus text exposition format.
// Everything here is O(1) reads of in-memory values — no tree walks.
func (s *Server) handleMetrics(w http.ResponseWriter) {
	st := s.store.Stats()
	var b strings.Builder
	emit := func(name, help, typ string, lines ...string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
		for _, l := range lines {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	var methodLines []string
	for i, m := range methodNames {
		methodLines = append(methodLines, fmt.Sprintf(`picos3_requests_total{method=%q} %d`, m, s.metrics.byMethod[i].Load()))
	}
	methodLines = append(methodLines, fmt.Sprintf(`picos3_requests_total{method="other"} %d`, s.metrics.other.Load()))
	emit("picos3_requests_total", "Requests served since start, by method.", "counter", methodLines...)
	emit("picos3_responses_total", "Responses by status class.", "counter",
		fmt.Sprintf(`picos3_responses_total{class="2xx"} %d`, s.metrics.status2xx.Load()),
		fmt.Sprintf(`picos3_responses_total{class="3xx"} %d`, s.metrics.status3xx.Load()),
		fmt.Sprintf(`picos3_responses_total{class="4xx"} %d`, s.metrics.status4xx.Load()),
		fmt.Sprintf(`picos3_responses_total{class="5xx"} %d`, s.metrics.status5xx.Load()))
	emit("picos3_auth_failures_total", "Requests rejected at authentication.", "counter",
		fmt.Sprintf("picos3_auth_failures_total %d", s.metrics.authFail.Load()))
	emit("picos3_blocked_writes_total", "Writes refused by store policy.", "counter",
		fmt.Sprintf(`picos3_blocked_writes_total{reason="immutable"} %d`, s.metrics.immutableDenied.Load()),
		fmt.Sprintf(`picos3_blocked_writes_total{reason="quota"} %d`, s.metrics.quotaDenied.Load()))
	emit("picos3_bytes_received_total", "Request body bytes received.", "counter",
		fmt.Sprintf("picos3_bytes_received_total %d", s.metrics.bytesIn.Load()))
	emit("picos3_bytes_sent_total", "Response body bytes sent.", "counter",
		fmt.Sprintf("picos3_bytes_sent_total %d", s.metrics.bytesOut.Load()))
	emit("picos3_store_bytes", "Bytes held by the store.", "gauge",
		fmt.Sprintf(`picos3_store_bytes{state="live"} %d`, st.LiveBytes),
		fmt.Sprintf(`picos3_store_bytes{state="trash"} %d`, st.TrashBytes),
		fmt.Sprintf(`picos3_store_bytes{state="multipart"} %d`, st.MultipartBytes))
	emit("picos3_store_objects", "Live objects in the store.", "gauge",
		fmt.Sprintf("picos3_store_objects %d", st.LiveObjects))
	emit("picos3_store_trash_versions", "Soft-deleted versions awaiting purge.", "gauge",
		fmt.Sprintf("picos3_store_trash_versions %d", st.TrashVersions))
	emit("picos3_store_max_bytes", "Configured size cap (0 = unlimited).", "gauge",
		fmt.Sprintf("picos3_store_max_bytes %d", st.MaxSize))
	emit("picos3_multipart_uploads", "Multipart uploads in progress.", "gauge",
		fmt.Sprintf("picos3_multipart_uploads %d", s.store.UploadsInProgress()))
	if st.LastScrub != nil {
		emit("picos3_scrub_objects", "Objects checked by the last scrub.", "gauge",
			fmt.Sprintf("picos3_scrub_objects %d", st.LastScrub.Objects))
		emit("picos3_scrub_corrupt", "Corrupt objects found by the last scrub.", "gauge",
			fmt.Sprintf("picos3_scrub_corrupt %d", len(st.LastScrub.Corrupt)))
		emit("picos3_scrub_timestamp_seconds", "Unix time of the last completed scrub.", "gauge",
			fmt.Sprintf("picos3_scrub_timestamp_seconds %d", st.LastScrubTime.Unix()))
	}
	emit("picos3_start_time_seconds", "Unix time the process started.", "gauge",
		fmt.Sprintf("picos3_start_time_seconds %d", s.start.Unix()))
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	io.WriteString(w, b.String())
}

var statsTemplate = template.Must(template.New("stats").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="60">
<title>picos3 · {{.Bucket}}</title>
<style>
:root {
  color-scheme: light dark;
  --page: #f9f9f7; --surface: #fcfcfb;
  --ink: #0b0b0b; --ink-2: #52514e; --muted: #898781;
  --grid: #e1e0d9; --ring: rgba(11,11,11,0.10);
  --series: #2a78d6;
  --good: #0ca30c; --warn: #fab219; --crit: #d03b3b;
}
@media (prefers-color-scheme: dark) {
  :root {
    --page: #0d0d0d; --surface: #1a1a19;
    --ink: #ffffff; --ink-2: #c3c2b7; --muted: #898781;
    --grid: #2c2c2a; --ring: rgba(255,255,255,0.10);
    --series: #3987e5;
  }
}
* { box-sizing: border-box; margin: 0; }
body {
  background: var(--page); color: var(--ink);
  font: 15px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif;
  max-width: 880px; margin: 0 auto; padding: 40px 20px 60px;
}
header { display: flex; align-items: baseline; gap: 10px; margin-bottom: 26px; }
header h1 { font-size: 20px; font-weight: 650; }
header .bucket { color: var(--ink-2); font-size: 15px; }
header .gen { margin-left: auto; color: var(--muted); font-size: 12px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap: 10px; }
.tile {
  background: var(--surface); border: 1px solid var(--ring); border-radius: 10px;
  padding: 14px 16px 12px;
}
.tile .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
.tile .value { font-size: 26px; font-weight: 650; margin: 2px 0 1px; }
.tile .sub { font-size: 12.5px; color: var(--ink-2); }
section { margin-top: 28px; }
section h2 { font-size: 13px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; margin-bottom: 10px; }
.card { background: var(--surface); border: 1px solid var(--ring); border-radius: 10px; padding: 18px; }
.meter-track { height: 10px; border-radius: 5px; background: var(--grid); overflow: hidden; }
.meter-fill { height: 100%; border-radius: 5px 4px 4px 5px; }
.meter-fill.ok { background: var(--good); } .meter-fill.warn { background: var(--warn); } .meter-fill.crit { background: var(--crit); }
.meter-line { display: flex; justify-content: space-between; margin-top: 8px; font-size: 13px; color: var(--ink-2); }
.meter-line .word::before { content: "● "; }
.meter-line .word.ok { color: var(--good); } .meter-line .word.warn { color: var(--warn); } .meter-line .word.crit { color: var(--crit); }
.hist { display: grid; grid-template-columns: 64px 1fr 56px; gap: 6px 10px; align-items: center; }
.hist .hlabel { font-size: 12.5px; color: var(--ink-2); text-align: right; }
.hist .htrack { height: 14px; background: none; }
.hist .hbar { height: 14px; border-radius: 0 4px 4px 0; background: var(--series); min-width: 2px; }
.hist .hbar.zero { background: var(--grid); width: 2px !important; }
.hist .hcount { font-size: 12.5px; color: var(--ink-2); font-variant-numeric: tabular-nums; }
svg text { font: 11px system-ui, sans-serif; fill: var(--muted); }
svg .axis { stroke: var(--grid); stroke-width: 1; }
svg .bar { fill: var(--series); }
svg .peak { fill: var(--ink-2); font-variant-numeric: tabular-nums; }
.methods { display: flex; gap: 18px; margin-top: 10px; flex-wrap: wrap; }
.methods span { font-size: 13px; color: var(--ink-2); font-variant-numeric: tabular-nums; }
.methods b { color: var(--ink); font-weight: 600; }
footer { margin-top: 34px; color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<header>
  <h1>picos3</h1><span class="bucket">/ {{.Bucket}}</span>
  <span class="gen">{{.Generated}}</span>
</header>

<div class="tiles">
{{range .Tiles}}  <div class="tile"><div class="label">{{.Label}}</div><div class="value">{{.Value}}</div><div class="sub">{{.Sub}}</div></div>
{{end}}</div>

{{if .Capacity.Show}}
<section>
  <h2>Capacity</h2>
  <div class="card">
    <div class="meter-track"><div class="meter-fill {{.Capacity.Class}}" style="width:{{printf "%.1f" .Capacity.BarPct}}%"></div></div>
    <div class="meter-line">
      <span class="word {{.Capacity.Class}}">{{.Capacity.Word}} · {{printf "%.1f" .Capacity.Pct}}%</span>
      <span>{{.Capacity.Used}} of {{.Capacity.Limit}}</span>
    </div>
  </div>
</section>
{{end}}

<section>
  <h2>Objects by size</h2>
  <div class="card">
    <div class="hist">
{{range .Hist}}      <div class="hlabel">{{.Label}}</div><div class="htrack"><div class="hbar{{if eq .Count 0}} zero{{end}}" style="width:{{printf "%.1f" .Pct}}%" title="{{.Label}}: {{.Count}} objects"></div></div><div class="hcount">{{.Count}}</div>
{{end}}    </div>
  </div>
</section>

<section>
  <h2>Requests · last 24 hours</h2>
  <div class="card">
    <svg viewBox="0 0 648 96" width="100%" height="96" role="img" aria-label="Requests per hour over the last 24 hours">
      <line class="axis" x1="0" y1="76.5" x2="648" y2="76.5"></line>
{{$maxIdx := .HourMaxIdx}}{{$max := .HourMax}}{{range $i, $b := .Hours}}      <rect class="bar" x="{{printf "%.0f" $b.X}}" y="{{printf "%.1f" $b.Y}}" width="21" height="{{printf "%.1f" $b.H}}" rx="2"><title>{{$b.Label}}</title></rect>
{{if and (eq $i $maxIdx) (gt $max 0)}}      <text class="peak" x="{{printf "%.0f" $b.X}}" y="{{printf "%.1f" $b.Y}}" dy="-4">{{$b.Count}}</text>
{{end}}{{end}}      <text x="0" y="92">24h ago</text>
      <text x="648" y="92" text-anchor="end">now</text>
    </svg>
    <div class="methods">
{{range .Methods}}      <span>{{.Label}} <b>{{.Value}}</b></span>
{{end}}    </div>
  </div>
</section>

<footer>picos3 {{.Version}} · tiny S3-compatible object store · stats refresh every 60s, counters since process start</footer>
</body>
</html>
`))
