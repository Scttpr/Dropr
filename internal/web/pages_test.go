package web

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/scttpr/dropr/internal/i18n"
	"github.com/scttpr/dropr/internal/store"
)

// builtAssets mimics a web build: hashed page modules, the display settings
// module and manifest.json.
func builtAssets(t *testing.T) *Assets {
	t.Helper()
	fsys := fstest.MapFS{
		"app.css":     {Data: []byte("body{}")},
		"favicon.svg": {Data: []byte("<svg/>")},
		"sw.js":       {Data: []byte("self")},
	}
	manifest := `{"sw.js":"sw.js"`
	for _, logical := range append(slices.Collect(maps.Values(pageScripts)), PrefsScriptName) {
		file := strings.TrimSuffix(logical, ".js") + "-HASH.js"
		fsys[file] = &fstest.MapFile{Data: []byte("export{}")}
		manifest += `,"` + logical + `":"` + file + `"`
	}
	fsys["manifest.json"] = &fstest.MapFile{Data: []byte(manifest + "}")}
	a, err := LoadAssets(fsys)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

var future = time.Now().Add(6*24*time.Hour + time.Hour).Unix()

// pageCases holds a realistic view model and the ids docs/PAGES.md marks as
// required for each page with a browser module.
var pageCases = map[string]struct {
	view  any
	attrs []string
	ids   []string
	text  []string
}{
	PageDashboard: {
		view: &DashboardView{MaxFileSize: 5 << 30, ExpiryChoices: []string{"1h", "1d", "7d", "30d"}, DefaultExpiry: "1d",
			MaxRequestFiles: 1000, MaxRequestBytes: 5<<30 + 1234, InboxCount: 3, LinkCount: 2, SplitKey: "optional"},
		attrs: []string{`data-owner-id="UUUUUUUUUUUUUUUUUUUUUU"`, `data-max-file-size="5368709120"`, `data-default-expiry="1d"`, `data-max-request-bytes="5368710354"`, `data-split-key="optional"`},
		ids: []string{"share-form", "drop-zone", "file-input", "upload-panel", "upload-progress", "upload-status",
			"share-result", "share-link", "share-copy", "share-error", "request-form", "request-error",
			"request-result", "request-link", "request-copy", "request-hint", "expires-in", "max-downloads",
			"share-selection", "share-files", "share-summary", "share-selection-status", "share-submit", "share-clear",
			"split-key", "share-result-split", "share-link-base", "share-copy-link", "share-key", "share-copy-key",
			"share-expiry-split", "share-another-split"},
		text: []string{"Drop files or folders here", `<input type="file" id="file-input" name="files" class="file-input" multiple>`, "Ask someone to send me a file", `Received files (<span id="inbox-count">3</span>)`, `Active links (<span id="link-count">2</span>)`, "Send the access key separately (recommended)",
			`<option value="1h">1 hour</option>`, `<option value="1d" selected>1 day</option>`, `<option value="30d">30 days</option>`,
			`name="max_downloads" min="1" max="999999" inputmode`, `placeholder="No limit"`,
			`name="max_files" min="1" max="1000" value="10"`, `action="/auth/logout"`},
	},
	PageInbox: {
		view:  &InboxView{Count: 2},
		attrs: []string{`data-owner-id="UUUUUUUUUUUUUUUUUUUUUU"`, `data-count="2"`},
		ids: []string{"inbox-warning", "inbox-device-note", "inbox-status", "inbox-error", "inbox-table", "inbox-list", "inbox-empty",
			"download-panel", "download-progress", "download-status"},
	},
	PageLinks: {
		view:  &LinksView{Count: 1},
		attrs: []string{`data-owner-id="UUUUUUUUUUUUUUUUUUUUUU"`, `data-count="1"`},
		ids: []string{"links-status", "links-error", "shares-table", "shares-list", "shares-empty",
			"requests-note", "requests-table", "requests-list", "requests-empty"},
	},
	PageShare: {
		view:  &ShareView{ID: "AAAAAAAAAAAAAAAAAAAAAA", PlainSize: 1536, ExpiresAt: future},
		attrs: []string{`data-share-id="AAAAAAAAAAAAAAAAAAAAAA"`, `data-expires-at="`},
		ids:   []string{"file-name", "download-button", "download-panel", "download-progress", "download-status", "download-error"},
		text:  []string{"Expires in 7 days", "1.50 KB"},
	},
	PageRequest: {
		view:  &RequestView{ID: "BBBBBBBBBBBBBBBBBBBBBB", OwnerName: "Alice", MaxFiles: 10, MaxBytes: 5 << 30, ExpiresAt: future},
		attrs: []string{`data-request-id="BBBBBBBBBBBBBBBBBBBBBB"`, `data-max-files="10"`, `data-max-bytes="5368709120"`},
		ids:   []string{"drop-zone", "file-input", "upload-panel", "upload-progress", "upload-status", "upload-done", "upload-error"},
		text:  []string{"Send a file to Alice", "✓ Sent. You can close this page.", " multiple>"},
	},
}

// The dashboard follows the instance's link settings and the renderer its
// display defaults.
func TestDashboardInstanceSettings(t *testing.T) {
	t.Parallel()
	r, err := NewRenderer(builtAssets(t), Options{LoginLabel: "Sign in", Theme: ThemeDark, Lang: i18n.FR}, nil)
	if err != nil {
		t.Fatal(err)
	}
	user := &store.User{ID: "UUUUUUUUUUUUUUUUUUUUUU", DisplayName: "Alice"}
	view := &DashboardView{MaxFileSize: 5 << 30, ExpiryChoices: []string{"12h", "1d", "14d"}, DefaultExpiry: "14d",
		MaxDownloads: 20, DefaultMaxDownloads: 5, MaxRequestFiles: 4, MaxRequestBytes: 5 << 30}
	render := func(header, cookie string) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if header != "" {
			req.Header.Set("Accept-Language", header)
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		r.Render(w, req, http.StatusOK, PageDashboard, PageData{User: user, View: view})
		return w.Body.String()
	}
	body := render("de", "")
	for _, s := range []string{
		`<html lang="fr" data-theme="dark"`,
		`<option value="12h">12 heures</option>`, `<option value="1d">1 jour</option>`, `<option value="14d" selected>14 jours</option>`,
		`name="max_downloads" min="1" max="20" value="5" inputmode`, `placeholder="20 au maximum"`,
		"20 au maximum. Laissez vide pour 5.",
		`name="max_files" min="1" max="4" value="4"`,
	} {
		if !strings.Contains(body, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(body, `value="7d"`) {
		t.Error("an expiry the instance does not offer is listed")
	}
	// The visitor's own choices win over the instance defaults.
	if body := render("en", ThemeCookie+"=light"); !strings.Contains(body, `<html lang="en" data-theme="light"`) {
		t.Error("visitor language or theme ignored")
	}
}

func TestPagesFollowDOMContract(t *testing.T) {
	t.Parallel()
	r, err := NewRenderer(builtAssets(t), Options{LoginLabel: "Sign in"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	user := &store.User{ID: "UUUUUUUUUUUUUUUUUUUUUU", DisplayName: "Alice"}
	for page, c := range pageCases {
		w := httptest.NewRecorder()
		r.Render(w, httptest.NewRequest(http.MethodGet, "/", nil), http.StatusOK, page, PageData{User: user, View: c.view})
		body := w.Body.String()
		if n := strings.Count(body, "<main "); n != 1 {
			t.Fatalf("%s: %d <main> elements", page, n)
		}
		if !strings.Contains(body, `<main id="main" class="site-main" data-page="`+page+`"`) {
			t.Errorf("%s: wrong <main>", page)
		}
		script := regexp.MustCompile(`<script type="module" src="/assets/` + page + `-HASH\.js" integrity="sha384-[A-Za-z0-9+/=]+"></script>`)
		prefsScript := regexp.MustCompile(`<script type="module" src="/assets/prefs-HASH\.js" integrity="sha384-[A-Za-z0-9+/=]+"></script>`)
		if n := strings.Count(body, "<script"); n != 2 || !script.MatchString(body) || !prefsScript.MatchString(body) {
			t.Errorf("%s: want the page module and prefs.js, both with SRI, got %d scripts", page, n)
		}
		for _, a := range c.attrs {
			if !strings.Contains(body, a) {
				t.Errorf("%s: missing %s", page, a)
			}
		}
		for _, id := range c.ids {
			if strings.Count(body, ` id="`+id+`"`) != 1 {
				t.Errorf("%s: id %q missing or duplicated", page, id)
			}
		}
		for _, s := range c.text {
			if !strings.Contains(body, s) {
				t.Errorf("%s: missing %q", page, s)
			}
		}
		if !strings.Contains(body, "<noscript>") {
			t.Errorf("%s: no noscript", page)
		}
		// Every data-js-only element starts hidden; status regions are polite live regions.
		for _, m := range regexp.MustCompile(`<[^>]+data-js-only[^>]*>`).FindAllString(body, -1) {
			if !strings.Contains(m, " hidden") {
				t.Errorf("%s: data-js-only element not hidden: %s", page, m)
			}
		}
		for _, m := range regexp.MustCompile(`<[^>]+id="[a-z-]+-status"[^>]*>`).FindAllString(body, -1) {
			if !strings.Contains(m, `role="status"`) || !strings.Contains(m, `aria-live="polite"`) {
				t.Errorf("%s: status region: %s", page, m)
			}
		}
		for _, m := range regexp.MustCompile(`<[^>]+id="[a-z-]+-error"[^>]*>`).FindAllString(body, -1) {
			if !strings.Contains(m, `role="alert"`) || !strings.Contains(m, `tabindex="-1"`) || !strings.Contains(m, " hidden") {
				t.Errorf("%s: error region: %s", page, m)
			}
		}
		if inline.MatchString(body) {
			t.Errorf("%s: inline code: %s", page, inline.FindString(body))
		}
	}
}

func TestPagesWithoutWebBuildLoadNoScript(t *testing.T) {
	t.Parallel()
	a, err := LoadAssets(fstest.MapFS{"app.css": {Data: []byte("x")}, "favicon.svg": {Data: []byte("<svg/>")}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(a, Options{LoginLabel: "Sign in"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r.Render(w, httptest.NewRequest(http.MethodGet, "/", nil), http.StatusOK, PageShare, PageData{View: pageCases[PageShare].view})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "<script") || !strings.Contains(w.Body.String(), `data-page="share"`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestErrorPagesLoadNoScript(t *testing.T) {
	t.Parallel()
	r, err := NewRenderer(builtAssets(t), Options{LoginLabel: "Sign in"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r.Error(w, httptest.NewRequest(http.MethodGet, "/s/x", nil), http.StatusGone, "Link not available", "This link has expired.", nil)
	// Only the display settings module: no page module, no view model.
	if strings.Count(w.Body.String(), "<script") != 1 || !strings.Contains(w.Body.String(), "/assets/prefs-HASH.js") ||
		strings.Contains(w.Body.String(), "data-share-id") ||
		!strings.Contains(w.Body.String(), "This link has expired.") {
		t.Fatal(w.Body.String())
	}
}
