// Package web — the response contract for HTML, stated once.
//
// The response contract for HTML, stated once: the embedded template tree, the
// one Content-Type this package writes, the security headers every response
// carries, and the minimal HTML bodies the fixed messages answer with.
//
// EMBEDDING IS NOT MERELY CONVENIENT, IT IS THE ONLY OPTION. The Dockerfile
// uses gcr.io/distroless/static-debian12:nonroot and says "lever writes nothing
// to disk today", so a runtime file read would break the image. The in-tree
// precedent is internal/store/migrations/runner.go (//go:embed *.sql + an
// unexported embed.FS, read through exported functions that wrap every error).
// NOTE THAT template.ParseFS IS NOT USED ANYWHERE IN THIS TREE TODAY, so the
// parse-per-page pattern below is a new one for lever — borrowed from
// tailscale/golink, which parses one tree per page for the reason renderPage
// gives.
//
// ONE TEMPLATE TREE PER PAGE, NEVER ALL PAGES INTO ONE. html/template gives no
// layout system — {{define}}/{{template}}/{{block}} is the whole vocabulary —
// and parsing every page into one tree lets same-named content blocks silently
// overwrite each other. The shape that avoids it: layout first, page second,
// one *template.Template per page. TestSameNamedBlockDoesNotOverwriteAcrossPages
// is the behavioural pin.
//
// THE COLLISION THIS PACKAGE CANNOT FIX (recorded here, per the task text):
// lever's API contract is emphatic that every /v1 route answers JSON, so a
// browser hitting a mistyped /v1/... path sees {"error":"route not found"} as
// page text, and internal/server's recoverer answers a panicking HTML page with
// JSON. This task cannot fix the recoverer from inside internal/web; the
// API-contract card owns that resolution. What THIS file can do, and does, is
// keep its own package's contract single: text/html; charset=utf-8 for every
// response internal/web writes, the 404 and the 503 included.
package web

import (
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"sync"
)

// templatesFS is the embedded template tree. Every page is a file under
// templates/, and base.html is the shared layout every page is parsed over.
//
//go:embed templates/*.html
var templatesFS embed.FS

// htmlTemplateCache holds one parsed tree per page, built on first render.
//
// The pages are fixed at compile time (the embed directive above), so the cache
// is built lazily under a mutex and then read-only; a page that fails to parse
// is a programming error, and the error is returned to the caller rather than
// panicking in a request goroutine.
var htmlTemplateCache sync.Map // page name -> *template.Template

// pageData is the data every page renders against.
//
// It is a struct of plain values rather than a package-private map so a template
// author can see exactly what is available. Human carries the signed-in
// principal and NOTHING THAT AUTHENTICATES (session.go's Human doc), so a page
// that renders it cannot leak a session id.
type pageData struct {
	// Human is the signed-in principal, zero when the route is unauthenticated.
	Human Human
	// Providers is the login page's provider list: display name and label per
	// entry, in configuration order.
	Providers []providerView
	// Devices is the devices page's list, newest first.
	Devices []Device
	// Settings is the settings view's metadata: the last push and the version.
	// It carries NO document — settings_view.go's header is why — so a template
	// rendering it cannot leak user JSON into HTML.
	Settings SettingsStatus
	// Code is the plaintext pairing code, rendered ONCE on the mint page and
	// never persisted. Empty when no code has been minted this request.
	Code string
	// Error is a fixed client-visible message, never a wrapped error's text.
	Error string
	// BaseURL is the externally reachable URL, used for the callback path the
	// provider is sent back to.
	BaseURL string
}

// providerView is one row of the login page: the display name a human reads and
// the label the start route is keyed on.
type providerView struct {
	// Label is the configured provider namespace.
	Label string
	// Name is the operator-facing display name, falling back to the label.
	Name string
}

// renderPage renders one embedded page over its own base tree.
//
// The tree is base.html FIRST and the page SECOND, parsed per page and cached:
// html/template has no layout system, and a shared tree would let same-named
// blocks overwrite each other across pages. The error is wrapped and carries no
// template body — a template error names a file and a line, which is safe to
// log and unsafe to render.
func renderPage(page string, data pageData) (string, error) {
	tmpl, err := pageTemplate(page)
	if err != nil {
		return "", fmt.Errorf("web: render %s: %w", page, err)
	}
	var out strings.Builder
	if err := tmpl.Execute(&out, data); err != nil {
		return "", fmt.Errorf("web: execute %s: %w", page, err)
	}
	return out.String(), nil
}

// pageTemplate returns the parsed tree for one page, building and caching it on
// first use.
func pageTemplate(page string) (*template.Template, error) {
	if cached, ok := htmlTemplateCache.Load(page); ok {
		return cached.(*template.Template), nil
	}
	// Layout first, page second: the page's {{define "content"}} REPLACES the
	// base's placeholder, which is the whole layout mechanism html/template has.
	tmpl, err := template.New("base.html").ParseFS(templatesFS, "templates/base.html", "templates/"+page)
	if err != nil {
		return nil, fmt.Errorf("web: parse %s: %w", page, err)
	}
	actual, _ := htmlTemplateCache.LoadOrStore(page, tmpl)
	return actual.(*template.Template), nil
}

// renderPageResponse renders one page and writes it with the one Content-Type
// this package writes.
//
// The body is rendered BEFORE any header is written, so a template failure
// produces a clean 500 rather than a half-written response carrying
// text/html and a truncated body — the same marshalling-before-headers rule
// internal/server/respond.go follows for JSON.
func renderPageResponse(w http.ResponseWriter, page string, data pageData) error {
	body, err := renderPage(page, data)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", htmlContentType)
	_, err = fmt.Fprint(w, body)
	return err
}

// securityHeaders is the small middleware every web response passes through, in
// lever's existing requestID read-set-next style (internal/server/middleware.go).
//
// The header set is the task's, and X-XSS-Protection is deliberately ABSENT:
// the header is deprecated and counter-indicated — Chrome removed the XSS
// auditor in v78 and MDN marks it deprecated — so emitting it would be a
// regression, not a defence. (unrolled/secure advertises it; that dependency is
// not added.)
//
// The Content-Security-Policy allows no inline scripts, because this package
// renders none: every page is server-rendered HTML with no <script> at all.
// default-src 'self' plus the explicit script-src/object-src/frame-ancestors/
// base-uri/form-action lines is the conservative reading of "no inline scripts"
// — form-action 'self' matters because the mint and revoke forms post back here.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

// notFoundPage answers an unmatched path with a fixed HTML message. It is a
// 404 in HTML, not JSON: this package's contract is one Content-Type for every
// route it writes, and the /v1 JSON contract is internal/server's.
func notFoundPage(w http.ResponseWriter, _ *http.Request) {
	respondHTML(w, http.StatusNotFound, "page not found")
}
