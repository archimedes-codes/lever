// Package web — the console stylesheet asset.
//
// The personal console's shared shell loads one stylesheet, and under the
// existing Content-Security-Policy it cannot be inline: `default-src 'self'`
// allows an external same-origin file and forbids a <style> block and a
// style= attribute. So the sheet is a second embedded asset beside
// static/sync.js, served from an exact path.
//
// IT IS A SEPARATE EMBED ON PURPOSE, for the reason render.go's staticFS
// header gives: //go:embed static/*.css does not match a .js, and widening
// either pattern would pull a file type its reader does not expect into the
// tree it is parsed from. Two patterns, two embed.FS values, two readers.
//
// THE ROUTE IS MOUNTED WITHOUT the human-session middleware, because the
// sign-in page is the one page a signed-out browser can reach and it has to
// be able to load the sheet. The asset itself is public, non-secret CSS; the
// pages that carry the human's data stay behind RequireHumanSession.
package web

import (
	"embed"
	"net/http"
)

// consoleCSSFS is the embedded stylesheet tree: the console shell's one
// same-origin CSS asset.
//
//go:embed static/*.css
var consoleCSSFS embed.FS

// consoleAssetCSS is the one stylesheet this package serves, and the path it
// is served from is consoleStaticPath in routes.go.
//
// IT IS A CONSTANT LIST OF ONE ON PURPOSE. writeStaticCSS matches the
// request's path against this constant and answers 404 for everything else,
// so the asset is reached by an exact comparison and never by resolving a
// request against a directory — the same traversal rule writeStaticJS
// states for the JavaScript asset.
const consoleAssetCSS = "static/console.css"

// consoleStylesheetContentType is the content type the stylesheet is served
// with. It is set explicitly because securityHeaders puts
// `X-Content-Type-Options: nosniff` on every response: an untyped stylesheet
// is sniff-blocked rather than applied.
const consoleStylesheetContentType = "text/css; charset=utf-8"

// writeStaticCSS writes the embedded console stylesheet and answers 404 for
// anything that is not it.
//
// WHY AN EXACT COMPARISON: there is no path parameter on the route and no
// filepath.Join here, so "/static/..%2frender.go" names a path that is not
// the constant and answers 404. The rule is the one render.go states for
// writeStaticJS, and static_assets_test.go's TestUnknownStaticPathsRemain404
// pins it.
func writeStaticCSS(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != consoleStaticPath {
		respondHTML(w, http.StatusNotFound, syncStaticMessage)
		return
	}
	body, err := consoleCSSFS.ReadFile(consoleAssetCSS)
	if err != nil {
		// The asset is compiled in, so this is a build failure rather than a
		// request-time one — answered rather than panicked on, per the repo's
		// no-panic rule. The error names an embedded path, which is safe to
		// log and unsafe to render.
		respondHTML(w, http.StatusInternalServerError, syncStaticMessage)
		return
	}
	w.Header().Set("Content-Type", consoleStylesheetContentType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
