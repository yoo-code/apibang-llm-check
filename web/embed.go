// Package web embeds the dependency-free detection UI in the server binary.
package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed index.html app.js pelican-image.js form-state.js combobox.js model-catalog.json style.css icons/favicon-*.png icons/apple-touch-icon.png
var files embed.FS

func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "GET" && r.Method != "HEAD" {
			w.WriteHeader(405)
			return
		}
		name := ""
		switch r.URL.Path {
		case "/", "/detection":
			name = "index.html"
		case "/app.js":
			name = "app.js"
		case "/pelican-image.js":
			name = "pelican-image.js"
		case "/form-state.js", "/combobox.js", "/model-catalog.json":
			name = r.URL.Path[1:]
		case "/icons/favicon-16.png", "/icons/favicon-32.png", "/icons/favicon-48.png", "/icons/apple-touch-icon.png":
			name = r.URL.Path[1:]
		case "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png":
			name = "icons/apple-touch-icon.png"
		case "/favicon.ico":
			name = "icons/favicon-32.png"
		case "/style.css":
			name = "style.css"
		default:
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		switch name {
		case "index.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		case "app.js", "pelican-image.js", "form-state.js", "combobox.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		case "model-catalog.json":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		case "icons/favicon-16.png", "icons/favicon-32.png", "icons/favicon-48.png", "icons/apple-touch-icon.png":
			w.Header().Set("Content-Type", "image/png")
		case "style.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		}
		if r.Method == "GET" {
			_, _ = w.Write(data)
		}
	})
}
