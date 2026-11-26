// Package demofixture serves VeraxCore's fixed, harmless demo content.
package demofixture

import (
	"fmt"
	"net/http"
)

const DebugMarker = "VERAXCORE_DEMO_DEBUG_ENABLED"

func HTTPHandler(debug bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/" {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(writer, "VeraxCore local demo service")
	})
	mux.HandleFunc("/debug", func(writer http.ResponseWriter, request *http.Request) {
		if !debug {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(writer, DebugMarker)
	})
	return mux
}
