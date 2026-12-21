// Synthetic test data for the routes extractor.
package main

import "net/http"

func main() {
	api := http.NewServeMux()
	api.HandleFunc("GET /items/{id}", withAuth(item))
	api.HandleFunc("POST /items", withAuth(item))
	mux := http.NewServeMux()
	mux.Handle("/api/", http.StripPrefix("/api", api))
	mux.HandleFunc("GET /{$}", index)
	mux.Handle("/static/", http.FileServer(http.Dir("public")))
	http.HandleFunc("/debug/vars", index)
	http.ListenAndServe(":8083", mux)
}

func withAuth(h http.HandlerFunc) http.HandlerFunc { return h }
func item(http.ResponseWriter, *http.Request)      {}
func index(http.ResponseWriter, *http.Request)     {}
