// Synthetic test data for the routes extractor.
package main

import (
	"log"
	"net/http"

	"example.invalid/shop/internal/api"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

const healthPath = "/healthz"

func main() {
	r := chi.NewRouter()
	r.Use(middleware.Logger)
	r.Get(healthPath, health)
	// r.Get("/commented", nothing)
	_ = "r.Get(\"/in-a-string\", nothing)"
	r.Mount("/api", api.Router())
	log.Fatal(http.ListenAndServe(":8081", r))
}

func health(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }
