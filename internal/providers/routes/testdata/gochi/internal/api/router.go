package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

// Router builds the API.
func Router() http.Handler {
	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(RequireSession)
		r.Get("/orders", listOrders)
		r.Route("/orders/{orderID:[0-9]+}", func(r chi.Router) {
			r.Get("/", showOrder)
			r.Delete("/", cancelOrder)
		})
		registerAccount(r)
	})
	r.With(RequireStaff).Post("/admin/refunds", refund)
	r.Post("/login", login)
	return r
}

func registerAccount(r chi.Router) {
	r.Get("/account", account)
	r.Method(http.MethodPut, "/account", account)
}

func RequireSession(next http.Handler) http.Handler { return next }
func RequireStaff(next http.Handler) http.Handler   { return next }

func listOrders(http.ResponseWriter, *http.Request)  {}
func showOrder(http.ResponseWriter, *http.Request)   {}
func cancelOrder(http.ResponseWriter, *http.Request) {}
func refund(http.ResponseWriter, *http.Request)      {}
func login(http.ResponseWriter, *http.Request)       {}
func account(http.ResponseWriter, *http.Request)     {}
