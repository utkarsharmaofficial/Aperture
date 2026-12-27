// Command demo-upstream runs two demo MCP servers for local use: a modern one at
// /crm and a legacy one at /docs. POST /rugpull changes a tool definition, and
// DELETE /rugpull restores it.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/utkarsharmaofficial/aperture/internal/demo"
)

func main() {
	crm := &demo.Server{Era: "modern", Token: os.Getenv("DEMO_CRM_TOKEN"), Tools: demo.CRM()}
	docs := &demo.Server{Era: "legacy", Tools: demo.Docs()}
	mux := http.NewServeMux()
	mux.Handle("/crm", crm)
	mux.Handle("/docs", docs)
	mux.HandleFunc("POST /rugpull", func(http.ResponseWriter, *http.Request) { crm.RugPull(true) })
	mux.HandleFunc("DELETE /rugpull", func(http.ResponseWriter, *http.Request) { crm.RugPull(false) })
	srv := &http.Server{Addr: ":9000", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
