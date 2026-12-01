package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/roauth/roauth/internal/sandboxidp"
	"github.com/roauth/roauth/internal/server"
	"github.com/roauth/roauth/internal/store"
)

func main() {
	defaultData := ""
	if home, err := os.UserHomeDir(); err == nil {
		defaultData = filepath.Join(home, ".roauth", "data.json")
	}

	addr := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	baseURL := flag.String("base-url", "http://localhost:8080", "External base URL for callbacks and Sandbox IdP")
	dataFile := flag.String("data", defaultData, "Path to local JSON state file (empty for in-memory only)")
	noSandbox := flag.Bool("no-sandbox-idp", false, "Disable the built-in Sandbox IdP")
	flag.Parse()

	st, err := store.New(*dataFile)
	if err != nil {
		log.Fatalf("failed to initialize store: %v", err)
	}
	if err := st.EnsureDefaults(*baseURL); err != nil {
		log.Fatalf("failed to seed defaults: %v", err)
	}

	var idp *sandboxidp.IDP
	if !*noSandbox {
		idp, err = sandboxidp.New(*baseURL)
		if err != nil {
			log.Fatalf("failed to initialize sandbox IdP: %v", err)
		}
	}

	srv := server.New(st, idp, *baseURL)

	fmt.Printf("rOauth listening on http://%s (base URL: %s)\n", *addr, *baseURL)
	if !*noSandbox {
		fmt.Printf("Built-in Sandbox IdP discovery: %s/sandbox-idp/.well-known/openid-configuration\n", *baseURL)
	}
	if err := http.ListenAndServe(*addr, srv.Handler()); err != nil {
		log.Fatal(err)
	}
}
