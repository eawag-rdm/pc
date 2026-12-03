package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"github.com/eawag-rdm/pc/server"
)

func main() {
	// First, before flag parsing: a PDF worker is this binary re-executed.
	pdf.RunWorker()

	configPath := flag.String("config", "", "Path to PC config file (pc.toml); if omitted, standard locations are searched")
	help := flag.Bool("help", false, "Show usage information")
	showVersion := flag.Bool("version", false, "Print the version and exit")
	flag.Parse()

	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q: pc-server takes no positional arguments\n", flag.Arg(0))
		printUsage()
		os.Exit(2)
	}

	if *help {
		printUsage()
		return
	}
	if *showVersion {
		fmt.Println("pc-server", config.Version())
		return
	}

	if *configPath == "" {
		*configPath = config.FindConfigFile()
		if *configPath == "" {
			log.Fatal("Error: No config file found. Please specify with -config flag.")
		}
	}

	pcConfig, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	maxCores := pcConfig.General.EffectiveMaxCores()
	budget := config.ApplyMaxCores(maxCores)
	noun := "cores"
	if budget == 1 {
		noun = "core"
	}
	log.Printf("CPU budget: %d %s ([general] maxCores %d)", budget, noun, maxCores)
	memLimit := config.ApplyMemoryLimit(pcConfig.General.Limits().MaxMemory)
	log.Printf("Go memory limit: %d bytes ([general] maxMemory + 256 MiB unless GOMEMLIMIT is set)", memLimit)

	srv, err := server.New(pcConfig, *configPath)
	if err != nil {
		log.Fatalf("Failed to create server: %v", err)
	}

	shutdownComplete := make(chan struct{})
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-quit
		go func() {
			<-quit
			log.Println("second signal received, forcing exit")
			forceExit(os.Exit)
		}()
		log.Println("Server is shutting down... (a second signal forces quit)")

		ctx, cancel := context.WithTimeout(context.Background(), srv.DrainTimeout())
		defer cancel()

		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("Could not gracefully shutdown the server: %v", err)
			// An analysis still running would never clean up: remove its temp copies.
			checks.RemoveTempDirs()
		} else {
			pdf.Close()
		}
		close(shutdownComplete)
	}()

	err = srv.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("Server failed to start: %v", err)
	}

	<-shutdownComplete
	log.Println("Server stopped")
}

// forceExit ends the process on a second signal; os.Exit runs no deferred cleanup,
// so the temp copies of a running secrets scan are removed first.
func forceExit(exit func(int)) {
	checks.RemoveTempDirs()
	exit(1)
}

func printUsage() {
	log.Println("PC Server - REST API for Package Checker")
	log.Println("")
	log.Println("Usage:")
	log.Println("  pc-server [flags]")
	log.Println("")
	log.Println("Flags:")
	flag.PrintDefaults()
	log.Println("")
	log.Println("Environment Variables:")
	log.Println("  (none currently)")
	log.Println("")
	log.Println("Examples:")
	log.Println("  pc-server                       # search standard locations for pc.toml")
	log.Println("  pc-server -config /etc/pc/pc.toml")
	log.Println("  pc-server -version              # print the version and exit")
	log.Println("")
	log.Println("The listen address and all other settings come from the [server]")
	log.Println("section of the config file; the server takes no tunable flags.")
	log.Println("")
	log.Println("API Endpoints:")
	log.Println("  GET  /health              - Liveness check (cheap static 200)")
	log.Println("  GET  /ready               - Readiness check (CKAN + storage)")
	log.Println("  POST /api/v1/analyze      - Analyze a CKAN package")
	log.Println("")
	log.Println("Authentication:")
	log.Println("  Use your CKAN API token in the Authorization header:")
	log.Println("  Authorization: Bearer <your-ckan-api-token>")
	log.Println("")
	log.Println("Example Request:")
	log.Println("  curl -X POST http://localhost:8080/api/v1/analyze \\")
	log.Println("    -H 'Authorization: Bearer <your-ckan-api-token>' \\")
	log.Println("    -H 'Content-Type: application/json' \\")
	log.Println("    -d '{\"package_id\": \"my-package\"}'")
}
