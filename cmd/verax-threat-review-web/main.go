// Command verax-threat-review-web serves the local P6 review history.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatreviewweb"
)

func main() {
	database := flag.String("review-db", ".runtime/acceptance/p6/p6.sqlite", "existing P6 review SQLite database")
	listen := flag.String("listen", "127.0.0.1:8766", "explicit IP and HTTP port (loopback by default)")
	containerListen := flag.Bool("container-listen", false, "allow 0.0.0.0 for container port forwarding")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, *database, *listen, *containerListen); err != nil {
		log.Fatal(err)
	}
}

func listenNetwork(address string, containerListen bool) (string, error) {
	host, _, err := net.SplitHostPort(address)
	if err == nil && net.ParseIP(host).IsLoopback() {
		return "tcp", nil
	}
	if err == nil && containerListen && host == "0.0.0.0" {
		return "tcp4", nil
	}
	return "", fmt.Errorf("listen address must be an explicit loopback IP and port, or 0.0.0.0 with -container-listen")
}

func serve(ctx context.Context, database, address string, containerListen bool) error {
	network, err := listenNetwork(address, containerListen)
	if err != nil {
		return err
	}
	store, err := threatreview.OpenReadOnlyStore(ctx, database)
	if err != nil {
		return err
	}
	defer store.Close()
	handler, err := threatreviewweb.NewHandler(store)
	if err != nil {
		return err
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	log.Printf("P6 review history http://%s/", listener.Addr())
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	}
}
