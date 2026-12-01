// Command verax-threat-review-api runs a loopback HTTP queue and offline worker.
package main

import (
	"context"
	"errors"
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
	"veraxcore/internal/threatreviewapi"
)

func main() {
	source := flag.String("db", ".runtime/acceptance/p5/p5.sqlite", "trusted P5 SQLite database")
	queue := flag.String("review-db", ".runtime/acceptance/p6/http.sqlite", "dedicated P6 review SQLite database")
	address := flag.String("listen", "127.0.0.1:8767", "explicit IP and HTTP port (loopback by default)")
	containerListen := flag.Bool("container-listen", false, "allow 0.0.0.0 for container port forwarding")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, *source, *queue, *address, *containerListen); err != nil {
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

func serve(ctx context.Context, sourceDatabase, reviewDatabase, address string, containerListen bool) error {
	network, err := listenNetwork(address, containerListen)
	if err != nil {
		return err
	}
	queue, err := threatreview.OpenStoreForSource(ctx, reviewDatabase, sourceDatabase)
	if err != nil {
		return err
	}
	defer queue.Close()
	listener, err := net.Listen(network, address)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           threatreviewapi.NewHandler(queue, sourceDatabase),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	workerCtx, stopWorker := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		runWorker(workerCtx, queue.RunNext)
	}()

	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	log.Printf("P6 review API http://%s/api/reviews", listener.Addr())
	select {
	case err = <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	case <-ctx.Done():
	}
	stopWorker()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), server.WriteTimeout)
	defer cancel()
	if shutdownErr := server.Shutdown(shutdownCtx); shutdownErr != nil {
		err = errors.Join(err, shutdownErr, server.Close())
	}
	<-workerDone
	return err
}

func runWorker(ctx context.Context, runNext func(context.Context) (*threatreview.Task, error)) {
	// A graceful stop lets the current claim persist its terminal state.
	finishCtx := context.WithoutCancel(ctx)
	for ctx.Err() == nil {
		task, err := runNext(finishCtx)
		if err != nil {
			log.Printf("P6 review worker: %v", err)
		} else if task != nil {
			continue
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
}
