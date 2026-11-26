// Command demo hosts controllable, harmless observations for the first workflow.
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
	"time"

	"veraxcore/internal/demofixture"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "loopback HTTP listen address")
	debug := flag.Bool("debug", false, "expose the harmless /debug marker")
	exposePort := flag.Int("expose-port", 0, "open an additional loopback TCP listener; 0 disables it (not MySQL)")
	flag.Parse()
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("demo listen address must be an explicit loopback IP and port")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *exposePort < 0 || *exposePort > 65535 {
		log.Fatal("expose-port must be between 0 and 65535")
	}
	if *exposePort != 0 {
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(*exposePort)))
		if err != nil {
			log.Fatal(err)
		}
		defer listener.Close()
		go func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				connection.Close()
			}
		}()
	}
	server := &http.Server{Addr: *listen, Handler: demofixture.HTTPHandler(*debug), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		server.Shutdown(shutdownCtx)
	}()
	log.Printf("demo http://%s debug=%t expose-port=%d", *listen, *debug, *exposePort)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
