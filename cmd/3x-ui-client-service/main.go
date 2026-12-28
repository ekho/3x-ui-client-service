package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/auxiliary"
	"github.com/ekho/3x-ui-client-service/internal/config"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		c := http.Client{Timeout: 3 * time.Second}
		r, e := c.Get("http://127.0.0.1:8080/__health")
		if e != nil {
			os.Exit(1)
		}
		_ = r.Body.Close()
		if r.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	if err = run(ctx, cfg); err != nil {
		log.Fatal(err)
	}
}
func run(ctx context.Context, c config.Config) error {
	a, err := newApp(c)
	if err != nil {
		return err
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	if c.Cabinet {
		go a.connect(child)
	}
	server := func(addr string, h http.Handler) *http.Server {
		return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	}
	aux := auxiliary.Config{RulesDir: os.Getenv("CLIENT_SERVICE_RULES_DIR"), HelloHost: os.Getenv("CLIENT_SERVICE_HELLO_HOST"), RulesHost: os.Getenv("CLIENT_SERVICE_RULES_HOST"), RulesOrigin: os.Getenv("CLIENT_SERVICE_RULES_ORIGIN"), ConverterHost: os.Getenv("CLIENT_SERVICE_CONVERTER_HOST"), Certificates: os.Getenv("CLIENT_SERVICE_CONVERTER_CERTIFICATES"), Template: os.Getenv("CLIENT_SERVICE_CONVERTER_TEMPLATE")}
	if aux.ConverterHost != "" {
		if a.gateway == nil {
			return errors.New("converter requires gateway")
		}
		aux.SubscriptionBase = c.Public + c.Raw
	}
	handler, e := auxiliary.New(aux, a)
	if e != nil {
		return e
	}
	ss := []*http.Server{server(":8080", handler)}
	if c.Admin {
		ss = append(ss, server(":8081", http.HandlerFunc(a.admin)))
	}
	ch := make(chan error, len(ss))
	for _, s := range ss {
		go func() { ch <- s.ListenAndServe() }()
	}
	log.Print("3x-ui-client-service listening")
	select {
	case <-ctx.Done():
	case err = <-ch:
	}
	cancel()
	end, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	for _, s := range ss {
		if e := s.Shutdown(end); e != nil {
			_ = s.Close()
		}
	}
	if h := a.private.Load(); h != nil {
		_ = h.db.Close()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("listener: %w", err)
	}
	return nil
}
