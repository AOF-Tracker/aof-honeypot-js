// aof-embed serves only the collector prefix unless -demo is explicitly set.
package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	sensor "github.com/AOF-Tracker/aof-honeypot-js"
)

//go:embed fixture.html
var fixture string

//go:embed fixture.css
var css string

func demo(mux *http.ServeMux, c *sensor.Collector) {
	page := template.Must(template.New("example").Parse(fixture))
	mux.HandleFunc("GET /fixture.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		fmt.Fprint(w, css)
	})
	for _, path := range []string{"/{$}", "/plain", "/server"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			var insert template.HTML
			switch r.URL.Path {
			case "/":
				insert = sensor.Tag()
			case "/server":
				insert = c.Markup()
			}
			if err := page.Execute(w, insert); err != nil {
				log.Print("fixture write failed")
			}
		})
	}
}

func main() {
	addr := flag.String("listen", "127.0.0.1:8791", "collector listen address")
	var origins []string
	flag.Func("origin", "public origin with scheme and optional port (repeat for each website)", func(value string) error {
		origins = append(origins, value)
		return nil
	})
	example := flag.Bool("demo", false, "also serve the example site on loopback")
	snippet := flag.Bool("tag", false, "print the matching script tag and exit")
	flag.Parse()
	if *snippet {
		fmt.Println(sensor.Tag())
		return
	}
	if flag.NArg() != 0 {
		log.Fatal("unexpected arguments")
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	var sweep func()
	key := os.Getenv("AOF_API_KEY")
	if os.Getenv("AOF_MODE") == "shadow" {
		key = ""
	}
	if *example {
		if !ln.Addr().(*net.TCPAddr).IP.IsLoopback() || len(origins) != 0 {
			log.Fatal("demo needs a loopback listener and no origin override")
		}
		key = ""
		c, err := sensor.New("http://"+ln.Addr().String(), os.Stdout)
		if err != nil {
			log.Fatal(err)
		}
		mux.Handle(sensor.Prefix, c)
		demo(mux, c)
		sweep = c.Sweep
	} else {
		secret := os.Getenv("AOF_SENSOR_SECRET")
		if len(origins) > 1 && key != "" && secret == "" {
			secret, err = installationSecret()
			if err != nil {
				log.Fatal("cannot load private multi-site secret, set AOF_SENSOR_SECRET or check the user config directory: ", err)
			}
		}
		sites, stop, err := sensor.NewSites(origins, os.Stdout, key, os.Getenv("AOF_PROXY_IP"), secret)
		if err != nil {
			log.Fatal(err)
		}
		defer stop()
		mux.Handle(sensor.Prefix, sites)
		sweep = sites.Sweep
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16384}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	log.Printf("listening on http://%s, AOF reporting enabled=%t", ln.Addr(), key != "")
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			sweep()
		case <-ctx.Done():
			timeout, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			if err := srv.Shutdown(timeout); err != nil {
				log.Print(err)
			}
			return
		}
	}
}
