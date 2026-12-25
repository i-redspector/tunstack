package main

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"strconv"

	"github.com/i-redspector/tunstack"
)

type connKey struct{}

func serve(ctx context.Context, s *tunstack.Stack, o options, dir string) error {
	if o.port > 65535 {
		return fmt.Errorf("bad port %d", o.port)
	}
	l, err := s.ListenTCP(uint16(o.port))
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	if dir != "" {
		mux.Handle("GET /", http.FileServer(http.Dir(dir)))
	} else {
		mux.HandleFunc("GET /{$}", index(s))
		mux.HandleFunc("GET /bytes/{n}", zeros)
	}
	srv := &http.Server{
		Handler: mux,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	context.AfterFunc(ctx, func() { srv.Close() })
	fmt.Fprintf(os.Stderr, "serving http://%v/\n", l.Addr())
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func index(s *tunstack.Stack) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := r.Context().Value(connKey{}).(*tunstack.Conn)
		data := struct {
			This  tunstack.ConnInfo
			Conns []tunstack.ConnInfo
		}{c.Info(), s.Conns()}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page.Execute(w, data)
	}
}

// zeros sends n zero bytes, for speed tests.
func zeros(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(r.PathValue("n"), 10, 64)
	if err != nil || n < 0 {
		http.Error(w, "bad size", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.Header().Set("Content-Type", "application/octet-stream")
	buf := make([]byte, 64<<10)
	for n > 0 {
		k, err := w.Write(buf[:min(n, int64(len(buf)))])
		if err != nil {
			return
		}
		n -= int64(k)
	}
}

var page = template.Must(template.New("index").Parse(`<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>tunstack</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; max-width: 52rem; margin: 2rem auto; padding: 0 1rem; }
table { border-collapse: collapse; font-size: 14px; }
th, td { text-align: left; padding: .3rem .8rem .3rem 0; border-bottom: 1px solid #8885; }
.wide { overflow-x: auto; }
</style>
<h1>tunstack</h1>
<p>This page came to you over a TCP/IP stack that runs in an ordinary process.
The kernel of this machine only carried the IP packets to it.</p>
<p>You are {{.This.Remote}}. The smoothed round trip time to you is {{.This.SRTT}}
and the congestion window is {{.This.Cwnd}} bytes.</p>
<h2>Open connections</h2>
<div class="wide"><table>
<tr><th>Remote<th>State<th>RTT<th>RTO<th>cwnd<th>In flight<th>Sent again</tr>
{{range .Conns}}<tr><td>{{.Remote}}<td>{{.State}}<td>{{.SRTT}}<td>{{.RTO}}<td>{{.Cwnd}}<td>{{.InFlight}}<td>{{.Retransmits}}</tr>
{{end}}</table></div>
</html>
`))
