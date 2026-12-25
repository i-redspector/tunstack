// Command tunstack runs the stack on a TUN device.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"time"

	"github.com/i-redspector/tunstack"
	"github.com/i-redspector/tunstack/tun"
)

const usage = `usage: tunstack [flags] command

commands:
  serve [dir]   serve a directory over HTTP, or a page about the connection
  get url       fetch a page and write it to standard output
  ping addr     send four pings

flags:
`

type options struct {
	dev    string
	host   string
	addr   string
	mtu    int
	pcap   string
	port   uint
	dns    string
	proxy  string
	status bool
}

func main() {
	var o options
	flag.StringVar(&o.dev, "dev", "tun%d", "name of the TUN interface")
	flag.StringVar(&o.host, "host", "10.9.0.1/24", "address of the kernel's side")
	flag.StringVar(&o.addr, "addr", "10.9.0.2", "address of the stack")
	flag.IntVar(&o.mtu, "mtu", 1500, "MTU of the interface")
	flag.StringVar(&o.pcap, "pcap", "", "write all packets to this file")
	flag.UintVar(&o.port, "port", 80, "port for serve")
	flag.StringVar(&o.dns, "dns", "1.1.1.1:53", "name server for get")
	flag.StringVar(&o.proxy, "proxy", "", "HTTP proxy for get")
	flag.BoolVar(&o.status, "v", false, "get: print the state of the connections at the end")
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), usage)
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, o, flag.Arg(0), flag.Arg(1)); err != nil {
		fmt.Fprintln(os.Stderr, "tunstack:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, o options, command, arg string) error {
	var do func(context.Context, *tunstack.Stack, options, string) error
	switch command {
	case "serve":
		do = serve
	case "get":
		do = get
	case "ping":
		do = ping
	default:
		return fmt.Errorf("unknown command %q", command)
	}
	if command != "serve" && arg == "" {
		return fmt.Errorf("%s needs an argument", command)
	}

	host, err := netip.ParsePrefix(o.host)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(o.addr)
	if err != nil {
		return err
	}
	dev, err := tun.Open(o.dev, host, o.mtu)
	if err != nil {
		return err
	}
	var link tunstack.Link = dev
	if o.pcap != "" {
		f, err := os.Create(o.pcap)
		if err != nil {
			dev.Close()
			return err
		}
		defer f.Close()
		link = newPcapLink(dev, f)
	}
	s, err := tunstack.New(link, addr)
	if err != nil {
		dev.Close()
		return err
	}
	defer s.Close()
	fmt.Fprintf(os.Stderr, "%s: kernel is %v, stack is %v\n", dev.Name(), host.Addr(), addr)
	return do(ctx, s, o, arg)
}

func ping(ctx context.Context, s *tunstack.Stack, _ options, arg string) error {
	dst, err := netip.ParseAddr(arg)
	if err != nil {
		return err
	}
	for range 4 {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		rtt, err := s.Ping(ctx, dst)
		cancel()
		if errors.Is(err, context.Canceled) {
			return err
		}
		if err != nil {
			fmt.Println(dst, err)
		} else {
			fmt.Println(dst, rtt)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil
}

func get(ctx context.Context, s *tunstack.Stack, o options, arg string) error {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return s.DialContext(ctx, network, o.dns)
		},
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := resolver.LookupNetIP(ctx, "ip4", host)
			if err != nil {
				return nil, err
			}
			return s.DialContext(ctx, network, net.JoinHostPort(ips[0].Unmap().String(), port))
		},
	}
	if o.proxy != "" {
		u, err := url.Parse(o.proxy)
		if err != nil {
			return err
		}
		tr.Proxy = http.ProxyURL(u)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", arg, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	fmt.Fprintln(os.Stderr, resp.Proto, resp.Status)
	start := time.Now()
	n, err := io.Copy(os.Stdout, resp.Body)
	if err != nil {
		return err
	}
	if o.status {
		fmt.Fprintf(os.Stderr, "%d bytes in %v\n", n, time.Since(start).Round(time.Millisecond))
		for _, c := range s.Conns() {
			fmt.Fprintf(os.Stderr, "%v to %v: %v, srtt %v, cwnd %d, %d segments sent again\n",
				c.Local, c.Remote, c.State, c.SRTT, c.Cwnd, c.Retransmits)
		}
	}
	return nil
}
