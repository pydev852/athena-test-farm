// adprobe: device-side network probes for the ad-blocking comparison (scripts/ads1v1.py). Static linux/amd64 binary run
// with adb shell on the emulator. Each command reads its targets from a file (one per line) and prints one JSON line per
// target.
//
//	adprobe dns   -s 198.18.0.1:53 [-tcp] [-q A] FILE    names: rcode, A records, CNAME chain
//	adprobe doh   -u https://1.1.1.1/dns-query FILE      names over DNS over HTTPS (RFC 8484, POST)
//	adprobe tls   [-p 443] FILE                          "name ip": TLS handshake to ip with SNI name
//	adprobe http  [-p 80] FILE                           "name ip": GET / with Host name to ip
//	adprobe quic  [-p 443] FILE                          "name ip": QUIC handshake (ALPN h3) to ip with SNI name
//	adprobe fetch -s 198.18.0.1:53 [-k] FILE             URLs: resolved through that DNS server, GET with verified TLS
//	                                                     (-k: no connection reuse, every URL its own connection)
//	adprobe timing -s 198.18.0.1:53 FILE                 URLs, one at a time, each on a new connection: DNS, TCP
//	                                                     connect, TLS, time to first byte, total (ms)
//	adprobe xfer -s 198.18.0.1:53 -n 3 FILE              lines "down URL" / "up URL BYTES": n timed transfers each
//	                                                     (download read to the end, upload a POST of BYTES), Mbit/s
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/dns/dnsmessage"
)

type result map[string]any

var out = json.NewEncoder(os.Stdout)
var outMu sync.Mutex

func emit(r result) {
	outMu.Lock()
	defer outMu.Unlock()
	_ = out.Encode(r)
}

func lines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer f.Close()
	var l []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		t := strings.TrimSpace(s.Text())
		if t != "" && !strings.HasPrefix(t, "#") {
			l = append(l, t)
		}
	}
	return l
}

func parallel(items []string, n int, f func(string)) {
	ch := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range ch {
				f(it)
			}
		}()
	}
	for _, it := range items {
		ch <- it
	}
	close(ch)
	wg.Wait()
}

// classify turns a dial/handshake error into a short kind
func classify(err error) string {
	if err == nil {
		return "ok"
	}
	s := strings.ToLower(err.Error())
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout(), strings.Contains(s, "timeout"), strings.Contains(s, "deadline exceeded"):
		return "timeout"
	case strings.Contains(s, "connection reset"):
		return "reset"
	case strings.Contains(s, "connection refused"):
		return "refused"
	case errors.Is(err, io.EOF), strings.Contains(s, "eof"):
		return "eof"
	case strings.Contains(s, "unreachable"), strings.Contains(s, "no route"):
		return "unreachable"
	case strings.Contains(s, "broken pipe"):
		return "pipe"
	}
	return "error"
}

func query(name string, qt dnsmessage.Type) ([]byte, uint16) {
	id := uint16(time.Now().UnixNano())
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.EnableCompression()
	_ = b.StartQuestions()
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, 0
	}
	_ = b.Question(dnsmessage.Question{Name: n, Type: qt, Class: dnsmessage.ClassINET})
	_ = b.StartAdditionals()
	var rh dnsmessage.ResourceHeader
	_ = rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	_ = b.OPTResource(rh, dnsmessage.OPTResource{})
	m, _ := b.Finish()
	return m, id
}

func parse(msg []byte, r result) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		r["err"] = "parse: " + err.Error()
		return
	}
	r["rc"] = strings.TrimPrefix(h.RCode.String(), "RCode")
	_ = p.SkipAllQuestions()
	var a, cn []string
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			rr, err := p.AResource()
			if err == nil {
				a = append(a, net.IP(rr.A[:]).String())
			}
		case dnsmessage.TypeAAAA:
			rr, err := p.AAAAResource()
			if err == nil {
				a = append(a, net.IP(rr.AAAA[:]).String())
			}
		case dnsmessage.TypeCNAME:
			rr, err := p.CNAMEResource()
			if err == nil {
				cn = append(cn, strings.TrimSuffix(rr.CNAME.String(), "."))
			}
		default:
			_ = p.SkipAnswer()
		}
	}
	r["a"] = a
	if len(cn) > 0 {
		r["cn"] = cn
	}
	ns := 0
	for {
		if _, err := p.AuthorityHeader(); err != nil {
			break
		}
		ns++
		_ = p.SkipAuthority()
	}
	r["ns"] = ns
}

func dnsOnce(server string, useTCP bool, name string, qt dnsmessage.Type, to time.Duration) result {
	r := result{"n": name}
	t0 := time.Now()
	defer func() { r["ms"] = time.Since(t0).Milliseconds() }()
	q, id := query(name, qt)
	if q == nil {
		r["err"] = "bad name"
		return r
	}
	proto := "udp"
	if useTCP {
		proto = "tcp"
	}
	c, err := net.DialTimeout(proto, server, to)
	if err != nil {
		r["err"] = classify(err) + ": " + err.Error()
		return r
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(to))
	var resp []byte
	if useTCP {
		w := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(w, uint16(len(q)))
		copy(w[2:], q)
		if _, err = c.Write(w); err == nil {
			var l [2]byte
			if _, err = io.ReadFull(c, l[:]); err == nil {
				resp = make([]byte, binary.BigEndian.Uint16(l[:]))
				_, err = io.ReadFull(c, resp)
			}
		}
	} else {
		if _, err = c.Write(q); err == nil {
			buf := make([]byte, 4096)
			for {
				var n int
				n, err = c.Read(buf)
				if err != nil {
					break
				}
				if n >= 2 && binary.BigEndian.Uint16(buf) == id {
					resp = buf[:n]
					break
				}
			}
		}
	}
	if err != nil {
		r["err"] = classify(err) + ": " + err.Error()
		return r
	}
	parse(resp, r)
	return r
}

func qtype(s string) dnsmessage.Type {
	switch strings.ToUpper(s) {
	case "AAAA":
		return dnsmessage.TypeAAAA
	case "HTTPS":
		return dnsmessage.Type(65)
	}
	return dnsmessage.TypeA
}

func cmdDNS(args []string) {
	fs := flag.NewFlagSet("dns", flag.ExitOnError)
	server := fs.String("s", "198.18.0.1:53", "server")
	useTCP := fs.Bool("tcp", false, "DNS over TCP")
	q := fs.String("q", "A", "type")
	to := fs.Duration("t", 4*time.Second, "timeout")
	n := fs.Int("c", 16, "parallel")
	retry := fs.Int("r", 1, "retries after a timeout")
	_ = fs.Parse(args)
	parallel(lines(fs.Arg(0)), *n, func(name string) {
		var r result
		for i := 0; i <= *retry; i++ {
			r = dnsOnce(*server, *useTCP, name, qtype(*q), *to)
			if e, _ := r["err"].(string); !strings.HasPrefix(e, "timeout") {
				break
			}
		}
		emit(r)
	})
}

func cmdDoH(args []string) {
	fs := flag.NewFlagSet("doh", flag.ExitOnError)
	u := fs.String("u", "https://1.1.1.1/dns-query", "DoH URL")
	to := fs.Duration("t", 8*time.Second, "timeout")
	n := fs.Int("c", 6, "parallel")
	server := fs.String("s", "198.18.0.1:53", "DNS server for the DoH server's name")
	_ = fs.Parse(args)
	cl := &http.Client{Timeout: *to, Transport: &http.Transport{DialContext: resolvingDialer(*server, *to).DialContext,
		TLSClientConfig: &tls.Config{}, ForceAttemptHTTP2: true}}
	parallel(lines(fs.Arg(0)), *n, func(name string) {
		r := result{"n": name}
		t0 := time.Now()
		q, _ := query(name, dnsmessage.TypeA)
		binary.BigEndian.PutUint16(q, 0) // RFC 8484 4.1: ID 0
		req, _ := http.NewRequest("POST", *u, bytes.NewReader(q))
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := cl.Do(req)
		if err == nil {
			var body []byte
			body, err = io.ReadAll(resp.Body)
			resp.Body.Close()
			if err == nil && resp.StatusCode != 200 {
				err = fmt.Errorf("http %d", resp.StatusCode)
			}
			if err == nil {
				parse(body, r)
			}
		}
		if err != nil {
			r["err"] = classify(err) + ": " + err.Error()
		}
		r["ms"] = time.Since(t0).Milliseconds()
		emit(r)
	})
}

func target(l string, port int) (string, string) {
	f := strings.Fields(l)
	if len(f) < 2 {
		return f[0], ""
	}
	return f[0], net.JoinHostPort(f[1], fmt.Sprint(port))
}

func cmdTLS(args []string) {
	fs := flag.NewFlagSet("tls", flag.ExitOnError)
	port := fs.Int("p", 443, "port")
	to := fs.Duration("t", 8*time.Second, "timeout")
	n := fs.Int("c", 6, "parallel")
	_ = fs.Parse(args)
	parallel(lines(fs.Arg(0)), *n, func(l string) {
		name, addr := target(l, *port)
		r := result{"n": name, "addr": addr}
		t0 := time.Now()
		d := &net.Dialer{Timeout: *to}
		c, err := d.Dial("tcp", addr)
		if err != nil {
			r["stage"] = "connect"
		} else {
			tc := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
			_ = tc.SetDeadline(time.Now().Add(*to))
			err = tc.Handshake()
			r["stage"] = "handshake"
			if err == nil {
				r["alpn"] = tc.ConnectionState().NegotiatedProtocol
			}
			tc.Close()
		}
		r["res"] = classify(err)
		if err != nil {
			r["err"] = err.Error()
		}
		r["ms"] = time.Since(t0).Milliseconds()
		emit(r)
	})
}

func cmdHTTP(args []string) {
	fs := flag.NewFlagSet("http", flag.ExitOnError)
	port := fs.Int("p", 80, "port")
	to := fs.Duration("t", 8*time.Second, "timeout")
	n := fs.Int("c", 6, "parallel")
	_ = fs.Parse(args)
	parallel(lines(fs.Arg(0)), *n, func(l string) {
		name, addr := target(l, *port)
		r := result{"n": name, "addr": addr}
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", addr, *to)
		if err != nil {
			r["stage"] = "connect"
		} else {
			_ = c.SetDeadline(time.Now().Add(*to))
			_, err = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: athena-test-farm\r\nConnection: close\r\n\r\n", name)
			r["stage"] = "response"
			if err == nil {
				var line string
				line, err = bufio.NewReader(c).ReadString('\n')
				if err == nil || (err == io.EOF && line != "") {
					err = nil
					r["status"] = strings.TrimSpace(line)
				}
			}
			c.Close()
		}
		r["res"] = classify(err)
		if err != nil {
			r["err"] = err.Error()
		}
		r["ms"] = time.Since(t0).Milliseconds()
		emit(r)
	})
}

func cmdQUIC(args []string) {
	fs := flag.NewFlagSet("quic", flag.ExitOnError)
	port := fs.Int("p", 443, "port")
	to := fs.Duration("t", 6*time.Second, "timeout")
	n := fs.Int("c", 4, "parallel")
	_ = fs.Parse(args)
	parallel(lines(fs.Arg(0)), *n, func(l string) {
		name, addr := target(l, *port)
		r := result{"n": name, "addr": addr}
		t0 := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), *to)
		defer cancel()
		conn, err := quic.DialAddr(ctx, addr, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h3"}},
			&quic.Config{HandshakeIdleTimeout: *to})
		if err == nil {
			r["alpn"] = conn.ConnectionState().TLS.NegotiatedProtocol
			_ = conn.CloseWithError(0, "")
		}
		r["res"] = classify(err)
		if err != nil {
			r["err"] = err.Error()
		}
		r["ms"] = time.Since(t0).Milliseconds()
		emit(r)
	})
}

// A dialer whose names are resolved through server (Android has no /etc/resolv.conf for Go's resolver)
func resolvingDialer(server string, to time.Duration) *net.Dialer {
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, server)
	}}
	return &net.Dialer{Timeout: to, Resolver: res}
}

func cmdFetch(args []string) {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	server := fs.String("s", "198.18.0.1:53", "DNS server for the names")
	to := fs.Duration("t", 15*time.Second, "timeout")
	n := fs.Int("c", 4, "parallel")
	nokeep := fs.Bool("k", false, "no connection reuse")
	_ = fs.Parse(args)
	tr := &http.Transport{DialContext: resolvingDialer(*server, *to).DialContext, ForceAttemptHTTP2: !*nokeep, TLSHandshakeTimeout: *to,
		DisableKeepAlives: *nokeep, MaxConnsPerHost: 0}
	cl := &http.Client{Timeout: *to, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	parallel(lines(fs.Arg(0)), *n, func(u string) {
		r := result{"u": u}
		t0 := time.Now()
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) athena-test-farm")
		resp, err := cl.Do(req)
		if err == nil {
			n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 2<<20))
			resp.Body.Close()
			r["status"] = resp.StatusCode
			r["bytes"] = n
		}
		r["res"] = classify(err)
		if err != nil {
			r["err"] = err.Error()
		}
		r["ms"] = time.Since(t0).Milliseconds()
		emit(r)
	})
}

func cmdTiming(args []string) {
	fs := flag.NewFlagSet("timing", flag.ExitOnError)
	server := fs.String("s", "198.18.0.1:53", "DNS server for the names")
	to := fs.Duration("t", 15*time.Second, "timeout")
	_ = fs.Parse(args)
	for _, u := range lines(fs.Arg(0)) {
		r := result{"u": u}
		tr := &http.Transport{DialContext: resolvingDialer(*server, *to).DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: *to,
			DisableKeepAlives: true}
		cl := &http.Client{Timeout: *to, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		var t0, dns0, dns1, c0, c1, tl0, tl1, fb time.Time
		tc := &httptrace.ClientTrace{
			DNSStart:             func(httptrace.DNSStartInfo) { dns0 = time.Now() },
			DNSDone:              func(httptrace.DNSDoneInfo) { dns1 = time.Now() },
			ConnectStart:         func(string, string) { c0 = time.Now() },
			ConnectDone:          func(string, string, error) { c1 = time.Now() },
			TLSHandshakeStart:    func() { tl0 = time.Now() },
			TLSHandshakeDone:     func(tls.ConnectionState, error) { tl1 = time.Now() },
			GotFirstResponseByte: func() { fb = time.Now() },
		}
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) athena-test-farm")
		req = req.WithContext(httptrace.WithClientTrace(context.Background(), tc))
		t0 = time.Now()
		resp, err := cl.Do(req)
		if err == nil {
			n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			r["status"] = resp.StatusCode
			r["bytes"] = n
		}
		ms := func(a, b time.Time) any {
			if a.IsZero() || b.IsZero() {
				return nil
			}
			return float64(b.Sub(a).Microseconds()) / 1000
		}
		r["dns_ms"], r["connect_ms"], r["tls_ms"], r["ttfb_ms"] = ms(dns0, dns1), ms(c0, c1), ms(tl0, tl1), ms(t0, fb)
		r["res"] = classify(err)
		if err != nil {
			r["err"] = err.Error()
		}
		r["ms"] = float64(time.Since(t0).Microseconds()) / 1000
		tr.CloseIdleConnections()
		emit(r)
	}
}

type zeros struct{ n int64 }

func (z *zeros) Read(p []byte) (int, error) {
	if z.n <= 0 {
		return 0, io.EOF
	}
	k := int64(len(p))
	if k > z.n {
		k = z.n
	}
	for i := range p[:k] {
		p[i] = byte(i)
	}
	z.n -= k
	return int(k), nil
}

func cmdXfer(args []string) {
	fs := flag.NewFlagSet("xfer", flag.ExitOnError)
	server := fs.String("s", "198.18.0.1:53", "DNS server for the names")
	to := fs.Duration("t", 60*time.Second, "timeout per transfer")
	runs := fs.Int("n", 3, "runs per line")
	_ = fs.Parse(args)
	for _, l := range lines(fs.Arg(0)) {
		f := strings.Fields(l)
		for i := 0; i < *runs; i++ {
			r := result{"u": f[1], "kind": f[0], "run": i}
			tr := &http.Transport{DialContext: resolvingDialer(*server, *to).DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: *to,
				DisableKeepAlives: true, DisableCompression: true}
			cl := &http.Client{Timeout: *to, Transport: tr}
			var req *http.Request
			var size int64
			if f[0] == "up" {
				fmt.Sscan(f[2], &size)
				req, _ = http.NewRequest("POST", f[1], &zeros{size})
				req.ContentLength = size
				req.Header.Set("Content-Type", "application/octet-stream")
			} else {
				req, _ = http.NewRequest("GET", f[1], nil)
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) athena-test-farm")
			t0 := time.Now()
			var tb time.Time
			req = req.WithContext(httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
				WroteRequest: func(httptrace.WroteRequestInfo) { tb = time.Now() },
				GotFirstResponseByte: func() {
					if f[0] != "up" {
						tb = time.Now()
					}
				}}))
			resp, err := cl.Do(req)
			var n int64
			if err == nil {
				n, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				r["status"] = resp.StatusCode
			}
			t1 := time.Now()
			if f[0] == "up" {
				n = size
				// upload: from the start to the end of writing the body (the server's answer comes after)
				if !tb.IsZero() {
					t1 = tb
				}
			} else if !tb.IsZero() {
				r["ttfb_ms"] = tb.Sub(t0).Milliseconds()
			}
			r["bytes"] = n
			sec := t1.Sub(t0).Seconds()
			r["ms"] = t1.Sub(t0).Milliseconds()
			if sec > 0 && err == nil {
				r["mbps"] = float64(n) * 8 / sec / 1e6
			}
			r["res"] = classify(err)
			if err != nil {
				r["err"] = err.Error()
			}
			tr.CloseIdleConnections()
			emit(r)
		}
	}
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: adprobe dns|doh|tls|http|quic|fetch|timing|xfer [flags] FILE")
		os.Exit(2)
	}
	cmds := map[string]func([]string){"dns": cmdDNS, "doh": cmdDoH, "tls": cmdTLS, "http": cmdHTTP, "quic": cmdQUIC, "fetch": cmdFetch, "timing": cmdTiming, "xfer": cmdXfer}
	f, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
	f(os.Args[2:])
}
