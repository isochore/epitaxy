// SPDX-License-Identifier: Apache-2.0

// Command peer is the application of the end-to-end tests: an HTTPS and QUIC server that takes its
// TLS groups and certificates the way a workload of Valence does, and clients that open a new
// connection for every request and print one JSON line per second.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

var groupIDs = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768, "SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	"MLKEM1024": tls.MLKEM1024, "x25519": tls.X25519, "secp256r1": tls.CurveP256, "secp384r1": tls.CurveP384,
}

// groups maps IANA names to Go and skips the names that Go does not have.
func groups(list string) []tls.CurveID {
	var out []tls.CurveID
	for name := range strings.SplitSeq(list, ",") {
		if id, ok := groupIDs[strings.TrimSpace(name)]; ok {
			out = append(out, id)
		}
	}
	return out
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: peer serve|get|quic-get [flags]")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	addr := fs.String("addr", ":8443", "listen address, or host:port to dial")
	dir := fs.String("certs", "/var/run/valence/credentials", "serve: directory with tls.crt and tls.key, read again when they change")
	groupList := fs.String("groups", "", "TLS groups; serve prefers the variable VALENCE_TLS_GROUPS")
	tls12 := fs.Bool("tls12", false, "speak TLS 1.2 only")
	drain := fs.Duration("drain", 15*time.Second, "serve: keep accepting this long after SIGTERM")
	name := fs.String("name", "", "client: server name; empty takes the host of -addr")
	ca := fs.String("ca", "", "client: directory with PEM trust anchors, read for each connection; empty skips verification")
	rate := fs.Int("rate", 5, "client: connections per second")
	rejectPQC := fs.Bool("reject-mldsa", false, "client: reject an ML-DSA certificate, as a library without ML-DSA does")
	_ = fs.Parse(os.Args[2:])

	conf := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: groups(*groupList), SessionTicketsDisabled: true}
	if *tls12 {
		conf.MinVersion, conf.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	switch os.Args[1] {
	case "serve":
		if env := os.Getenv("VALENCE_TLS_GROUPS"); env != "" {
			conf.CurvePreferences = groups(env)
		}
		conf.GetCertificate = (&certs{dir: *dir}).get
		return serve(ctx, *addr, conf, *drain)
	case "get", "quic-get":
		host, _, err := net.SplitHostPort(*addr)
		if err != nil {
			return err
		}
		conf.ServerName = *name
		if *name == "" {
			conf.ServerName = host
		}
		c := &client{addr: *addr, conf: conf, ca: *ca, rejectPQC: *rejectPQC, quic: os.Args[1] == "quic-get"}
		c.run(ctx, *rate)
		return nil
	}
	return fmt.Errorf("unknown command %q", os.Args[1])
}

// certs loads the key pair again when the certificate file changes.
type certs struct {
	dir  string
	mu   sync.Mutex
	pem  string
	pair *tls.Certificate
}

func (c *certs) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	crt, err := os.ReadFile(filepath.Join(c.dir, "tls.crt"))
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pair != nil && c.pem == string(crt) {
		return c.pair, nil
	}
	key, err := os.ReadFile(filepath.Join(c.dir, "tls.key"))
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		if c.pair != nil {
			return c.pair, nil // the two files changed between the reads
		}
		return nil, err
	}
	c.pem, c.pair = string(crt), &pair
	return c.pair, nil
}

func serve(ctx context.Context, addr string, conf *tls.Config, drain time.Duration) error {
	host, _ := os.Hostname()
	srv := &http.Server{
		Addr: addr, TLSConfig: conf, ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, host) }),
	}
	// Each request is one handshake, also behind a proxy with a connection pool. HTTP/2 would let the
	// proxy send two requests on a connection that closes after the first.
	srv.SetKeepAlivesEnabled(false)
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP1(true)
	quicConf := conf.Clone()
	quicConf.MinVersion, quicConf.MaxVersion, quicConf.NextProtos = tls.VersionTLS13, 0, []string{"valence-e2e"}
	ln, err := quic.ListenAddr(addr, quicConf, nil)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				if s, err := c.AcceptStream(context.Background()); err == nil {
					_, _ = io.Copy(io.Discard, s)
					_, _ = io.WriteString(s, host)
					_ = s.Close()
				}
			}()
		}
	}()
	log.Printf("serve %s with groups %v", addr, conf.CurvePreferences)
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServeTLS("", "") }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	// The endpoints controller needs time to take the pod out of the Service.
	time.Sleep(drain)
	stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(stop)
}

type client struct {
	addr      string
	conf      *tls.Config
	ca        string
	rejectPQC bool
	quic      bool
}

// result is what one connection saw.
type result struct {
	start                   time.Time
	server, group, sig, err string
}

// second is one line of output.
type second struct {
	Time    time.Time      `json:"time"`
	OK      int            `json:"ok"`
	Failed  int            `json:"failed"`
	Groups  map[string]int `json:"groups,omitempty"`
	Sigs    map[string]int `json:"sigs,omitempty"`
	Servers map[string]int `json:"servers,omitempty"`
	Errors  map[string]int `json:"errors,omitempty"`
	// Starts of the failed connections: one that hangs fails long after its cause.
	Starts []time.Time `json:"starts,omitempty"`
	// LastFailure is the end of the last failed connection.
	LastFailure *time.Time `json:"lastFailure,omitempty"`
}

func (c *client) run(ctx context.Context, rate int) {
	results := make(chan result, 1024)
	go func() {
		t := time.NewTicker(time.Second / time.Duration(rate))
		defer t.Stop()
		for range t.C {
			go func() { results <- c.once() }()
		}
	}()
	out := json.NewEncoder(os.Stdout)
	fresh := func() second {
		return second{Groups: map[string]int{}, Sigs: map[string]int{}, Servers: map[string]int{}, Errors: map[string]int{}}
	}
	s := fresh()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-results:
			if r.err != "" {
				now := time.Now().UTC()
				s.Failed, s.LastFailure, s.Starts = s.Failed+1, &now, append(s.Starts, r.start)
				s.Errors[r.err]++
				continue
			}
			s.OK++
			s.Groups[r.group]++
			s.Sigs[r.sig]++
			s.Servers[r.server]++
		case now := <-tick.C:
			s.Time = now.UTC()
			_ = out.Encode(s)
			s = fresh()
		}
	}
}

func (c *client) once() result {
	conf := c.conf.Clone()
	conf.InsecureSkipVerify = c.ca == "" //nolint:gosec // the test then checks the group and not the peer
	if c.ca != "" {
		pool, err := loadPool(c.ca)
		if err != nil {
			return result{start: time.Now().UTC(), err: err.Error()}
		}
		conf.RootCAs = pool
	}
	res := result{start: time.Now().UTC()}
	conf.VerifyConnection = func(st tls.ConnectionState) error {
		res.group, res.sig = st.CurveID.String(), st.PeerCertificates[0].PublicKeyAlgorithm.String()
		if c.rejectPQC && strings.HasPrefix(strings.ReplaceAll(res.sig, "-", ""), "MLDSA") {
			return errors.New("unsupported certificate key type " + res.sig)
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	body, err := c.request(ctx, conf)
	if err != nil {
		res.err = err.Error()
	}
	res.server = body
	return res
}

func (c *client) request(ctx context.Context, conf *tls.Config) (string, error) {
	if c.quic {
		conf.NextProtos = []string{"valence-e2e"}
		q, err := quic.DialAddr(ctx, c.addr, conf, nil)
		if err != nil {
			return "", err
		}
		defer func() { _ = q.CloseWithError(0, "") }()
		s, err := q.OpenStreamSync(ctx)
		if err != nil {
			return "", err
		}
		_ = s.Close()
		b, err := io.ReadAll(s)
		return string(b), err
	}
	hc := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: conf,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, c.addr)
			if err != nil {
				return nil, err
			}
			return orderly{conn.(*net.TCPConn)}, nil
		},
	}}
	// The phase tells a lost packet of the name lookup from a server that does not answer.
	phase := "lookup"
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart:      func(string, string) { phase = "connect" },
		TLSHandshakeStart: func() { phase = "handshake" },
		WroteRequest:      func(httptrace.WroteRequestInfo) { phase = "response" },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+conf.ServerName+"/", nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("%s: %w", phase, errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err == nil && resp.StatusCode != http.StatusOK {
		err = errors.New(resp.Status)
	}
	return string(b), err
}

// orderly closes with FIN. A close with unread data sends RST, and conntrack can then keep the entry for
// 300 s. A later connection from the same source port would go to the old pod, which can be gone.
type orderly struct{ *net.TCPConn }

func (c orderly) Close() error {
	_ = c.CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.Copy(io.Discard, c.TCPConn)
	return c.TCPConn.Close()
}

func loadPool(dir string) (*x509.CertPool, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		pool.AppendCertsFromPEM(b)
	}
	return pool, nil
}
