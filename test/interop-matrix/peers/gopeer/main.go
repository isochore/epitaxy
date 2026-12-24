// SPDX-License-Identifier: Apache-2.0

// Command gopeer is the crypto/tls and quic-go peer of the interop matrix. It serves or requests
// one HTTP page and prints what crypto/tls negotiated.
package main

import (
	"bufio"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/isochore/valence/api/registry"
)

func main() {
	addr := flag.String("addr", "", "listen or dial address")
	server := flag.Bool("server", false, "serve")
	useQUIC := flag.Bool("quic", false, "use HTTP/3")
	groups := flag.String("groups", "", "IANA names of the key exchange groups, separated by commas")
	version := flag.String("version", "", "only this TLS version: 1.2 or 1.3")
	certs := flag.String("certs", "", "server certificates as prefixes of .crt and .key files, separated by commas")
	ca := flag.String("ca", "", "client trust (PEM)")
	count := flag.Int("count", 1, "client connections, which resume the first session")
	flag.Parse()
	cfg := &tls.Config{ServerName: "server.test", ClientSessionCache: tls.NewLRUClientSessionCache(1)}
	if *useQUIC {
		cfg.NextProtos = []string{http3.NextProtoH3}
	}
	if err := configure(cfg, *groups, *version, *certs, *ca); err != nil {
		log.Fatal(err)
	}
	run := client
	if *server {
		run = serve
	}
	if err := run(*addr, cfg, *useQUIC, *count); err != nil {
		log.Fatal(err)
	}
}

func configure(cfg *tls.Config, groups, version, certs, ca string) error {
	for _, name := range strings.FieldsFunc(groups, func(r rune) bool { return r == ',' }) {
		g, ok := registry.GroupByName(name)
		if !ok {
			return fmt.Errorf("unknown group %q", name)
		}
		cfg.CurvePreferences = append(cfg.CurvePreferences, tls.CurveID(g.Codepoint))
	}
	switch version {
	case "1.2":
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	case "1.3":
		cfg.MinVersion = tls.VersionTLS13
	}
	for _, p := range strings.FieldsFunc(certs, func(r rune) bool { return r == ',' }) {
		c, err := tls.LoadX509KeyPair(p+".crt", p+".key")
		if err != nil {
			return err
		}
		cfg.Certificates = append(cfg.Certificates, c)
	}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return errors.New("no CA certificate")
		}
	}
	return nil
}

func report(s tls.ConnectionState) {
	alg := ""
	if len(s.PeerCertificates) > 0 {
		alg = s.PeerCertificates[0].PublicKeyAlgorithm.String()
		if k, ok := s.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); ok {
			alg = k.Parameters().String()
		}
	}
	fmt.Printf("RESULT version=%04x group=%04x cert=%s resumed=%t\n", s.Version, uint16(s.CurveID), alg, s.DidResume)
}

func serve(addr string, cfg *tls.Config, useQUIC bool, _ int) error {
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		report(*r.TLS)
		_, _ = io.WriteString(w, "ok")
	})
	if useQUIC {
		return (&http3.Server{Addr: addr, TLSConfig: cfg, Handler: page}).ListenAndServe()
	}
	l, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return err
	}
	s := &http.Server{Handler: page, ReadHeaderTimeout: 10 * time.Second}
	s.SetKeepAlivesEnabled(false)
	return s.Serve(l)
}

func client(addr string, cfg *tls.Config, useQUIC bool, count int) error {
	for range count {
		get := getTCP
		if useQUIC {
			get = getQUIC
		}
		if err := get(addr, cfg); err != nil {
			return err
		}
	}
	return nil
}

func getTCP(addr string, cfg *tls.Config) error {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	// The session ticket comes before the response.
	if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
		return err
	}
	report(c.ConnectionState())
	return nil
}

func getQUIC(addr string, cfg *tls.Config) error {
	tr := &http3.Transport{
		TLSClientConfig: cfg,
		Dial: func(ctx context.Context, _ string, t *tls.Config, q *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, addr, t, q)
		},
	}
	defer func() { _ = tr.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://server.test/", nil)
	if err != nil {
		return err
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	report(*resp.TLS)
	return nil
}
