// SPDX-License-Identifier: Apache-2.0

// Command gen writes the handshake fixtures of crates/wire/testdata.
//
//	go run . tls    # crypto/tls flights and the certificates in certs/
//	go run . quic   # quic-go flights
//	go run . proxy LISTEN TARGET OUT   # records one TCP connection through a relay
//
// A fixture is a sequence of records: the direction (0 client to server, 1 server to
// client), a 16-bit big-endian length and the bytes of one write or one datagram.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const out = ".."

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: gen tls|quic|proxy LISTEN TARGET OUT")
	}
	var err error
	switch os.Args[1] {
	case "tls":
		err = tlsFixtures()
	case "quic":
		err = quicFixtures()
	case "proxy":
		if len(os.Args) != 5 {
			log.Fatal("usage: gen proxy LISTEN TARGET OUT")
		}
		err = proxy(os.Args[2], os.Args[3], os.Args[4])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

// recorder keeps the records of one connection. It stops at limit bytes or records
// per direction.
type recorder struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	n     [2]int
	limit int
	count bool
}

func (r *recorder) add(dir byte, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n[dir] >= r.limit {
		return
	}
	if r.count {
		r.n[dir]++
	} else {
		r.n[dir] += len(b)
	}
	for len(b) > 0 {
		chunk := b[:min(len(b), 0xffff)]
		r.buf.WriteByte(dir)
		_ = binary.Write(&r.buf, binary.BigEndian, uint16(len(chunk)))
		r.buf.Write(chunk)
		b = b[len(chunk):]
	}
}

func (r *recorder) save(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	log.Printf("%s: %d bytes", name, r.buf.Len())
	return os.WriteFile(filepath.Join(out, name), r.buf.Bytes(), 0o644)
}

type recConn struct {
	net.Conn
	rec *recorder
	dir byte
}

func (c recConn) Write(b []byte) (int, error) {
	c.rec.add(c.dir, b)
	return c.Conn.Write(b)
}

type pki struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

func issue(parent *pki, key crypto.Signer, cn string, ca bool) (*pki, error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Valence test"}},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		BasicConstraintsValid: true,
		IsCA:                  ca,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if ca {
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.DNSNames = []string{"server.valence.test"}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	signer, parentCert := key, tmpl
	if parent != nil {
		signer, parentCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), signer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return &pki{cert, der, key}, err
}

// chain issues a root and the given keys below it, each signed by the one before.
func chain(root crypto.Signer, keys ...crypto.Signer) ([]*pki, error) {
	p, err := issue(nil, root, "Valence test root", true)
	if err != nil {
		return nil, err
	}
	out := []*pki{p}
	for i, k := range keys {
		cn := "Valence test intermediate"
		if i == len(keys)-1 {
			cn = "server.valence.test"
		}
		if p, err = issue(p, k, cn, i < len(keys)-1); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// tlsCert returns the leaf first and the chain without the root.
func tlsCert(c []*pki) tls.Certificate {
	tc := tls.Certificate{PrivateKey: c[len(c)-1].key}
	for i := len(c) - 1; i > 0; i-- {
		tc.Certificate = append(tc.Certificate, c[i].der)
	}
	return tc
}

func pool(c []*pki) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c[0].cert)
	return p
}

func writePEM(name string, c []*pki) error {
	var b bytes.Buffer
	for i := len(c) - 1; i >= 0; i-- {
		if err := pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c[i].der}); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(out, "certs", name), b.Bytes(), 0o644)
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func ecKey(c elliptic.Curve) crypto.Signer { return must(ecdsa.GenerateKey(c, rand.Reader)) }
func rsaKey(bits int) crypto.Signer        { return must(rsa.GenerateKey(rand.Reader, bits)) }
func mldsaKey(p mldsa.Parameters) crypto.Signer {
	return must(mldsa.GenerateKey(p))
}

// flight runs one handshake over loopback TCP and returns its records. The client
// sends "ping", reads until the server closes, and so processes session tickets.
func flight(cc, sc *tls.Config) (*recorder, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer func() { _ = ln.Close() }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return nil, err
	}
	s, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	rec := &recorder{limit: 32 << 10}
	errc := make(chan error, 1)
	go func() {
		srv := tls.Server(recConn{s, rec, 1}, sc)
		err := srv.Handshake()
		if err == nil {
			_, err = io.ReadFull(srv, make([]byte, 4))
		}
		errc <- errors.Join(err, srv.Close())
	}()
	cli := tls.Client(recConn{c, rec, 0}, cc)
	err = cli.Handshake()
	if err == nil {
		_, err = cli.Write([]byte("ping"))
	}
	if err == nil {
		_, err = io.ReadAll(cli)
	}
	_ = cli.Close()
	return rec, errors.Join(err, <-errc)
}

func tlsFixtures() error {
	if err := os.MkdirAll(filepath.Join(out, "certs"), 0o755); err != nil {
		return err
	}
	ec, err := chain(ecKey(elliptic.P384()), ecKey(elliptic.P256()), ecKey(elliptic.P256()))
	if err != nil {
		return err
	}
	ecClient, err := issue(ec[1], ecKey(elliptic.P256()), "client.valence.test", false)
	if err != nil {
		return err
	}
	rsaChain, err := chain(rsaKey(3072), rsaKey(2048))
	if err != nil {
		return err
	}
	for name, c := range map[string][]*pki{"ecdsa-chain.pem": ec, "rsa-chain.pem": rsaChain} {
		if err := writePEM(name, c); err != nil {
			return err
		}
	}
	for name, p := range map[string]mldsa.Parameters{
		"mldsa44-go.pem": mldsa.MLDSA44(), "mldsa65-go.pem": mldsa.MLDSA65(), "mldsa87-go.pem": mldsa.MLDSA87(),
	} {
		c, err := chain(mldsaKey(p), mldsaKey(p))
		if err != nil {
			return err
		}
		if err := writePEM(name, c); err != nil {
			return err
		}
	}

	client := func(groups ...tls.CurveID) *tls.Config {
		// The fixtures must show what a default client offers, and that includes TLS 1.2.
		return &tls.Config{
			RootCAs: pool(ec), ServerName: "server.valence.test", CurvePreferences: groups,
			NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12,
		}
	}
	server := func(groups ...tls.CurveID) *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{tlsCert(ec)}, CurvePreferences: groups, MinVersion: tls.VersionTLS12}
	}
	type tc struct {
		name   string
		cc, sc *tls.Config
	}
	cases := []tc{
		{"tls13-x25519mlkem768.bin", client(tls.X25519MLKEM768), server()},
		{"tls13-secp256r1mlkem768.bin", client(tls.SecP256r1MLKEM768), server(tls.SecP256r1MLKEM768)},
		{"tls13-secp384r1mlkem1024.bin", client(tls.SecP384r1MLKEM1024), server(tls.SecP384r1MLKEM1024)},
		{"tls13-mlkem1024.bin", client(tls.MLKEM1024), server(tls.MLKEM1024)},
		{"tls13-x25519.bin", client(tls.X25519), server(tls.X25519)},
		{"tls13-hrr-ccs.bin", client(tls.X25519MLKEM768, tls.SecP384r1MLKEM1024), server(tls.SecP384r1MLKEM1024)},
	}

	mutual := server()
	mutual.MaxVersion = tls.VersionTLS12
	mutual.ClientAuth = tls.RequireAndVerifyClientCert
	mutual.ClientCAs = pool(ec)
	mutualClient := client()
	mutualClient.MaxVersion = tls.VersionTLS12
	mutualClient.Certificates = []tls.Certificate{tlsCert([]*pki{ec[0], ec[1], ecClient})}
	cases = append(cases, tc{"tls12-ecdsa-mutual.bin", mutualClient, mutual})

	rsaServer := &tls.Config{
		Certificates: []tls.Certificate{tlsCert(rsaChain)},
		MinVersion:   tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
	}
	rsaClient := &tls.Config{
		RootCAs: pool(rsaChain), ServerName: "server.valence.test",
		CurvePreferences: []tls.CurveID{tls.CurveP256}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
	}
	cases = append(cases, tc{"tls12-rsa.bin", rsaClient, rsaServer})

	for _, c := range cases {
		rec, err := flight(c.cc, c.sc)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		if err := rec.save(c.name); err != nil {
			return err
		}
	}

	resumeClient := client(tls.X25519MLKEM768)
	resumeClient.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	resumeServer := server()
	if _, err := flight(resumeClient, resumeServer); err != nil {
		return err
	}
	rec, err := flight(resumeClient, resumeServer)
	if err != nil {
		return err
	}
	return rec.save("tls13-resume-psk-dhe.bin")
}

func quicFixtures() error {
	ec, err := chain(ecKey(elliptic.P256()), ecKey(elliptic.P256()))
	if err != nil {
		return err
	}
	for _, c := range []struct {
		name    string
		version quic.Version
		retry   bool
	}{
		{"quic-v1.bin", quic.Version1, false},
		{"quic-v2.bin", quic.Version2, false},
		{"quic-v1-retry.bin", quic.Version1, true},
	} {
		if err := quicFlight(c.name, ec, c.version, c.retry); err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
	}
	return nil
}

// quicFlight runs one connection through a UDP relay that records every datagram.
func quicFlight(name string, ec []*pki, version quic.Version, retry bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	srvConn, err := net.ListenUDP("udp", loopback)
	if err != nil {
		return err
	}
	tr := &quic.Transport{Conn: srvConn}
	defer func() { _ = tr.Close() }()
	if retry {
		tr.VerifySourceAddress = func(net.Addr) bool { return true }
	}
	conf := &quic.Config{Versions: []quic.Version{version}}
	ln, err := tr.Listen(&tls.Config{Certificates: []tls.Certificate{tlsCert(ec)}, NextProtos: []string{"valence"}, MinVersion: tls.VersionTLS13}, conf)
	if err != nil {
		return err
	}
	relay, err := net.ListenUDP("udp", loopback)
	if err != nil {
		return err
	}
	defer func() { _ = relay.Close() }()
	rec := &recorder{limit: 16, count: true}
	go func() {
		var client *net.UDPAddr
		buf := make([]byte, 65535)
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			to, dir := srvConn.LocalAddr().(*net.UDPAddr), byte(0)
			if from.Port == to.Port {
				to, dir = client, 1
			} else {
				client = from
			}
			rec.add(dir, buf[:n])
			_, _ = relay.WriteToUDP(buf[:n], to)
		}
	}()

	errc := make(chan error, 1)
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			errc <- err
			return
		}
		str, err := conn.AcceptStream(ctx)
		if err == nil {
			_, err = io.ReadFull(str, make([]byte, 4))
		}
		if err == nil {
			_, err = str.Write([]byte("pong"))
		}
		errc <- errors.Join(err, str.Close())
	}()
	conn, err := quic.DialAddr(ctx, relay.LocalAddr().String(),
		&tls.Config{RootCAs: pool(ec), ServerName: "server.valence.test", NextProtos: []string{"valence"}, MinVersion: tls.VersionTLS13}, conf)
	if err != nil {
		return err
	}
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if _, err := str.Write([]byte("ping")); err != nil {
		return err
	}
	if _, err := io.ReadFull(str, make([]byte, 4)); err != nil {
		return err
	}
	if err := <-errc; err != nil {
		return err
	}
	_ = conn.CloseWithError(0, "")
	return rec.save(name)
}

// proxy relays one TCP connection from listen to target and records both directions.
func proxy(listen, target, name string) error {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	c, err := ln.Accept()
	if err != nil {
		return err
	}
	s, err := net.Dial("tcp", target)
	if err != nil {
		return err
	}
	rec := &recorder{limit: 32 << 10}
	var wg sync.WaitGroup
	pipe := func(dst, src net.Conn, dir byte) {
		defer wg.Done()
		_, _ = io.Copy(recConn{dst, rec, dir}, src)
		_ = dst.(*net.TCPConn).CloseWrite()
	}
	wg.Add(2)
	go pipe(s, c, 0)
	go pipe(c, s, 1)
	wg.Wait()
	return rec.save(name)
}
