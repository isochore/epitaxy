// SPDX-License-Identifier: Apache-2.0

// Command tlspeer is the Go 1.27 server and the client of the runtime
// injection test. The server maps VALENCE_TLS_GROUPS to CurvePreferences, as
// a Go application must. The client offers only the
// groups of -groups and prints the group that the server selected.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

var groups = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768, "SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	"MLKEM1024": tls.MLKEM1024, "x25519": tls.X25519, "secp256r1": tls.CurveP256, "secp384r1": tls.CurveP384,
}

// curves maps a list of IANA names and skips the names that Go does not have.
func curves(list string) []tls.CurveID {
	var out []tls.CurveID
	for name := range strings.SplitSeq(list, ",") {
		if id, ok := groups[strings.TrimSpace(name)]; ok {
			out = append(out, id)
		}
	}
	return out
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: tlspeer serve|dial [flags]")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	addr := fs.String("addr", ":8443", "listen or dial address")
	offer := fs.String("groups", "", "client: comma-separated IANA group names to offer; empty offers the Go defaults")
	_ = fs.Parse(os.Args[2:])
	switch os.Args[1] {
	case "serve":
		serve(*addr)
	case "dial":
		cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13} //nolint:gosec // the test checks the group, not the peer
		if *offer != "" {
			cfg.CurvePreferences = curves(*offer)
		}
		d := &net.Dialer{Timeout: 5 * time.Second}
		c, err := tls.DialWithDialer(d, "tcp", *addr, cfg)
		if err != nil {
			fmt.Println("handshake failed:", err)
			os.Exit(1)
		}
		defer c.Close()
		fmt.Println("group", c.ConnectionState().CurveID)
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

func serve(addr string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tlspeer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}
	if v := os.Getenv("VALENCE_TLS_GROUPS"); v != "" {
		cfg.CurvePreferences = curves(v)
	}
	log.Printf("VALENCE_TLS_GROUPS=%q CurvePreferences=%v", os.Getenv("VALENCE_TLS_GROUPS"), cfg.CurvePreferences)
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer c.Close()
			tc := c.(*tls.Conn)
			if err := tc.Handshake(); err != nil {
				log.Print(err)
				return
			}
			log.Printf("%s: group %s", c.RemoteAddr(), tc.ConnectionState().CurveID)
		}()
	}
}
