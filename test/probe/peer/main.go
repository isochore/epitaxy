// SPDX-License-Identifier: Apache-2.0

// Command peer is the Go peer of the probe tests: TLS over TCP and QUIC (quic-go, v1
// or v2, optional Retry) with the Go TLS 1.3 key exchange groups. Mode hold opens
// connections that send a ClientHello and then stay silent, as half-open handshakes.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

type opts struct {
	addr, cert, key, ca string
	alpn                string
	src                 string
	version, n, count   int
	retry, classical    bool
	insecure            bool
	rate                int
	duration            time.Duration
	workers             int
}

func main() {
	var o opts
	mode := flag.String("mode", "quic-client", "quic-server, quic-client, tls-server, tls-client or hold")
	flag.StringVar(&o.addr, "addr", "", "listen or dial address")
	flag.IntVar(&o.version, "version", 1, "QUIC version: 1 or 2")
	flag.BoolVar(&o.retry, "retry", false, "QUIC server: send Retry to every new client")
	flag.StringVar(&o.src, "src", "", "tls-client: source IP address; quic-client: source address and port")
	flag.StringVar(&o.cert, "cert", "", "server certificate (PEM)")
	flag.StringVar(&o.key, "key", "", "server key (PEM)")
	flag.StringVar(&o.ca, "ca", "", "client trust (PEM)")
	flag.StringVar(&o.alpn, "alpn", "epitaxy-test", "application protocol")
	flag.IntVar(&o.n, "n", 1, "QUIC server: connections to serve before exit")
	flag.IntVar(&o.count, "count", 1, "client: handshakes, 0 for a QUIC client that closes directly after the handshake; hold: connections")
	flag.IntVar(&o.rate, "rate", 0, "tls-client: handshakes per second, 0 for one after the other")
	flag.DurationVar(&o.duration, "duration", 0, "tls-client with -rate: run this long; hold: keep the connections this long")
	flag.IntVar(&o.workers, "workers", 0, "tls-client: handshakes at the same time; prints the rate and the latency of a handshake")
	flag.BoolVar(&o.insecure, "insecure", false, "client: accept any server certificate")
	flag.BoolVar(&o.classical, "classical", false, "offer only X25519")
	flag.Parse()
	var err error
	switch *mode {
	case "quic-server":
		err = quicServe(o)
	case "quic-client":
		err = quicDial(o)
	case "tls-server":
		err = tlsServe(o)
	case "tls-client":
		err = tlsDial(o)
	case "hold":
		err = hold(o)
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func groups(classical bool) []tls.CurveID {
	if classical {
		return []tls.CurveID{tls.X25519}
	}
	return []tls.CurveID{tls.X25519MLKEM768}
}

func serverConfig(o opts) (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(o.cert, o.key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{o.alpn}}, nil
}

func clientConfig(o opts) (*tls.Config, error) {
	roots := x509.NewCertPool()
	if o.ca != "" {
		pem, err := os.ReadFile(o.ca)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("no CA certificate")
		}
	}
	return &tls.Config{RootCAs: roots, InsecureSkipVerify: o.insecure, ServerName: "server.test", CurvePreferences: groups(o.classical), NextProtos: []string{o.alpn}}, nil
}

func tlsServe(o opts) error {
	cfg, err := serverConfig(o)
	if err != nil {
		return err
	}
	l, err := tls.Listen("tcp", o.addr, cfg)
	if err != nil {
		return err
	}
	fmt.Println("listening")
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
			b := make([]byte, 64)
			n, err := c.Read(b)
			if err != nil {
				return
			}
			_, _ = c.Write(b[:n])
		}()
	}
}

func tlsOnce(cfg *tls.Config, o opts) error {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if o.src != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(o.src)}
	}
	c, err := tls.DialWithDialer(d, "tcp", o.addr, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping\r\n\r\n")); err != nil {
		return err
	}
	b := make([]byte, 4)
	_, err = io.ReadFull(c, b)
	return err
}

func tlsDial(o opts) error {
	cfg, err := clientConfig(o)
	if err != nil {
		return err
	}
	if o.workers > 0 {
		return tlsMeasure(cfg, o)
	}
	var ok, fail atomic.Int64
	if o.rate == 0 {
		for range o.count {
			if tlsOnce(cfg, o) == nil {
				ok.Add(1)
			} else {
				fail.Add(1)
			}
		}
	} else {
		// A fixed rate with a bounded number of handshakes in flight.
		tick := time.NewTicker(time.Second / time.Duration(o.rate))
		defer tick.Stop()
		end := time.Now().Add(o.duration)
		sem := make(chan struct{}, 512)
		var wg sync.WaitGroup
		for time.Now().Before(end) {
			<-tick.C
			select {
			case sem <- struct{}{}:
			default:
				fail.Add(1)
				continue
			}
			wg.Add(1)
			go func() {
				defer func() { <-sem; wg.Done() }()
				if tlsOnce(cfg, o) == nil {
					ok.Add(1)
				} else {
					fail.Add(1)
				}
			}()
		}
		wg.Wait()
	}
	fmt.Printf("ok %d fail %d\n", ok.Load(), fail.Load())
	return nil
}

// tlsMeasure makes count handshakes and prints the rate and the percentiles of the time from
// the SYN to the end of the handshake.
func tlsMeasure(cfg *tls.Config, o opts) error {
	each := make([]time.Duration, o.count)
	var next atomic.Int64
	var wg sync.WaitGroup
	errs := make(chan error, o.workers)
	start := time.Now()
	for range o.workers {
		wg.Go(func() {
			for i := next.Add(1) - 1; i < int64(o.count); i = next.Add(1) - 1 {
				t := time.Now()
				c, err := tls.Dial("tcp", o.addr, cfg)
				if err != nil {
					errs <- err
					return
				}
				each[i] = time.Since(t)
				_ = c.Close()
			}
		})
	}
	wg.Wait()
	total := time.Since(start)
	select {
	case err := <-errs:
		return err
	default:
	}
	slices.Sort(each)
	us := func(p int) float64 { return float64(each[(len(each)-1)*p/100].Nanoseconds()) / 1000 }
	fmt.Printf("{\"per_second\": %.1f, \"p50_us\": %.1f, \"p99_us\": %.1f}\n", float64(o.count)/total.Seconds(), us(50), us(99))
	return nil
}

// silent writes the first flight and then blocks every read, so the server waits for
// a client Finished that never comes.
type silent struct {
	net.Conn
	block chan struct{}
}

func (s silent) Read([]byte) (int, error) {
	<-s.block
	return 0, io.EOF
}

func hold(o opts) error {
	cfg, err := clientConfig(o)
	if err != nil {
		return err
	}
	block := make(chan struct{})
	var opened atomic.Int64
	var wg sync.WaitGroup
	for range o.count {
		raw, err := net.DialTimeout("tcp", o.addr, 5*time.Second)
		if err != nil {
			continue
		}
		opened.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = tls.Client(silent{raw, block}, cfg).Handshake()
			_ = raw.Close()
		}()
	}
	fmt.Printf("holding %d\n", opened.Load())
	time.Sleep(o.duration)
	close(block)
	wg.Wait()
	return nil
}

func quicServe(o opts) error {
	cfg, err := serverConfig(o)
	if err != nil {
		return err
	}
	ua, err := net.ResolveUDPAddr("udp", o.addr)
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	tr := &quic.Transport{Conn: uc}
	if o.retry {
		tr.VerifySourceAddress = func(net.Addr) bool { return true }
	}
	l, err := tr.Listen(cfg, quicConfig(o))
	if err != nil {
		return err
	}
	fmt.Println("listening")
	for range o.n {
		c, err := l.Accept(context.Background())
		if err != nil {
			return err
		}
		go echo(c)
	}
	time.Sleep(time.Second)
	return nil
}

func quicConfig(o opts) *quic.Config {
	v := quic.Version1
	if o.version == 2 {
		v = quic.Version2
	}
	return &quic.Config{Versions: []quic.Version{v}, HandshakeIdleTimeout: 5 * time.Second}
}

func echo(c *quic.Conn) {
	s, err := c.AcceptStream(context.Background())
	if err != nil {
		return
	}
	b, _ := io.ReadAll(s)
	_, _ = s.Write(b)
	_ = s.Close()
	<-c.Context().Done()
}

func quicDial(o opts) error {
	cfg, err := clientConfig(o)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	to, err := net.ResolveUDPAddr("udp", o.addr)
	if err != nil {
		return err
	}
	from := &net.UDPAddr{}
	if o.src != "" {
		if from, err = net.ResolveUDPAddr("udp", o.src); err != nil {
			return err
		}
	}
	uc, err := net.ListenUDP("udp", from)
	if err != nil {
		return err
	}
	c, err := quic.Dial(ctx, uc, to, cfg, quicConfig(o))
	if err != nil {
		return err
	}
	if o.count == 0 {
		return c.CloseWithError(0, "")
	}
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if _, err := s.Write([]byte("ping")); err != nil {
		return err
	}
	_ = s.Close()
	b, err := io.ReadAll(s)
	if err != nil || string(b) != "ping" {
		return fmt.Errorf("echo %q: %w", b, err)
	}
	return c.CloseWithError(0, "")
}
