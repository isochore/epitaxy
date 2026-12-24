// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"
)

// Canary serves the canary API group canary.agility.valence.isochore.github.io/v1alpha1 with
// the new serving certificate before a rotation. The group has no
// resources; the kube-apiserver needs only a discovery answer to mark the
// canary APIService Available. Every replica serves it, because the Service
// valence-operator selects every replica.
type Canary struct {
	Addr   string
	Source *CertSource
}

func (c *Canary) NeedLeaderElection() bool { return false }

func (c *Canary) Start(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /apis/"+CanaryGroup+"/v1alpha1", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"` + CanaryGroup + `/v1alpha1","resources":[]}`))
	})
	srv := &http.Server{
		Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{GetCertificate: c.Source.GetCanaryCertificate, MinVersion: tls.VersionTLS12},
	}
	ln, err := net.Listen("tcp", c.Addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
