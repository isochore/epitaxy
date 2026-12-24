// SPDX-License-Identifier: Apache-2.0

// Package channel implements the gRPC channel security:
// TLS 1.3 with the single group X25519MLKEM768, server certificates from the
// internal CA, and bound ServiceAccount tokens that the server checks with
// TokenReview and the pod that the token is bound to.
package channel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authnv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// maxTokenBytes bounds the bearer tokens that reach TokenReview.
const maxTokenBytes = 16 << 10

func baseTLS() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

// ServerTLS returns the server configuration. The watcher reloads the
// certificate when cert-manager renews it.
func ServerTLS(w *certwatcher.CertWatcher) *tls.Config {
	c := baseTLS()
	c.GetCertificate = w.GetCertificate
	return c
}

// ClientTLS returns the client configuration that trusts only the internal CA in caFile.
func ClientTLS(caFile, serverName string) (*tls.Config, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read internal CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("internal CA file %s holds no certificate", caFile)
	}
	c := baseTLS()
	c.RootCAs, c.ServerName = pool, serverName
	return c, nil
}

// RedialEngine bounds the time between two connection attempts. Only the leader of
// valence-cbom-engine listens, so an attempt through the Service can reach a replica that refuses
// it. The default backoff of gRPC grows to 2 minutes, and the client misses the leader for that long.
func RedialEngine() grpc.DialOption {
	b := backoff.DefaultConfig
	b.MaxDelay = time.Second
	return grpc.WithConnectParams(grpc.ConnectParams{Backoff: b, MinConnectTimeout: 5 * time.Second})
}

// TokenFile sends the projected token in path as a bearer token on every RPC.
// The kubelet rotates the file, so it is read for each call.
type TokenFile string

func (f TokenFile) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	b, err := os.ReadFile(string(f))
	if err != nil {
		return nil, fmt.Errorf("read projected token: %w", err)
	}
	return map[string]string{"authorization": "Bearer " + strings.TrimSpace(string(b))}, nil
}

func (TokenFile) RequireTransportSecurity() bool { return true }

// BearerToken returns the token of the authorization metadata of an incoming call.
func BearerToken(ctx context.Context) (string, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	v := md.Get("authorization")
	if len(v) != 1 {
		return "", status.Error(codes.Unauthenticated, "want exactly one authorization header")
	}
	token, ok := strings.CutPrefix(v[0], "Bearer ")
	if !ok || token == "" {
		return "", status.Error(codes.Unauthenticated, "authorization is not a bearer token")
	}
	return token, nil
}

// Identity is the pod that a token is bound to.
type Identity struct {
	Namespace, ServiceAccount string
	PodName                   string
	PodUID                    types.UID
	NodeName                  string
	Expiry                    time.Time
}

// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create

// Authenticator validates bound ServiceAccount tokens for one server audience.
type Authenticator struct {
	Client   client.Client
	Audience string
}

// Authenticate runs TokenReview with the audience, then reads the bound pod and its node.
func (a Authenticator) Authenticate(ctx context.Context, token string) (Identity, error) {
	if len(token) > maxTokenBytes {
		return Identity{}, status.Error(codes.Unauthenticated, "token too large")
	}
	tr := &authnv1.TokenReview{Spec: authnv1.TokenReviewSpec{Token: token, Audiences: []string{a.Audience}}}
	if err := a.Client.Create(ctx, tr); err != nil {
		return Identity{}, status.Errorf(codes.Unavailable, "token review: %v", err)
	}
	st := tr.Status
	if !st.Authenticated || st.Error != "" {
		return Identity{}, status.Errorf(codes.Unauthenticated, "token rejected: %s", st.Error)
	}
	if !slices.Contains(st.Audiences, a.Audience) {
		return Identity{}, status.Errorf(codes.Unauthenticated, "token audience is not %s", a.Audience)
	}
	parts := strings.Split(st.User.Username, ":")
	if len(parts) != 4 || parts[0] != "system" || parts[1] != "serviceaccount" {
		return Identity{}, status.Errorf(codes.Unauthenticated, "%q is not a service account", st.User.Username)
	}
	podName, podUID := single(st.User.Extra["authentication.kubernetes.io/pod-name"]), single(st.User.Extra["authentication.kubernetes.io/pod-uid"])
	if podName == "" || podUID == "" {
		return Identity{}, status.Error(codes.Unauthenticated, "token is not bound to a pod")
	}
	id := Identity{Namespace: parts[2], ServiceAccount: parts[3], PodName: podName, PodUID: types.UID(podUID)}
	var pod corev1.Pod
	if err := a.Client.Get(ctx, client.ObjectKey{Namespace: id.Namespace, Name: id.PodName}, &pod); err != nil {
		return Identity{}, status.Errorf(codes.Unauthenticated, "bound pod %s/%s: %v", id.Namespace, id.PodName, err)
	}
	if pod.UID != id.PodUID || pod.DeletionTimestamp != nil || pod.Spec.ServiceAccountName != id.ServiceAccount || pod.Spec.NodeName == "" {
		return Identity{}, status.Errorf(codes.Unauthenticated, "bound pod %s/%s does not match the token", id.Namespace, id.PodName)
	}
	id.NodeName = pod.Spec.NodeName
	exp, err := expiry(token)
	if err != nil {
		return Identity{}, status.Error(codes.Unauthenticated, err.Error())
	}
	id.Expiry = exp
	return id, nil
}

func single(v authnv1.ExtraValue) string {
	if len(v) != 1 {
		return ""
	}
	return v[0]
}

// expiry reads the exp claim. TokenReview has already verified the signature.
func expiry(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("token is not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, fmt.Errorf("token payload: %w", err)
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(b, &claims); err != nil || claims.Exp == 0 {
		return time.Time{}, errors.New("token has no exp claim")
	}
	return time.Unix(claims.Exp, 0), nil
}
