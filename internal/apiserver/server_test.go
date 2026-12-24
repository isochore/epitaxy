// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	colmetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/grpc"
	"k8s.io/apiserver/pkg/endpoints/openapi"
	"k8s.io/kube-openapi/pkg/validation/spec"

	agilityv1alpha1 "github.com/isochore/valence/api/agility/v1alpha1"
)

func TestOpenAPIDefinitionsCarryTheKind(t *testing.T) {
	name := agilityv1alpha1.LiveCBOM{}.OpenAPIModelName()
	if _, ok := openAPIDefinitions(func(string) spec.Ref { return spec.Ref{} })[name]; !ok {
		t.Fatalf("no OpenAPI definition %s", name)
	}
	// kubectl explain finds the schema through this extension.
	_, ext := openapi.NewDefinitionNamer(scheme).GetDefinitionName(name)
	if gvk, ok := ext["x-kubernetes-group-version-kind"]; !ok || !strings.Contains(fmt.Sprint(gvk), "LiveCBOM") {
		t.Fatalf("definition %s has extensions %v, want the LiveCBOM group, version and kind", name, ext)
	}
}

type collector struct {
	colmetrics.UnimplementedMetricsServiceServer
	got chan string
}

func (c collector) Export(_ context.Context, r *colmetrics.ExportMetricsServiceRequest) (*colmetrics.ExportMetricsServiceResponse, error) {
	c.got <- r.String()
	return &colmetrics.ExportMetricsServiceResponse{}, nil
}

// The chart gives every component one endpoint, so all of them must speak OTLP over gRPC.
func TestExportOTLP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := collector{got: make(chan string, 4)}
	srv := grpc.NewServer()
	colmetrics.RegisterMetricsServiceServer(srv, c)
	go func() { _ = srv.Serve(l) }()
	defer srv.Stop()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+l.Addr().String())

	stop, err := exportOTLP(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-c.got:
		if !strings.Contains(m, "valence_apiserver_cbom_cache_bytes") {
			t.Errorf("OTLP export has no valence_apiserver_cbom_cache_bytes metric")
		}
	default:
		t.Fatal("shutdown did not export metrics")
	}
}
