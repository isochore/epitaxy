// SPDX-License-Identifier: Apache-2.0

package featuregate

import "testing"

func TestSet(t *testing.T) {
	tests := []struct {
		in      string
		want    map[string]bool
		wantErr bool
	}{
		{in: "", want: map[string]bool{}},
		{in: "TrustAnchorIDs=true", want: map[string]bool{TrustAnchorIDs: true}},
		{in: "CompositeMLDSA=true, PodCertificateMLDSA=false", want: map[string]bool{CompositeMLDSA: true}},
		{in: "Unknown=true", wantErr: true},
		{in: "TrustAnchorIDs", wantErr: true},
		{in: "TrustAnchorIDs=yes", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			var g Gates
			err := g.Set(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Set(%q) error %v, want error %v", tt.in, err, tt.wantErr)
			}
			if err != nil {
				return
			}
			for _, name := range known {
				if g.Enabled(name) != tt.want[name] {
					t.Errorf("Enabled(%s) = %v, want %v", name, g.Enabled(name), tt.want[name])
				}
			}
		})
	}
}
