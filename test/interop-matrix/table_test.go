// SPDX-License-Identifier: Apache-2.0

// Package interop renders the results of the interop matrix as a page of the documentation. Run
// `go test ./test/interop-matrix -update` after `make interop UPDATE=1`.
package interop

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write the page")

const page = "../../docs/reference/interoperability.md"

type peer struct {
	ID, Name, Library, Image string
	Roles                    []string
}

type support struct {
	Peers    []peer
	Notes    []string
	Pairs    map[string]map[string]map[string]string
	Features map[string]map[string]map[string]string
}

const intro = `<!-- Generated from test/interop-matrix/support.json. Do not edit. -->

# TLS interoperability

These tables show which TLS implementations work together with post-quantum key exchange and
authentication. ` + "`make interop`" + ` measures every cell with a real handshake, and checks that ` + "`epitaxy-probe`" + `
reports the same version, group and outcome as the two peers. The run fails when a result changes.

A failed handshake shows how it ended: the side that sent a TLS alert and the alert number, or
` + "`close`" + ` when a side closed the connection without an alert. ` + "`no setting`" + ` means that the peer
refuses the configuration.

## Versions

| Peer | TLS library |
| :--- | :--- |
`

func (s support) with(role string) []peer {
	return slices.DeleteFunc(slices.Clone(s.Peers), func(p peer) bool { return !slices.Contains(p.Roles, role) })
}

func cell(v string) string {
	switch v {
	case "":
		return ""
	case "not configurable":
		return "no setting"
	}
	return v
}

// short is the name without the library.
func short(p peer) string {
	name, _, _ := strings.Cut(p.Name, " with ")
	return name
}

func render(s support) string {
	var b strings.Builder
	b.WriteString(intro)
	for _, p := range s.Peers {
		fmt.Fprintf(&b, "| %s | %s |\n", p.Name, p.Library)
	}
	table := func(head []string, rows [][]string) {
		fmt.Fprintf(&b, "| %s |\n| :--- |%s\n", strings.Join(head, " | "), strings.Repeat(" :--- |", len(head)-1))
		for _, r := range rows {
			fmt.Fprintf(&b, "| %s |\n", strings.Join(r, " | "))
		}
	}
	for _, t := range []struct{ cert, title, text string }{
		{"ECDSA", "Key exchange with the default settings", "The negotiated group of each server (row) and client (column), with an ECDSA P-256 certificate."},
		{"ML-DSA-65", "An ML-DSA-65 chain with the default settings", "Each server (row) has only an ML-DSA-65 certificate that an ML-DSA-65 CA signed."},
	} {
		fmt.Fprintf(&b, "\n## %s\n\n%s\n\n", t.title, t.text)
		head, rows := []string{"Server"}, [][]string{}
		for _, c := range s.with("client") {
			head = append(head, short(c))
		}
		for _, srv := range s.with("server") {
			row := []string{short(srv)}
			for _, c := range s.with("client") {
				row = append(row, cell(s.Pairs[t.cert][srv.ID][c.ID]))
			}
			rows = append(rows, row)
		}
		table(head, rows)
	}
	for _, role := range []string{"server", "client"} {
		fmt.Fprintf(&b, "\n## Features as a %s\n\nEach feature runs once with a partner that uses another TLS library.\n\n", role)
		head, features := []string{"Feature"}, []string{}
		peers := s.with(role)
		for _, p := range peers {
			head = append(head, short(p))
			for f := range s.Features[p.ID][role] {
				if !slices.Contains(features, f) {
					features = append(features, f)
				}
			}
		}
		slices.Sort(features)
		rows := [][]string{}
		for _, f := range features {
			row := []string{f}
			for _, p := range peers {
				row = append(row, cell(s.Features[p.ID][role][f]))
			}
			rows = append(rows, row)
		}
		table(head, rows)
	}
	b.WriteString("\n## Notes\n")
	for _, n := range s.Notes {
		fmt.Fprintf(&b, "\n%s\n", n)
	}
	b.WriteString("\nWith `ML-DSA-65 before ECDSA`, the server has both certificates and the table shows the one that it chose.\n")
	b.WriteString("\n## SSH key exchange in OpenSSH 10.2\n\n")
	kex := s.Features["openssh"]["server and client"]
	rows := [][]string{}
	for _, k := range slices.Sorted(maps.Keys(kex)) {
		rows = append(rows, []string{"`" + k + "`", cell(kex[k])})
	}
	table([]string{"Method", "Result"}, rows)
	return b.String()
}

func TestPageMatchesTheResults(t *testing.T) {
	raw, err := os.ReadFile("support.json")
	if err != nil {
		t.Fatal(err)
	}
	var s support
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	want := render(s)
	if *update {
		if err := os.WriteFile(page, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("%s is stale, run go test ./test/interop-matrix -update", page)
	}
}
