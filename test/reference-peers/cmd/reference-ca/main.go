// SPDX-License-Identifier: Apache-2.0

// Command reference-ca is the Valence reference CA for the alpha certificate features.
// It is test infrastructure.
//
//	reference-ca controller   a cert-manager external issuer (ReferenceClusterIssuer)
//	reference-ca fixtures DIR writes the peer credentials and trust bundles of all features
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/isochore/valence/test/reference-peers/fixtures"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "reference-ca:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "controller":
		return runController()
	case len(args) == 2 && args[0] == "fixtures":
		return fixtures.All(args[1], time.Now())
	}
	return fmt.Errorf("usage: reference-ca controller | reference-ca fixtures DIR")
}
