// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"
)

// Masks of RFC 10073 section 5.2 in the crypto/x509 encoding, where named bit n is 1 << n.
const (
	ForbiddenKeyUsage = x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment |
		x509.KeyUsageKeyAgreement | x509.KeyUsageEncipherOnly | x509.KeyUsageDecipherOnly
	RequiredKeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment |
		x509.KeyUsageCertSign | x509.KeyUsageCRLSign
)

var oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// CheckKeyUsage applies RFC 10073 section 5.2 to a certificate with a composite key.
func CheckKeyUsage(cert *x509.Certificate) error {
	if !slices.ContainsFunc(cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidKeyUsage) }) {
		return nil
	}
	if cert.KeyUsage&ForbiddenKeyUsage != 0 {
		return errors.New("composite: keyUsage asserts an encipherment or key agreement bit")
	}
	if cert.KeyUsage&RequiredKeyUsage == 0 {
		return errors.New("composite: keyUsage asserts none of digitalSignature, nonRepudiation, keyCertSign and cRLSign")
	}
	return nil
}
