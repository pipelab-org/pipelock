// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidencename

import "strings"

const (
	receiptHeadWitnessPrefix = "receipt-witness-"
	receiptHeadWitnessSuffix = ".json"
)

// ReceiptHeadWitnessFilename names the one automatic sidecar for a receipt chain.
// The caller passes the lowercase SHA-256 hex digest of the chain identifier.
func ReceiptHeadWitnessFilename(format, chainDigest string) string {
	return receiptHeadWitnessPrefix + format + "-" + chainDigest + receiptHeadWitnessSuffix
}

// IsReceiptHeadWitness recognizes automatic sidecars without treating other
// filenames as belonging to the evidence writer.
func IsReceiptHeadWitness(name string) bool {
	name, prefixed := strings.CutPrefix(name, receiptHeadWitnessPrefix)
	name, suffixed := strings.CutSuffix(name, receiptHeadWitnessSuffix)
	format, digest, split := strings.Cut(name, "-")
	return prefixed && suffixed && split && (format == "legacy" || format == "v3" || format == "group") && isLowerHex(digest, 64)
}
