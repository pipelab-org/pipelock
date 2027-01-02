// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"sync"
	"testing"
)

func TestTrustKeysConcurrentPublicationKeepsPairs(t *testing.T) {
	ownerA := partnerStore(t)
	addPartner(t, ownerA)
	ownerB := partnerStore(t)
	addPartner(t, ownerB)
	pairA, err := ownerA.ResolveVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	pairB, err := ownerB.ResolveVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	verifier := NewKeystore(t.TempDir())
	if err := verifier.TrustKeys(testSigner, ownerA.PublicKeyPath(testSigner), ownerA.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	publishErr := make(chan error, 2)
	start := make(chan struct{})
	publish := func(ed, partner string) {
		defer wg.Done()
		<-start
		for range 30 {
			if err := verifier.TrustKeys(testSigner, ed, partner); err != nil {
				publishErr <- err
				return
			}
		}
	}
	wg.Add(2)
	go publish(ownerA.PublicKeyPath(testSigner), ownerA.PartnerPublicKeyPath(testSigner))
	go publish(ownerB.PublicKeyPath(testSigner), ownerB.PartnerPublicKeyPath(testSigner))
	close(start)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	reads, mixed := 0, 0
	for {
		select {
		case err := <-publishErr:
			t.Fatalf("TrustKeys: %v", err)
		case <-done:
			select {
			case err := <-publishErr:
				t.Fatalf("TrustKeys: %v", err)
			default:
			}
			key, err := verifier.LoadTrustedVerifyKey(testSigner)
			if err != nil {
				t.Fatal(err)
			}
			if !coherentTrustedPair(key, pairA, pairB) {
				t.Fatalf("final trusted pair matches neither publisher: ed=%x", key.Ed25519)
			}
			if mixed > 0 {
				t.Fatalf("mixed Ed25519 and ML-DSA pins in %d of %d reads", mixed, reads)
			}
			if reads == 0 {
				t.Fatal("reader never observed a trusted pair")
			}
			return
		default:
		}
		key, err := verifier.LoadTrustedVerifyKey(testSigner)
		if err != nil {
			t.Fatalf("a reader was refused during publication: %v", err)
		}
		reads++
		if !coherentTrustedPair(key, pairA, pairB) {
			mixed++
		}
	}
}

func coherentTrustedPair(got, a, b VerifyKey) bool {
	match := func(want VerifyKey) bool {
		if !got.Ed25519.Equal(want.Ed25519) {
			return false
		}
		if got.Partner == nil || want.Partner == nil {
			return got.Partner == want.Partner
		}
		return got.Partner.Equal(want.Partner)
	}
	return match(a) || match(b)
}
