//go:build integration

package main

import (
	"testing"
)

func TestResolve(t *testing.T) {
	if testing.Short() {
		t.Skip("needs network")
	}

	domains := []string{"google.com", "facebook.com", "twitter.com"}

	for _, domain := range domains {
		t.Run(domain, func(t *testing.T) {
			ip, err := resolve(domain, A)
			if err != nil {
				t.Fatal(err)
			}
			if ip.To4() == nil {
				t.Errorf("got %v, want an IPv4 address", ip)
			}
		})
	}
}
