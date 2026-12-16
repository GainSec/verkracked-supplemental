// Minimal client control for the loopback GO-2024-2598 / GO-2025-4013 fixture.
package main

import (
	"crypto/tls"
	"fmt"
)

func main() {
	conn, err := tls.Dial("tcp4", "127.0.0.1:18444", &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	})
	if conn != nil {
		conn.Close()
	}
	fmt.Printf("BH61_X509_CLIENT_RESULT=%v\n", err)
}
