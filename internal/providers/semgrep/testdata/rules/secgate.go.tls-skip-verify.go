package sample

import "crypto/tls"

func configs() []*tls.Config {
	// ruleid: secgate.go.tls-skip-verify
	a := &tls.Config{InsecureSkipVerify: true}
	b := &tls.Config{}
	// ruleid: secgate.go.tls-skip-verify
	b.InsecureSkipVerify = true
	// ok: secgate.go.tls-skip-verify
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	// ok: secgate.go.tls-skip-verify
	d := &tls.Config{InsecureSkipVerify: false}
	return []*tls.Config{a, b, c, d}
}
