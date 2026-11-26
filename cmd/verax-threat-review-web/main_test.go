package main

import "testing"

func TestListenNetwork(t *testing.T) {
	for _, test := range []struct {
		address   string
		container bool
		want      string
	}{
		{"127.0.0.1:8766", false, "tcp"},
		{"[::1]:8766", false, "tcp"},
		{"0.0.0.0:8766", false, ""},
		{"0.0.0.0:8766", true, "tcp4"},
		{"[::]:8766", true, ""},
		{"192.0.2.1:8766", true, ""},
		{"localhost:8766", true, ""},
		{":8766", true, ""},
		{"0.0.0.0", true, ""},
	} {
		got, err := listenNetwork(test.address, test.container)
		if got != test.want || (err != nil) != (test.want == "") {
			t.Errorf("listenNetwork(%q, %v) = %q, %v, want %q", test.address, test.container, got, err, test.want)
		}
	}
}
