package cli

import "testing"

func TestNormalizeLocal(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"8080", "http://127.0.0.1:8080"},
		{"localhost:3000", "http://localhost:3000"},
		{"http://127.0.0.1:5000", "http://127.0.0.1:5000"},
		{"https://localhost:8443", "https://localhost:8443"},
	}
	for _, tc := range cases {
		got, err := normalizeLocal(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("normalizeLocal(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestNormalizeLocalTCP(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"5432", "127.0.0.1:5432", false},
		{":22", "127.0.0.1:22", false},
		{"localhost:6379", "localhost:6379", false},
		{"192.168.1.10:3306", "192.168.1.10:3306", false},
		{"0", "", true},
		{"70000", "", true},
		{"not-a-target", "", true},
	}
	for _, tc := range cases {
		got, err := normalizeLocalTCP(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("normalizeLocalTCP(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("normalizeLocalTCP(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}
