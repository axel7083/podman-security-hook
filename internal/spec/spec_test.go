package spec

import "testing"

func TestSkipRules(t *testing.T) {
	cases := []struct {
		name          string
		json          string
		skip, scanner bool
	}{
		{"plain", `{"root":{"path":"/r"},"process":{"args":["sh"]}}`, false, false},
		{"user skip", `{"root":{"path":"/r"},"annotations":{"io.podman-security-hook.skip":"TRUE"}}`, true, false},
		{"skip false", `{"root":{"path":"/r"},"annotations":{"io.podman-security-hook.skip":"false"}}`, false, false},
		{"scanner", `{"root":{"path":"/r"},"process":{"args":["/grype","dir:/scan","-o","json"]},"annotations":{"io.podman-security-hook.scanner":"true"}}`, false, true},
		{"DB update", `{"root":{"path":"/r"},"process":{"args":["/grype","db","update"]},"annotations":{"io.podman-security-hook.scanner":"true"}}`, false, true},
		{"scanner annotation, other process", `{"root":{"path":"/r"},"process":{"args":["sh"]},"annotations":{"io.podman-security-hook.scanner":"true"}}`, false, false},
		{"grype without annotation", `{"root":{"path":"/r"},"process":{"args":["/grype","dir:/scan"]}}`, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, err := Parse([]byte(c.json))
			if err != nil {
				t.Fatal(err)
			}
			if s.UserSkip() != c.skip || s.LooksLikeScanner() != c.scanner {
				t.Errorf("skip=%v scanner=%v, want %v %v", s.UserSkip(), s.LooksLikeScanner(), c.skip, c.scanner)
			}
		})
	}
}

func TestParseRequiresRoot(t *testing.T) {
	if _, err := Parse([]byte(`{"process":{}}`)); err == nil {
		t.Error("expected an error without root.path")
	}
	if _, err := Parse([]byte(`not json`)); err == nil {
		t.Error("expected an error for invalid JSON")
	}
}
