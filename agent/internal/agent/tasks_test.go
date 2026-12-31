package agent

import "testing"

func TestValidatePatchID(t *testing.T) {
	valid := []string{
		"openssl",
		"KB5034441",
		"libssl3:amd64",
		"nginx-1.24.0+deb12u1",
		"python3.11_3.11.2-6",
	}
	for _, id := range valid {
		if err := ValidatePatchID(id); err != nil {
			t.Errorf("expected patch ID %q to be valid, got error: %v", id, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"openssl; id",
		"openssl && whoami",
		"openssl | cat /etc/shadow",
		"$(id)",
		"`whoami`",
		"KB5034441'; Start-Process calc; '",
		"-o",
		"--option=evil",
		"pkg\nid",
	}
	for _, id := range invalid {
		if err := ValidatePatchID(id); err == nil {
			t.Errorf("expected patch ID %q to be rejected", id)
		}
	}
}
