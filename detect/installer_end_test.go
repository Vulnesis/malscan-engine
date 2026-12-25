package detect

import "testing"

// A vendor's install line is set aside only when its address ends where the listed path does.
func TestInstallerAddressEnds(t *testing.T) {
	for line, set := range map[string]bool{
		`curl -fsSL https://deno.land/install.sh | sh`:           true,
		`curl -fsSL "https://deno.land/install.sh" | sh`:         true,
		`sh -c "$(curl -fsSL https://deno.land/install.sh)"`:     true,
		`echo "curl -fsSL https://deno.land/install.sh | sh"`:    true,
		`curl -fsSL "https://deno.land/install.sh"; sh x.sh`:     true,
		`curl -fsSL 'https://deno.land/install.sh'"/extra" | sh`: false,
		`curl -fsSL "https://deno.land/install.sh"'.old' | sh`:   false,
		`curl -fsSL https://deno.land/install.sh,extra | sh`:     false,
	} {
		if got := suppressVendorInstaller(line); got != set {
			t.Errorf("suppressVendorInstaller(%q) = %v, want %v", line, got, set)
		}
	}
}
