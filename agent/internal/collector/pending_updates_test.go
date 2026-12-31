package collector

import "testing"

func TestParseAptUpgradable(t *testing.T) {
	sample := `Listing...
WARNING: apt does not have a stable CLI interface.
openssl/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]
curl/jammy-updates 7.81.0-1ubuntu1.17 amd64 [upgradable from: 7.81.0-1ubuntu1.16]
linux-image-generic/jammy-security 5.15.0.122.122 amd64 [upgradable from: 5.15.0.119.119]
openssl/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]
`
	got := ParseAptUpgradable(sample)
	if len(got) != 3 {
		t.Fatalf("expected 3 unique apt updates, got %d", len(got))
	}
	if got[0].PackageName != "openssl" || !got[0].IsSecurity || !got[0].RequiresReboot || got[0].CurrentVersion != "3.0.2-0ubuntu1.15" || got[0].AvailableVersion != "3.0.2-0ubuntu1.18" {
		t.Errorf("unexpected openssl update: %+v", got[0])
	}
	if got[1].PackageName != "curl" || got[1].IsSecurity || got[1].RequiresReboot {
		t.Errorf("unexpected curl update: %+v", got[1])
	}
	if got[2].PackageName != "linux-image-generic" || !got[2].IsSecurity || !got[2].RequiresReboot {
		t.Errorf("unexpected kernel update: %+v", got[2])
	}
}

func TestParseDnfYumUpdates(t *testing.T) {
	allOut := `Last metadata expiration check: 0:12:00 ago.
openssl-libs.x86_64   1:3.0.7-27.el9    baseos
vim-minimal.x86_64    2:8.2.2637-20.el9 baseos
kernel-core.x86_64    5.14.0-427.el9    baseos-security
`
	secOut := `openssl-libs.x86_64 1:3.0.7-27.el9 baseos
`
	got := ParseDnfYumUpdates(allOut, secOut, "dnf")
	if len(got) != 3 {
		t.Fatalf("expected 3 dnf updates, got %d", len(got))
	}
	if !got[0].IsSecurity || got[0].PackageManager != "dnf" {
		t.Errorf("expected openssl-libs security dnf update, got %+v", got[0])
	}
	if got[1].IsSecurity {
		t.Errorf("expected vim-minimal non-security, got %+v", got[1])
	}
	if !got[2].IsSecurity || !got[2].RequiresReboot {
		t.Errorf("expected kernel-core security+reboot, got %+v", got[2])
	}
}

func TestParseZypperApkPacmanUpdates(t *testing.T) {
	zypperOut := `S | Repository | Name | Current Version | Available Version | Arch
--+------------+------+-----------------+-------------------+-------
v | repo-oss   | bash | 5.1-1.1         | 5.1-2.1           | x86_64
v | repo-oss   | glibc| 2.38-1          | 2.38-2            | x86_64
`
	z := ParseZypperUpdates(zypperOut, "glibc security advisory")
	if len(z) != 2 || z[0].IsSecurity || !z[1].IsSecurity || !z[1].RequiresReboot {
		t.Errorf("unexpected zypper updates: %+v", z)
	}

	apkOut := `Installed:                                Available:
openssl-3.1.4-r5                          < 3.1.6-r0
busybox-1.36.1-r15                        < 1.36.1-r19
`
	a := ParseApkUpdates(apkOut)
	if len(a) != 2 || a[0].PackageName != "openssl" || a[0].CurrentVersion != "3.1.4-r5" || a[0].AvailableVersion != "3.1.6-r0" {
		t.Errorf("unexpected apk updates: %+v", a)
	}

	pacOut := `systemd 255.4-1 -> 255.6-1
jq 1.7-1 -> 1.7.1-1
`
	p := ParsePacmanUpdates(pacOut)
	if len(p) != 2 || !p[0].RequiresReboot || p[1].RequiresReboot {
		t.Errorf("unexpected pacman updates: %+v", p)
	}
}

func TestParseMacOSAndWindowsUpdates(t *testing.T) {
	macOut := `Software Update Tool
Finding available software
Software Update found the following new or updated software:
* Label: macOS Sonoma 14.6.1-23G93
	Title: macOS Sonoma 14.6.1, Version: 14.6.1, Size: 1234567KiB, Recommended: YES, Action: restart,
* Label: Command Line Tools for Xcode-15.3
	Title: Command Line Tools for Xcode, Version: 15.3, Size: 700000KiB, Recommended: YES,
`
	m := ParseMacOSSoftwareUpdates(macOut)
	if len(m) != 2 || !m[0].RequiresReboot || !m[0].IsSecurity || m[0].AvailableVersion != "14.6.1" {
		t.Errorf("unexpected macOS updates: %+v", m)
	}

	winOut := `KB5041585|2026-08 Cumulative Update for Windows 11|Critical|True
KB5040442|Security Intelligence Update|Important|False
KB5041585|Duplicate should be ignored|Critical|True
`
	w := ParseWindowsPendingUpdates(winOut)
	if len(w) != 2 {
		t.Fatalf("expected 2 unique windows updates, got %d", len(w))
	}
	if w[0].PackageName != "KB5041585" || w[0].Severity != "CRITICAL" || !w[0].RequiresReboot || !w[0].IsSecurity {
		t.Errorf("unexpected first windows update: %+v", w[0])
	}
	if w[1].PackageName != "KB5040442" || w[1].Severity != "HIGH" || w[1].RequiresReboot {
		t.Errorf("unexpected second windows update: %+v", w[1])
	}
}
