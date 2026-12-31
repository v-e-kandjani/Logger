package collector

import (
	"regexp"
	"strings"

	"github.com/syslog-platform/logger/internal/models"
)

var (
	reAptUpgradable = regexp.MustCompile(`^([^/\s]+)/([^\s]+)\s+([^\s]+)\s+[^\s]+\s+\[upgradable from:\s+([^\]]+)\]`)
	reRebootPkg     = regexp.MustCompile(`(?i)^(linux-image|linux-headers|linux-generic|kernel|kernel-core|systemd|glibc|libc6|dbus|openssl)`)
)

// ParseAptUpgradable parses `apt list --upgradable` output into structured pending updates.
func ParseAptUpgradable(output string) []models.AgentPendingUpdate {
	var updates []models.AgentPendingUpdate
	seen := make(map[string]bool)

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Listing...") || strings.HasPrefix(line, "WARNING:") {
			continue
		}
		m := reAptUpgradable.FindStringSubmatch(line)
		if len(m) != 5 {
			continue
		}
		pkg := strings.TrimSpace(m[1])
		repos := strings.ToLower(strings.TrimSpace(m[2]))
		availVer := strings.TrimSpace(m[3])
		curVer := strings.TrimSpace(m[4])
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true

		isSec := strings.Contains(repos, "security")
		sev := "MEDIUM"
		if isSec {
			sev = "HIGH"
		}
		updates = append(updates, models.AgentPendingUpdate{
			PackageName:      pkg,
			Title:            pkg + " (" + curVer + " -> " + availVer + ")",
			CurrentVersion:   curVer,
			AvailableVersion: availVer,
			PackageManager:   "apt",
			IsSecurity:       isSec,
			Severity:         sev,
			RequiresReboot:   reRebootPkg.MatchString(pkg),
		})
	}
	return updates
}

// ParseDnfYumUpdates parses `dnf/yum check-update` and optional `--security` output.
func ParseDnfYumUpdates(allOutput, secOutput, pkgMgr string) []models.AgentPendingUpdate {
	secPkgs := make(map[string]bool)
	for _, line := range strings.Split(secOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.Contains(fields[0], ".") && !strings.HasPrefix(fields[0], "Last") {
			name := stripRPMArch(fields[0])
			if name != "" {
				secPkgs[name] = true
			}
		}
	}

	var updates []models.AgentPendingUpdate
	seen := make(map[string]bool)
	for _, rawLine := range strings.Split(allOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Obsoleting") || strings.HasPrefix(line, "Security:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.Contains(fields[0], ".") {
			continue
		}
		pkg := stripRPMArch(fields[0])
		availVer := fields[1]
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true

		isSec := secPkgs[pkg] || strings.Contains(strings.ToLower(fields[2]), "security")
		sev := "MEDIUM"
		if isSec {
			sev = "HIGH"
		}
		updates = append(updates, models.AgentPendingUpdate{
			PackageName:      pkg,
			Title:            pkg + " -> " + availVer,
			AvailableVersion: availVer,
			PackageManager:   pkgMgr,
			IsSecurity:       isSec,
			Severity:         sev,
			RequiresReboot:   reRebootPkg.MatchString(pkg),
		})
	}
	return updates
}

func stripRPMArch(token string) string {
	idx := strings.LastIndex(token, ".")
	if idx <= 0 {
		return token
	}
	return token[:idx]
}

// ParseZypperUpdates parses `zypper --non-interactive lu` pipe-delimited table output.
func ParseZypperUpdates(output, secOutput string) []models.AgentPendingUpdate {
	secLower := strings.ToLower(secOutput)
	var updates []models.AgentPendingUpdate
	seen := make(map[string]bool)

	for _, rawLine := range strings.Split(output, "\n") {
		if !strings.Contains(rawLine, "|") {
			continue
		}
		cols := strings.Split(rawLine, "|")
		if len(cols) < 5 {
			continue
		}
		status := strings.TrimSpace(cols[0])
		if status != "v" {
			continue
		}
		pkg := strings.TrimSpace(cols[2])
		curVer := strings.TrimSpace(cols[3])
		availVer := strings.TrimSpace(cols[4])
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true

		isSec := strings.Contains(secLower, strings.ToLower(pkg))
		sev := "MEDIUM"
		if isSec {
			sev = "HIGH"
		}
		updates = append(updates, models.AgentPendingUpdate{
			PackageName:      pkg,
			Title:            pkg + " (" + curVer + " -> " + availVer + ")",
			CurrentVersion:   curVer,
			AvailableVersion: availVer,
			PackageManager:   "zypper",
			IsSecurity:       isSec,
			Severity:         sev,
			RequiresReboot:   reRebootPkg.MatchString(pkg),
		})
	}
	return updates
}

// ParseApkUpdates parses `apk version -l '<'` output on Alpine Linux.
func ParseApkUpdates(output string) []models.AgentPendingUpdate {
	var updates []models.AgentPendingUpdate
	seen := make(map[string]bool)

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Installed:") || !strings.Contains(line, "<") {
			continue
		}
		parts := strings.Split(line, "<")
		if len(parts) != 2 {
			continue
		}
		left := strings.TrimSpace(parts[0])
		availVer := strings.TrimSpace(parts[1])
		pkg, curVer := splitApkNameVersion(left)
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true

		updates = append(updates, models.AgentPendingUpdate{
			PackageName:      pkg,
			Title:            pkg + " (" + curVer + " -> " + availVer + ")",
			CurrentVersion:   curVer,
			AvailableVersion: availVer,
			PackageManager:   "apk",
			IsSecurity:       reRebootPkg.MatchString(pkg),
			Severity:         "MEDIUM",
			RequiresReboot:   reRebootPkg.MatchString(pkg),
		})
	}
	return updates
}

func splitApkNameVersion(token string) (string, string) {
	// Format: openssl-3.1.4-r5 -> find first '-' followed by a digit
	for i := 0; i < len(token)-1; i++ {
		if token[i] == '-' && token[i+1] >= '0' && token[i+1] <= '9' {
			return token[:i], token[i+1:]
		}
	}
	return token, ""
}

// ParsePacmanUpdates parses `pacman -Qu` or `checkupdates` output on Arch Linux.
func ParsePacmanUpdates(output string) []models.AgentPendingUpdate {
	var updates []models.AgentPendingUpdate
	seen := make(map[string]bool)

	for _, rawLine := range strings.Split(output, "\n") {
		fields := strings.Fields(rawLine)
		// Expected: pkg curVer -> availVer
		if len(fields) < 4 || fields[2] != "->" {
			continue
		}
		pkg, curVer, availVer := fields[0], fields[1], fields[3]
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		updates = append(updates, models.AgentPendingUpdate{
			PackageName:      pkg,
			Title:            pkg + " (" + curVer + " -> " + availVer + ")",
			CurrentVersion:   curVer,
			AvailableVersion: availVer,
			PackageManager:   "pacman",
			IsSecurity:       reRebootPkg.MatchString(pkg),
			Severity:         "MEDIUM",
			RequiresReboot:   reRebootPkg.MatchString(pkg),
		})
	}
	return updates
}

// ParseMacOSSoftwareUpdates parses `softwareupdate -l` output on macOS.
func ParseMacOSSoftwareUpdates(output string) []models.AgentPendingUpdate {
	var updates []models.AgentPendingUpdate
	lines := strings.Split(output, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "* Label:") && !strings.HasPrefix(line, "* ") {
			continue
		}
		label := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "* Label:"), "* "))
		if label == "" {
			continue
		}
		title := label
		var availVer string
		reboot := false
		if i+1 < len(lines) {
			meta := strings.TrimSpace(lines[i+1])
			if strings.Contains(meta, "Title:") {
				for _, seg := range strings.Split(meta, ",") {
					seg = strings.TrimSpace(seg)
					if strings.HasPrefix(seg, "Title:") {
						title = strings.TrimSpace(strings.TrimPrefix(seg, "Title:"))
					} else if strings.HasPrefix(seg, "Version:") {
						availVer = strings.TrimSpace(strings.TrimPrefix(seg, "Version:"))
					} else if strings.Contains(strings.ToLower(seg), "restart") {
						reboot = true
					}
				}
			}
		}
		isSec := strings.Contains(strings.ToLower(title), "security") || strings.Contains(strings.ToLower(title), "macos")
		sev := "MEDIUM"
		if isSec {
			sev = "HIGH"
		}
		updates = append(updates, models.AgentPendingUpdate{
			PackageName:      label,
			Title:            title,
			AvailableVersion: availVer,
			PackageManager:   "softwareupdate",
			IsSecurity:       isSec,
			Severity:         sev,
			RequiresReboot:   reboot,
		})
	}
	return updates
}

// ParseWindowsPendingUpdates parses pipe-delimited `ID|Title|Severity|RebootRequired` output from WUA COM.
func ParseWindowsPendingUpdates(output string) []models.AgentPendingUpdate {
	var updates []models.AgentPendingUpdate
	seen := make(map[string]bool)

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || !strings.Contains(line, "|") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 2 {
			continue
		}
		id := strings.TrimSpace(parts[0])
		title := strings.TrimSpace(parts[1])
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true

		sev := "MEDIUM"
		if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
			switch strings.ToUpper(strings.TrimSpace(parts[2])) {
			case "CRITICAL":
				sev = "CRITICAL"
			case "IMPORTANT", "HIGH":
				sev = "HIGH"
			case "MODERATE", "MEDIUM":
				sev = "MEDIUM"
			case "LOW":
				sev = "LOW"
			}
		}
		reboot := len(parts) >= 4 && strings.EqualFold(strings.TrimSpace(parts[3]), "true")
		isSec := sev == "CRITICAL" || sev == "HIGH" || strings.Contains(strings.ToLower(title), "security")

		updates = append(updates, models.AgentPendingUpdate{
			PackageName:    id,
			Title:          title,
			PackageManager: "wua",
			IsSecurity:     isSec,
			Severity:       sev,
			RequiresReboot: reboot,
		})
	}
	return updates
}
