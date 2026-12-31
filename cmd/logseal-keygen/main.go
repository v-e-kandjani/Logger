package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/syslog-platform/logger/internal/license"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "init-keys":
		fs := flag.NewFlagSet("init-keys", flag.ExitOnError)
		privOut := fs.String("priv", "vendor_private.key", "Output path for Ed25519 private signing key (KEEP SECRET & OFFLINE)")
		pubOut := fs.String("pub", "vendor_public.key", "Output path for Ed25519 public verification key")
		_ = fs.Parse(os.Args[2:])

		pub, priv, err := license.GenerateKeyPair()
		if err != nil {
			fatal(err)
		}
		if err := os.WriteFile(*privOut, []byte(hex.EncodeToString(priv)+"\n"), 0600); err != nil {
			fatal(err)
		}
		if err := os.WriteFile(*pubOut, []byte(hex.EncodeToString(pub)+"\n"), 0644); err != nil {
			fatal(err)
		}
		fmt.Printf("Generated offline Ed25519 license keypair:\n")
		fmt.Printf("  Private key (KEEP OFFLINE): %s\n", *privOut)
		fmt.Printf("  Public key  (deploy/embed): %s\n", *pubOut)
		fmt.Printf("  Public key hex            : %s\n", hex.EncodeToString(pub))

	case "sign":
		fs := flag.NewFlagSet("sign", flag.ExitOnError)
		privPath := fs.String("priv", "vendor_private.key", "Path to Ed25519 private signing key")
		reqPath := fs.String("request", "", "Optional path to offline .req JSON exported from LogSeal UI")
		mode := fs.String("mode", license.ModeMSSP, "Deployment mode: mssp | single")
		customer := fs.String("customer", "", "Customer organization name")
		subCompany := fs.String("sub-company", "", "Specific sub-company / subsidiary name (for single mode)")
		modulesCSV := fs.String("modules", strings.Join(license.AllModuleIDList(), ","), "Comma-separated module IDs")
		maxTenants := fs.Int("max-tenants", 0, "Max MSSP tenants (0 = unlimited; forced to 1 in single mode)")
		maxAgents := fs.Int("max-agents", 0, "Max endpoint agents (0 = unlimited)")
		maxEPS := fs.Int("max-eps", 0, "Max EPS (0 = unlimited)")
		days := fs.Int("days", 365, "Validity duration in days (0 = perpetual)")
		machineID := fs.String("machine-id", "*", "Bind to specific MachineID or '*' for portable")
		licenseID := fs.String("id", "", "Optional custom license ID")
		notes := fs.String("notes", "", "Optional license notes")
		outPath := fs.String("out", "", "Optional output .lic file path (prints to stdout if empty)")
		_ = fs.Parse(os.Args[2:])

		privKey := loadPrivKey(*privPath)

		p := license.Payload{
			Version:        1,
			LicenseID:      *licenseID,
			CustomerName:   *customer,
			SubCompany:     *subCompany,
			DeploymentMode: *mode,
			MaxTenants:     *maxTenants,
			MaxAgents:      *maxAgents,
			MaxEPS:         *maxEPS,
			MachineID:      *machineID,
			Notes:          *notes,
		}

		// Pre-fill from air-gapped .req file if provided
		if *reqPath != "" {
			raw, err := os.ReadFile(*reqPath)
			if err != nil {
				fatal(err)
			}
			var req license.OfflineRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				fatal(err)
			}
			if p.CustomerName == "" {
				p.CustomerName = req.CustomerName
			}
			if p.SubCompany == "" {
				p.SubCompany = req.SubCompany
			}
			if req.DeploymentMode != "" {
				p.DeploymentMode = req.DeploymentMode
			}
			if req.MachineID != "" && p.MachineID == "*" {
				p.MachineID = req.MachineID
			}
			if len(req.Modules) > 0 {
				p.Modules = req.Modules
			}
		}

		if len(p.Modules) == 0 && strings.TrimSpace(*modulesCSV) != "" {
			p.Modules = strings.Split(*modulesCSV, ",")
		}
		if *days > 0 {
			p.ExpiresAt = time.Now().UTC().Add(time.Duration(*days) * 24 * time.Hour).Format(time.RFC3339)
		}

		signed, err := license.Sign(p, privKey)
		if err != nil {
			fatal(err)
		}
		block := fmt.Sprintf("-----BEGIN LOGSEAL LICENSE-----\n%s\n-----END LOGSEAL LICENSE-----\n", signed)
		if *outPath != "" {
			if err := os.WriteFile(*outPath, []byte(block), 0600); err != nil {
				fatal(err)
			}
			fmt.Printf("Signed offline license written to %s\n", *outPath)
		} else {
			fmt.Print(block)
		}

	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		pubPath := fs.String("pub", "vendor_public.key", "Path to Ed25519 public key (hex)")
		licPath := fs.String("license", "", "Path to .lic file")
		machineID := fs.String("machine-id", "", "Optional host MachineID to verify binding")
		_ = fs.Parse(os.Args[2:])

		pubRaw, err := os.ReadFile(*pubPath)
		if err != nil {
			fatal(err)
		}
		pubBytes, err := hex.DecodeString(strings.TrimSpace(string(pubRaw)))
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			fatal(fmt.Errorf("invalid public key file %s", *pubPath))
		}
		licRaw, err := os.ReadFile(*licPath)
		if err != nil {
			fatal(err)
		}
		p, err := license.Verify(string(licRaw), ed25519.PublicKey(pubBytes), *machineID)
		if err != nil {
			fatal(err)
		}
		out, _ := json.MarshalIndent(p, "", "  ")
		fmt.Println("VALID OFFLINE LICENSE:")
		fmt.Println(string(out))

	default:
		usage()
		os.Exit(1)
	}
}

func loadPrivKey(path string) ed25519.PrivateKey {
	raw, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PrivateKeySize {
		fatal(fmt.Errorf("invalid Ed25519 private key in %s", path))
	}
	return ed25519.PrivateKey(b)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(1)
}

func usage() {
	fmt.Println("Valtrivo LogSeal Offline License Keygen (Ed25519)")
	fmt.Println("Commands:")
	fmt.Println("  init-keys  Generate air-gapped Ed25519 vendor private/public keypair")
	fmt.Println("  sign       Sign an offline .lic key (supports --mode mssp|single, --sub-company, --modules, --request)")
	fmt.Println("  verify     Verify an offline .lic file against a public key")
}
