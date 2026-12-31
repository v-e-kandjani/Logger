package https

import (
	"sync"
	"testing"
)

func TestManager_RedirectConfigCacheZeroDB(t *testing.T) {
	// Nil pgDB proves GetRedirectConfig never touches PostgreSQL on the HTTP hot path.
	mgr := NewManager(nil)

	def := mgr.GetRedirectConfig()
	if def.Enabled || def.Port != DefaultHTTPSPort || def.FQDNEnabled {
		t.Fatalf("unexpected default redirect config: %+v", def)
	}

	mgr.storeRedirectConfigFromSettings(map[string]string{
		SettingHTTPSEnabled:  "true",
		SettingHTTPSPort:     "8443",
		SettingHTTPSRedirect: "true",
		SettingFQDNEnabled:   "true",
		SettingFQDNHost:      "siem.example.local",
		SettingFQDNEnforce:   "true",
		SettingFQDNRedirect:  "true",
	})

	cfg := mgr.GetRedirectConfig()
	if !cfg.Enabled || cfg.Port != 8443 || !cfg.RedirectHTTP || !cfg.FQDNEnabled || cfg.FQDNHost != "siem.example.local" || !cfg.FQDNRedirect {
		t.Fatalf("unexpected cached redirect config: %+v", cfg)
	}

	// Concurrent reads and FQDN updates must be race-free
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if id%2 == 0 {
					mgr.UpdateFQDNConfig(true, "siem.example.local", true, j%2 == 0)
				} else {
					_ = mgr.GetRedirectConfig()
				}
			}
		}(i)
	}
	wg.Wait()
}
