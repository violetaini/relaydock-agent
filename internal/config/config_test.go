package config

import "testing"

func TestApplyDefaultsUsesEmbeddedXrayModeAndRejectsExternal(t *testing.T) {
	cfg := &Config{}
	cfg.applyDefaults()
	if cfg.XrayMode != "embedded" {
		t.Fatalf("default XrayMode = %q, want embedded", cfg.XrayMode)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("embedded config should validate: %v", err)
	}

	cfg.XrayMode = "external"
	if err := cfg.Validate(); err == nil {
		t.Fatal("external xray_mode unexpectedly validated")
	}
}
