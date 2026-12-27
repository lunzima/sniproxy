package sniproxy

import (
	"testing"
)

func TestConfigRejectsInvalidEDNSClientSubnet(t *testing.T) {
	cfg := Config{EDNSClientSubnet: "not-an-ip"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Config.Validate accepted invalid edns_client_subnet")
	}
}
