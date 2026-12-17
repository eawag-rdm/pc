package server

import (
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
)

// validServerConfig returns a [server] config with all-valid defaults that
// validateServerSettings must accept; tests mutate one field to assert rejection.
func validServerConfig() *config.ServerConfig {
	return &config.ServerConfig{
		ListenAddress:             "127.0.0.1:8080",
		TrustedProxies:            []string{"127.0.0.1/32"},
		AllowedOrigins:            []string{"https://app.example.org"},
		PerIPRequestsPerHour:      6,
		GlobalRequestsPerHour:     30,
		AnalysisBusyWaitSeconds:   2,
		MaxTrackedRateKeys:        10000,
		ContactMessage:            config.DefaultServerContactMessage,
		LogClientIP:               true,
		RequestTimeoutSeconds:     300,
		CKANRequestTimeoutSeconds: 10,
		SMTP:                      &config.SMTPConfig{Port: 25},
	}
}

func TestValidateServerSettings(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		mutate  func(s *config.ServerConfig)
		wantErr bool
	}{
		{name: "all valid", addr: "127.0.0.1:8080", wantErr: false},
		{name: "bind-all address valid", addr: ":8080", wantErr: false},
		{name: "empty address", addr: "", wantErr: true},
		{name: "address without port", addr: "127.0.0.1", wantErr: true},
		{name: "negative perIP", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.PerIPRequestsPerHour = -1 }, wantErr: true},
		{name: "negative global", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.GlobalRequestsPerHour = -5 }, wantErr: true},
		{name: "zero budgets allowed (unlimited)", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.PerIPRequestsPerHour = 0; s.GlobalRequestsPerHour = 0 }, wantErr: false},
		{name: "zero analysisBusyWait rejected (loader ignores 0)", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.AnalysisBusyWaitSeconds = 0 }, wantErr: true},
		{name: "analysisBusyWait of 1 valid", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.AnalysisBusyWaitSeconds = 1 }, wantErr: false},
		{name: "zero maxTrackedRateKeys", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.MaxTrackedRateKeys = 0 }, wantErr: true},
		{name: "zero requestTimeout", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.RequestTimeoutSeconds = 0 }, wantErr: true},
		{name: "ckanRequestTimeout above requestTimeout", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.CKANRequestTimeoutSeconds = s.RequestTimeoutSeconds + 1 }, wantErr: true},
		{name: "ckanRequestTimeout equal to requestTimeout valid", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.CKANRequestTimeoutSeconds = s.RequestTimeoutSeconds }, wantErr: false},
		{name: "relative resultCacheDir", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) {
			s.ResultCacheDir = "cache"
			s.ResultCacheMaxEntries = 500
		}, wantErr: true},
		{name: "absolute resultCacheDir valid", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) {
			s.ResultCacheDir = "/var/lib/pc/cache"
			s.ResultCacheMaxEntries = 500
		}, wantErr: false},
		{name: "invalid origin (no scheme)", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.AllowedOrigins = []string{"app.example.org"} }, wantErr: true},
		{name: "empty origins allowed", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) { s.AllowedOrigins = nil }, wantErr: false},
		{name: "smtp disabled (empty host) allowed even with empty from/to", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) {
			s.SMTP = &config.SMTPConfig{Host: "", Port: 0, From: "", To: nil}
		}, wantErr: false},
		{name: "smtp enabled valid", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) {
			s.SMTP = &config.SMTPConfig{Host: "smtp.example.org", Port: 25, From: "alerts@example.org", To: []string{"admin@example.org"}}
		}, wantErr: false},
		{name: "smtp enabled port too low", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) {
			s.SMTP = &config.SMTPConfig{Host: "smtp.example.org", Port: 0, From: "alerts@example.org", To: []string{"admin@example.org"}}
		}, wantErr: true},
		{name: "smtp enabled port too high", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) {
			s.SMTP = &config.SMTPConfig{Host: "smtp.example.org", Port: 70000, From: "alerts@example.org", To: []string{"admin@example.org"}}
		}, wantErr: true},
		{name: "smtp enabled bad from", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) {
			s.SMTP = &config.SMTPConfig{Host: "smtp.example.org", Port: 25, From: "not-an-email", To: []string{"admin@example.org"}}
		}, wantErr: true},
		{name: "smtp enabled empty to", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) {
			s.SMTP = &config.SMTPConfig{Host: "smtp.example.org", Port: 25, From: "alerts@example.org", To: nil}
		}, wantErr: true},
		{name: "smtp enabled bad to entry", addr: "127.0.0.1:8080", mutate: func(s *config.ServerConfig) {
			s.SMTP = &config.SMTPConfig{Host: "smtp.example.org", Port: 25, From: "alerts@example.org", To: []string{"admin@example.org", "broken"}}
		}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := validServerConfig()
			if tt.mutate != nil {
				tt.mutate(s)
			}
			s.ListenAddress = tt.addr
			err := validateServerSettings(&config.Config{Server: s})
			if (err != nil) != tt.wantErr {
				t.Errorf("validateServerSettings() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSecretsTimeoutWithinRequestBudget(t *testing.T) {
	rule := func(name string, timeout int64) config.RuleSpec {
		spec := config.RuleSpec{Name: name, Check: config.SecretsCheck, Enabled: true}
		if timeout > 0 {
			spec.Params = []map[string]interface{}{{"timeoutSeconds": timeout}}
		}
		return spec
	}
	disabled := rule("a", 120)
	disabled.Enabled = false
	for _, tc := range []struct {
		name   string
		budget int
		rules  []config.RuleSpec
		ok     bool
	}{
		{"timeout over budget", 60, []config.RuleSpec{rule("a", 120)}, false},
		{"timeout equal to the budget", 120, []config.RuleSpec{rule("a", 120)}, true},
		{"no secrets rule", 60, nil, true},
		{"disabled rule over budget", 60, []config.RuleSpec{disabled}, false},
		{"middle of three rules over budget", 60, []config.RuleSpec{rule("a", 30), rule("b", 120), rule("c", 30)}, false},
		{"no timeout runs the default, over budget", 60, []config.RuleSpec{rule("a", 0)}, false},
	} {
		s := validServerConfig()
		s.RequestTimeoutSeconds = tc.budget
		err := validateServerSettings(&config.Config{Server: s, Rules: tc.rules})
		if tc.ok && err != nil {
			t.Errorf("%s: expected the server to start, got: %v", tc.name, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "IsFreeOfSecrets timeoutSeconds")) {
			t.Errorf("%s: want a start error naming timeoutSeconds, got %v", tc.name, err)
		}
	}
}

func TestParsePrefixList(t *testing.T) {
	tests := []struct {
		name    string
		cidrs   []string
		want    int    // number of prefixes on success
		wantErr string // substring the rejection must carry; "" = must succeed
	}{
		{name: "empty list disables the gate", cidrs: nil, want: 0},
		{name: "IPv4 and IPv6 prefixes", cidrs: []string{"192.0.2.0/24", "2001:db8::/32"}, want: 2},
		{name: "surrounding whitespace tolerated", cidrs: []string{" 192.0.2.0/24 "}, want: 1},
		// The matcher unmaps addresses, so a mapped prefix matches nobody; the suggested
		// IPv4 entry must itself pass the host-bits check.
		{
			name: "IPv4-mapped prefix rejected", cidrs: []string{"::ffff:192.0.2.7/120"},
			wantErr: `"::ffff:192.0.2.7/120" is an IPv4-mapped IPv6 prefix, which no address can match: write it as "192.0.2.0/24"`,
		},
		{
			name: "wide IPv4-mapped prefix rejected", cidrs: []string{"::ffff:0.0.0.0/64"},
			wantErr: `"::ffff:0.0.0.0/64" is an IPv4-mapped IPv6 prefix, which no address can match: write it as plain IPv4`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prefixes, err := parsePrefixList("allowedClients", tt.cidrs)
			if (err != nil) != (tt.wantErr != "") {
				t.Fatalf("parsePrefixList(%q) error = %v, wantErr %q", tt.cidrs, err, tt.wantErr)
			}
			if tt.wantErr != "" {
				// The operator must be able to find the offending line.
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error must contain %q, got: %v", tt.wantErr, err)
				}
				if prefixes != nil {
					t.Errorf("a rejected list must yield no prefixes, got %v", prefixes)
				}
				return
			}
			if len(prefixes) != tt.want {
				t.Errorf("parsePrefixList(%q) = %v prefixes, want %d", tt.cidrs, len(prefixes), tt.want)
			}
		})
	}
}
