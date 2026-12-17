package server

import (
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/config"
)

// validateServerSettings fails at boot if a [server] value is invalid.
func validateServerSettings(pcConfig *config.Config) error {
	s := pcConfig.Server
	addr := s.ListenAddress

	if strings.TrimSpace(addr) == "" {
		return fmt.Errorf("server listenAddress is required (set [server] listenAddress in the config)")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("server listenAddress %q is not a valid host:port: %w", addr, err)
	}

	if s.PerIPRequestsPerHour < 0 {
		return fmt.Errorf("server perIPRequestsPerHour must be >= 0, got %d", s.PerIPRequestsPerHour)
	}
	if s.GlobalRequestsPerHour < 0 {
		return fmt.Errorf("server globalRequestsPerHour must be >= 0, got %d", s.GlobalRequestsPerHour)
	}
	if s.AnalysisBusyWaitSeconds < 1 {
		return fmt.Errorf("server analysisBusyWaitSeconds must be >= 1, got %d", s.AnalysisBusyWaitSeconds)
	}
	if s.MaxTrackedRateKeys <= 0 {
		return fmt.Errorf("server maxTrackedRateKeys must be > 0, got %d", s.MaxTrackedRateKeys)
	}
	if s.RequestTimeoutSeconds <= 0 {
		return fmt.Errorf("server requestTimeoutSeconds must be > 0, got %d", s.RequestTimeoutSeconds)
	}
	if s.CKANRequestTimeoutSeconds > s.RequestTimeoutSeconds {
		return fmt.Errorf("server ckanRequestTimeoutSeconds (%d) must not exceed requestTimeoutSeconds (%d): the CKAN call runs inside the whole-analysis deadline", s.CKANRequestTimeoutSeconds, s.RequestTimeoutSeconds)
	}
	if err := secretsTimeoutWithinRequestBudget(pcConfig); err != nil {
		return err
	}

	if s.ResultCacheDir != "" {
		// Absolute only: a relative dir would delete entries below the working dir at start.
		if !filepath.IsAbs(s.ResultCacheDir) {
			return fmt.Errorf("server resultCacheDir %q must be an absolute path (its entries subdirectory is deleted at every start)", s.ResultCacheDir)
		}
		if s.ResultCacheMaxEntries <= 0 {
			return fmt.Errorf("server resultCacheMaxEntries must be > 0 when resultCacheDir is set, got %d", s.ResultCacheMaxEntries)
		}
		if s.ResultCacheMaxAgeHours < 0 {
			return fmt.Errorf("server resultCacheMaxAgeHours must be >= 0, got %d", s.ResultCacheMaxAgeHours)
		}
	}

	for _, origin := range s.AllowedOrigins {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("server allowedOrigins entry %q is not a valid origin URL (e.g. https://app.example.org)", origin)
		}
	}

	// Validated only when enabled (host set).
	if strings.TrimSpace(s.SMTP.Host) != "" {
		if s.SMTP.Port < 1 || s.SMTP.Port > 65535 {
			return fmt.Errorf("server smtp port must be between 1 and 65535, got %d", s.SMTP.Port)
		}
		if _, err := mail.ParseAddress(s.SMTP.From); err != nil {
			return fmt.Errorf("server smtp from %q is not a valid email address", s.SMTP.From)
		}
		if len(s.SMTP.To) == 0 {
			return fmt.Errorf("server smtp to requires at least one recipient when smtp host is set")
		}
		for _, addr := range s.SMTP.To {
			if _, err := mail.ParseAddress(addr); err != nil {
				return fmt.Errorf("server smtp to entry %q is not a valid email address", addr)
			}
		}
	}

	return nil
}

// secretsTimeoutWithinRequestBudget rejects a secrets timeout longer than the
// request timeout. A rule declaring no timeout runs the default, which must fit too.
func secretsTimeoutWithinRequestBudget(pcConfig *config.Config) error {
	budget := int64(pcConfig.Server.RequestTimeoutSeconds)
	exceeds := func(timeout int64) error {
		if timeout > budget {
			return fmt.Errorf("IsFreeOfSecrets timeoutSeconds (%d) must not exceed [server] requestTimeoutSeconds (%d)", timeout, budget)
		}
		return nil
	}
	for _, rule := range pcConfig.Rules {
		if rule.Check != config.SecretsCheck {
			continue
		}
		declared := false
		for _, set := range rule.Params {
			if n, ok := set["timeoutSeconds"].(int64); ok {
				declared = true
				if err := exceeds(n); err != nil {
					return err
				}
			}
		}
		if !declared {
			if err := exceeds(config.DefaultSecretsTimeoutSeconds); err != nil {
				return err
			}
		}
	}
	return nil
}

// parsePrefixList turns one [server] CIDR list into prefixes: allowedClients
// for the allow-list gate, trustedProxies for the limiter's proxy trust.
func parsePrefixList(key string, cidrs []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			return nil, fmt.Errorf("server %s entry %q is not a valid CIDR: %w", key, cidr, err)
		}
		if err := mappedPrefixError(key, cidr, prefix); err != nil {
			return nil, err
		}
		if err := hostBitsError(key, cidr, prefix); err != nil {
			return nil, err
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// mappedPrefixError refuses an IPv4-mapped prefix: the matcher unmaps the address first, so none
// can match, and a list of only such entries would boot clean and match nobody. From /96 down the
// meant entry is named exactly (wider ones cannot), masked or it would trip hostBitsError.
func mappedPrefixError(key, cidr string, prefix netip.Prefix) error {
	if !prefix.Addr().Is4In6() {
		return nil
	}
	if prefix.Bits() >= 96 {
		plain := netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
		return fmt.Errorf("server %s entry %q is an IPv4-mapped IPv6 prefix, which no address can match: write it as %q", key, cidr, plain)
	}
	return fmt.Errorf("server %s entry %q is an IPv4-mapped IPv6 prefix, which no address can match: write it as plain IPv4", key, cidr)
}

// hostBitsError refuses host bits rather than masking them away: only the operator knows
// whether "192.0.2.7/24" meant that one host or its whole /24, and masking would silently
// widen the entry to 254 more of them.
func hostBitsError(key, cidr string, prefix netip.Prefix) error {
	if masked := prefix.Masked(); masked != prefix {
		host := netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen())
		return fmt.Errorf("server %s entry %q has host bits set: write %q for the network, or %q for the single host", key, cidr, masked, host)
	}
	return nil
}

// scrubConfigToken blanks the CkanCollector token in the server's loaded PC
// config.
func scrubConfigToken(pcConfig *config.Config) {
	pcConfig.CKAN.Token = ""
}
