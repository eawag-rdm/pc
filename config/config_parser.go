package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// DefaultRulePrefix marks the names of the default rules checks
// synthesizes for the checks a config names no rule for. parseRuleSpec refuses
// it on declared rules, so synthesis can never collide with an operator's rule
// name.
const DefaultRulePrefix = "default:"

// RuleSpec is the declarative form of one rule: a named instance of a check
// with its own parameters and its own file selector. It holds strings and raw
// TOML values only and knows nothing about the check it names - checks
// compiles it against the check registry. [[rule]] sections decode into these.
type RuleSpec struct {
	Name       string   // unique, operator-chosen
	Check      string   // registered check name
	Scope      []string // empty: the check's own scopes
	Subject    string   // "name" (default; archive-member and repository default to "path") or "path"
	Enabled    bool     // a disabled rule is left out of the plan
	IgnoreCase bool     // selector case folding
	Include    []string // selector include patterns
	Exclude    []string // selector exclude patterns
	Message    string   // shown with the rule's findings in every output; empty: none
	// Params holds the check-specific parameter sets, type-checked by the
	// check's Bind: each [rule.params] table is one set and the repeated
	// [[rule.params]] form carries several.
	Params []map[string]interface{}
}

// CKANConfig is [collector.CkanCollector] attrs.
type CKANConfig struct {
	URL         string // CKAN base URL
	Token       string // CKAN API token
	Verify      bool   // verify CKAN's TLS certificate
	StoragePath string // mounted FileStore root (ckan_storage_path)
	// missing names the attrs the file left out (url, token, verify,
	// ckan_storage_path, in that order), for Validate.
	missing []string
}

// Validate refuses a [collector.CkanCollector] section the CKAN calls cannot
// run on; a nil section is a missing one. The server calls it at boot, the CLI
// before its CKAN call, and CollectCKAN before it resolves a path under the
// storage root. The attr types are checked by the parser.
func (cc *CKANConfig) Validate() error {
	if cc == nil {
		return fmt.Errorf("CkanCollector configuration is missing: add a [collector.CkanCollector] section with url, token, verify and ckan_storage_path attrs")
	}
	// url: required, non-empty string. Single source of the CKAN base URL.
	if strings.TrimSpace(cc.URL) == "" {
		return fmt.Errorf("CkanCollector.attrs.url is required and must be a non-empty string (the CKAN base URL)")
	}
	// token: required to be present. An empty value is allowed (it means "no
	// server-side token / public-package access").
	if slices.Contains(cc.missing, "token") {
		return fmt.Errorf("CkanCollector.attrs.token is required and must be a string (use \"\" for no server-side token)")
	}
	// verify: required (TLS-verification policy for CKAN calls).
	if slices.Contains(cc.missing, "verify") {
		return fmt.Errorf("CkanCollector.attrs.verify is required and must be a bool")
	}
	// ckan_storage_path: required, non-empty string (the mounted FileStore root).
	if strings.TrimSpace(cc.StoragePath) == "" {
		return fmt.Errorf("CkanCollector.attrs.ckan_storage_path is required and must be a non-empty string (the mounted CKAN storage root)")
	}
	// A relative root resolves against the working directory, and the
	// filesystem root contains every path: neither confines resource paths.
	if root := filepath.Clean(cc.StoragePath); !filepath.IsAbs(root) || filepath.Dir(root) == root {
		return fmt.Errorf("CkanCollector.attrs.ckan_storage_path must be an absolute path below the filesystem root, got %q", cc.StoragePath)
	}
	return nil
}

// LocalConfig is [collector.LocalCollector] attrs, resolved.
type LocalConfig struct {
	MaxFolderDepth int   // 0: top level only, N: descend N levels, -1: unlimited (includeFolders = true without maxFolderDepth)
	MaxFileCount   int64 // stop the walk after this many entries; 0: no cap
}

type OperationConfig struct {
	Collector string
}

// Default intro text for summary when not configured
const DefaultSummaryIntroText = "We have analyzed your data package and found a few issues. Please address them and get back to us once you're done. Then, we can continue with the publication process. Feel free to get back to us, if something is unclear."

// Default truncation settings for summary
const (
	DefaultSummaryMaxIssuesBeforeTruncation = 5 // Number of issues to show before truncating
	DefaultSummaryMinGroupSizeForTruncation = 3 // Minimum group size to trigger truncation
)

// Default archive-unpacking limits (see GeneralConfig.ArchiveLimits).
const (
	DefaultMaxArchiveFileSize     = 10 * 1024 * 1024  // per archive member (bytes)
	DefaultMaxTotalArchiveMemory  = 100 * 1024 * 1024 // per archive (bytes)
	DefaultMaxArchiveMemberCount  = 1000              // unpack candidates per archive
	DefaultMaxContentScanFileSize = 20 * 1024 * 1024  // whole-file content scan gate (bytes)
	DefaultMaxPDFPages            = 10                // page ceiling per PDF; a longer document is skipped WHOLE, not truncated
	DefaultMaxPDFFileSize         = 1024 * 1024       // PDF admission gate (bytes); larger PDFs are not read at all
	DefaultMaxCores               = 4                 // CPU cores pc may use; every pool and the leak scanner size from it
)

type GeneralConfig struct {
	MaxArchiveFileSize               int64  // Maximum size for individual files in archives (bytes)
	MaxTotalArchiveMemory            int64  // Maximum total memory for archive processing (bytes)
	MaxArchiveMemberCount            int    // Max members per archive: content scan counts unpack candidates, name walk counts all entries (0 = default, not unlimited)
	MaxPDFPages                      int    // Page ceiling per PDF; over it nothing is extracted (0 = default, not unlimited)
	MaxPDFFileSize                   int64  // PDF admission gate in bytes; over it nothing is read (0 = default, not unlimited)
	MaxContentScanFileSize           int64  // Maximum size for files that read content (like IsFreeOfKeywords) (bytes)
	MaxCores                         int    // CPU cores pc may use, whole process (0 = default, not unlimited)
	SummaryIntroText                 string // Introductory text shown at the top of the summary
	SummaryMaxIssuesBeforeTruncation int    // Number of issues to show before truncating
	SummaryMinGroupSizeForTruncation int    // Minimum group size to trigger truncation
}

// EffectiveMaxCores applies the documented default to non-positive values (same
// convention as ArchiveLimits; 0 never means "every core"). It is a
// CEILING, not a request: the caller clamps it to what the process may actually
// run, so a config shared across machines never oversubscribes the small ones.
func (g *GeneralConfig) EffectiveMaxCores() int {
	if g.MaxCores <= 0 {
		return DefaultMaxCores
	}
	return g.MaxCores
}

// EffectiveMaxPDFPages applies the documented default to non-positive values
// (same convention as ArchiveLimits; 0 never means
// unlimited).
func (g *GeneralConfig) EffectiveMaxPDFPages() int {
	if g.MaxPDFPages <= 0 {
		return DefaultMaxPDFPages
	}
	return g.MaxPDFPages
}

// EffectiveMaxPDFFileSize applies the documented default to non-positive
// values (same convention as ArchiveLimits; 0 never means unlimited).
func (g *GeneralConfig) EffectiveMaxPDFFileSize() int64 {
	if g.MaxPDFFileSize <= 0 {
		return DefaultMaxPDFFileSize
	}
	return g.MaxPDFFileSize
}

// EffectiveMaxContentScanFileSize applies the documented default to
// non-positive values (same convention as ArchiveLimits; 0 never means
// "skip every file").
func (g *GeneralConfig) EffectiveMaxContentScanFileSize() int64 {
	if g.MaxContentScanFileSize <= 0 {
		return DefaultMaxContentScanFileSize
	}
	return g.MaxContentScanFileSize
}

// ArchiveLimits returns the effective per-archive unpacking limits, applying
// the documented defaults to non-positive values. ParseConfig sets the same
// defaults first; this covers GeneralConfig values built in code that never
// pass ParseConfig, so 0 never means "unlimited". The MaxContentScanFileSize
// whole-file gates are deliberately not part of these limits.
func (g *GeneralConfig) ArchiveLimits() (memberSize int64, totalMemory int64, memberCount int) {
	memberSize = g.MaxArchiveFileSize
	if memberSize <= 0 {
		memberSize = DefaultMaxArchiveFileSize
	}
	totalMemory = g.MaxTotalArchiveMemory
	if totalMemory <= 0 {
		totalMemory = DefaultMaxTotalArchiveMemory
	}
	memberCount = g.MaxArchiveMemberCount
	if memberCount <= 0 {
		memberCount = DefaultMaxArchiveMemberCount
	}
	return memberSize, totalMemory, memberCount
}

// Default values for the [server] section.
const (
	DefaultServerListenAddress             = "127.0.0.1:8080"
	DefaultServerPerIPRequestsPerHour      = 6
	DefaultServerGlobalRequestsPerHour     = 30
	DefaultServerAnalysisBusyWaitSeconds   = 2
	DefaultServerMaxTrackedRateKeys        = 10000
	DefaultServerContactMessage            = "If you can't resolve this yourself, please contact rdm@eawag.ch."
	DefaultServerLogClientIP               = true
	DefaultServerRequestTimeoutSeconds     = 300
	DefaultServerCKANRequestTimeoutSeconds = 10
	DefaultServerResultCacheMaxEntries     = 500
	DefaultServerResultCacheMaxAgeHours    = 0 // no age limit: metadata_modified alone keys freshness
)

// Default values for the [server.smtp] sub-section.
const (
	DefaultServerSMTPPort = 25
)

// SMTPConfig holds the [server.smtp] sub-section: a plain SMTP relay (no auth)
// used to email admins when the server returns a server-fault response
// (internal_error, recovered panic, or resource_unreadable). Every such fault is
// reported, except that resource_unreadable alerts at most once per package per
// hour. Alerts are DISABLED unless Host is set and To is non-empty.
type SMTPConfig struct {
	Host string   // SMTP relay host; empty disables admin alerts
	Port int      // SMTP relay port (default 25)
	From string   // From / envelope-sender address for alert mails
	To   []string // admin recipient addresses
}

// ServerConfig holds the configuration for the HTTP server (the [server] section).
type ServerConfig struct {
	ListenAddress             string      // Address the server listens on (host:port). No setting is overridable by a flag (-config names the file, -help prints usage), so this is the sole source.
	TrustedProxies            []string    // CIDRs allowed to set X-Real-IP; empty trusts no proxy header
	AllowedClients            []string    // CIDRs allowed to reach the analyze endpoint; empty disables the allow-list
	AllowedOrigins            []string    // CORS allow-list of origin URLs
	PerIPRequestsPerHour      int         // Per-IP hourly request budget
	GlobalRequestsPerHour     int         // Global hourly request budget
	AnalysisBusyWaitSeconds   int         // Seconds a busy request waits for the analysis gate before 503 (must be >= 1; default 2)
	MaxTrackedRateKeys        int         // Clients counted separately per hour; further clients share one counter
	ContactMessage            string      // Contact suffix shown in error envelopes
	LogClientIP               bool        // Whether to log the client IP
	RequestTimeoutSeconds     int         // Hard upper bound for a whole analysis request (CKAN call + checks), in seconds
	CKANRequestTimeoutSeconds int         // Upper bound for the single CKAN package_show call, in seconds (must be <= RequestTimeoutSeconds)
	ResultCacheDir            string      // Directory for the per-package result cache; empty disables caching
	ResultCacheMaxEntries     int         // Max cached packages before oldest-entry eviction (default 500)
	ResultCacheMaxAgeHours    int         // TTL for cache entries in hours; 0 (the default) disables the TTL
	SMTP                      *SMTPConfig // Optional [server.smtp] admin-alert relay (nil-safe; disabled unless Host+To set)
}

type Config struct {
	General   *GeneralConfig
	Server    *ServerConfig
	Rules     []RuleSpec // [[rule]] sections, in config order
	Operation map[string]*OperationConfig
	CKAN      *CKANConfig // nil without a [collector.CkanCollector] section
	Local     LocalConfig
}

// ParseConfigNew parses the TOML file into a ConfigNew structure
func ParseConfig(filename string) (*Config, error) {
	var raw map[string]interface{}
	if _, err := toml.DecodeFile(filename, &raw); err != nil {
		return nil, err
	}

	// Unknown top-level tables are refused outright: TOML accepts any table
	// name, so a typo like [[rules]] would silently discard every declared rule
	// and the load would proceed on defaults.
	var unknownTop []string
	for key := range raw {
		switch key {
		case "general", "server", "rule", "collector", "operation":
		default:
			unknownTop = append(unknownTop, key)
		}
	}
	if len(unknownTop) > 0 {
		sort.Strings(unknownTop) // map order is random; the reported keys must not be
		noun := "key"
		if len(unknownTop) > 1 {
			noun = "keys"
		}
		return nil, fmt.Errorf("unknown top-level config %s: %s", noun, strings.Join(unknownTop, ", "))
	}
	if err := checkKnownKeys(raw); err != nil {
		return nil, err
	}

	c := &Config{
		General: &GeneralConfig{
			MaxArchiveFileSize:               DefaultMaxArchiveFileSize,
			MaxTotalArchiveMemory:            DefaultMaxTotalArchiveMemory,
			MaxArchiveMemberCount:            DefaultMaxArchiveMemberCount,
			MaxPDFPages:                      DefaultMaxPDFPages,
			MaxPDFFileSize:                   DefaultMaxPDFFileSize,
			MaxContentScanFileSize:           DefaultMaxContentScanFileSize,
			MaxCores:                         DefaultMaxCores,
			SummaryIntroText:                 DefaultSummaryIntroText,
			SummaryMaxIssuesBeforeTruncation: DefaultSummaryMaxIssuesBeforeTruncation,
			SummaryMinGroupSizeForTruncation: DefaultSummaryMinGroupSizeForTruncation,
		},
		Server: &ServerConfig{
			ListenAddress:             DefaultServerListenAddress,
			TrustedProxies:            nil,
			AllowedClients:            nil,
			AllowedOrigins:            nil,
			PerIPRequestsPerHour:      DefaultServerPerIPRequestsPerHour,
			GlobalRequestsPerHour:     DefaultServerGlobalRequestsPerHour,
			AnalysisBusyWaitSeconds:   DefaultServerAnalysisBusyWaitSeconds,
			MaxTrackedRateKeys:        DefaultServerMaxTrackedRateKeys,
			ContactMessage:            DefaultServerContactMessage,
			LogClientIP:               DefaultServerLogClientIP,
			RequestTimeoutSeconds:     DefaultServerRequestTimeoutSeconds,
			CKANRequestTimeoutSeconds: DefaultServerCKANRequestTimeoutSeconds,
			ResultCacheDir:            "",
			ResultCacheMaxEntries:     DefaultServerResultCacheMaxEntries,
			ResultCacheMaxAgeHours:    DefaultServerResultCacheMaxAgeHours,
			SMTP: &SMTPConfig{
				Port: DefaultServerSMTPPort,
			},
		},
		Operation: map[string]*OperationConfig{},
	}

	// Every key outside [[rule]] is read through a typed getter that overrides
	// the default only when the key is PRESENT. A present key of the wrong type,
	// or a negative size or count, is a load error naming the section and key
	// rather than a silently kept default. A missing key leaves the
	// struct-literal default untouched. All faults are joined, so a config
	// author is told every one of them in one load.
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}

	if generalData, err := section(raw, "general", "[general]"); err != nil {
		add(err)
	} else if generalData != nil {
		const s = "[general]"
		add(tomlSize(s, generalData, "maxArchiveFileSize", &c.General.MaxArchiveFileSize))
		add(tomlSize(s, generalData, "maxTotalArchiveMemory", &c.General.MaxTotalArchiveMemory))
		add(tomlSize(s, generalData, "maxContentScanFileSize", &c.General.MaxContentScanFileSize))
		add(tomlCount(s, generalData, "maxArchiveMemberCount", &c.General.MaxArchiveMemberCount))
		add(tomlCount(s, generalData, "maxPDFPages", &c.General.MaxPDFPages))
		add(tomlSize(s, generalData, "maxPDFFileSize", &c.General.MaxPDFFileSize))
		add(tomlCount(s, generalData, "maxCores", &c.General.MaxCores))
		add(tomlString(s, generalData, "summaryIntroText", &c.General.SummaryIntroText))
		add(tomlCount(s, generalData, "summaryMaxIssuesBeforeTruncation", &c.General.SummaryMaxIssuesBeforeTruncation))
		add(tomlCount(s, generalData, "summaryMinGroupSizeForTruncation", &c.General.SummaryMinGroupSizeForTruncation))
	}

	// [server] ranges are checked by the server itself (package server), which the
	// CLI does not run; only the types are checked here.
	if serverData, err := section(raw, "server", "[server]"); err != nil {
		add(err)
	} else if serverData != nil {
		const s = "[server]"
		add(tomlString(s, serverData, "listenAddress", &c.Server.ListenAddress))
		add(tomlStringSlice(s, serverData, "trustedProxies", &c.Server.TrustedProxies))
		add(tomlStringSlice(s, serverData, "allowedClients", &c.Server.AllowedClients))
		add(tomlStringSlice(s, serverData, "allowedOrigins", &c.Server.AllowedOrigins))
		add(tomlInt(s, serverData, "perIPRequestsPerHour", &c.Server.PerIPRequestsPerHour))
		add(tomlInt(s, serverData, "globalRequestsPerHour", &c.Server.GlobalRequestsPerHour))
		add(tomlInt(s, serverData, "analysisBusyWaitSeconds", &c.Server.AnalysisBusyWaitSeconds))
		add(tomlInt(s, serverData, "maxTrackedRateKeys", &c.Server.MaxTrackedRateKeys))
		add(tomlString(s, serverData, "contactMessage", &c.Server.ContactMessage))
		add(tomlBool(s, serverData, "logClientIP", &c.Server.LogClientIP))
		add(tomlInt(s, serverData, "requestTimeoutSeconds", &c.Server.RequestTimeoutSeconds))
		add(tomlInt(s, serverData, "ckanRequestTimeoutSeconds", &c.Server.CKANRequestTimeoutSeconds))
		add(tomlString(s, serverData, "resultCacheDir", &c.Server.ResultCacheDir))
		add(tomlInt(s, serverData, "resultCacheMaxEntries", &c.Server.ResultCacheMaxEntries))
		add(tomlInt(s, serverData, "resultCacheMaxAgeHours", &c.Server.ResultCacheMaxAgeHours))
		// [server.smtp] sub-section: plain relay for admin alerts on server faults.
		if smtpData, err := section(serverData, "smtp", "[server.smtp]"); err != nil {
			add(err)
		} else if smtpData != nil {
			const s = "[server.smtp]"
			add(tomlString(s, smtpData, "host", &c.Server.SMTP.Host))
			add(tomlInt(s, smtpData, "port", &c.Server.SMTP.Port))
			add(tomlString(s, smtpData, "from", &c.Server.SMTP.From))
			add(tomlStringSlice(s, smtpData, "to", &c.Server.SMTP.To))
		}
	}

	// [[rule]] sections: the primary check-configuration surface. Decoding is
	// fail-fast throughout - a wrong-typed or unknown key is a load error, never
	// a silently inert setting. Faulty rules are aggregated, so a config author
	// is told all of them at once rather than one per load.
	if rulesRaw, present := raw["rule"]; present {
		ruleTables, ok := rulesRaw.([]map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("[[rule]] must be an array of tables, got %T", rulesRaw)
		}
		c.Rules = make([]RuleSpec, 0, len(ruleTables))
		for i, table := range ruleTables {
			spec, err := parseRuleSpec(i, table)
			if err != nil {
				add(err)
				continue
			}
			c.Rules = append(c.Rules, spec)
		}
	}

	// checkKnownKeys has refused unknown collectors and attrs. The attrs are
	// read in key order, so joined faults are reported in that order.
	if collectorData, err := section(raw, "collector", "[collector]"); err != nil {
		add(err)
	} else if collectorData != nil {
		for _, name := range sortedKeys(collectorData) {
			s := fmt.Sprintf("[collector.%s]", name)
			sectionMap, err := section(collectorData, name, s)
			if err != nil {
				add(err)
				continue
			}
			attrs, err := section(sectionMap, "attrs", s+" attrs")
			add(err)
			label := s + " attrs:"
			switch name {
			case "CkanCollector":
				cc := &CKANConfig{}
				add(tomlString(label, attrs, "ckan_storage_path", &cc.StoragePath))
				add(tomlString(label, attrs, "token", &cc.Token))
				add(tomlString(label, attrs, "url", &cc.URL))
				add(tomlBool(label, attrs, "verify", &cc.Verify))
				for _, k := range collectorAttrs[name] {
					if _, ok := attrs[k]; !ok {
						cc.missing = append(cc.missing, k)
					}
				}
				c.CKAN = cc
			case "LocalCollector":
				// includeFolders is the legacy switch for unlimited recursion; an
				// explicit maxFolderDepth wins over it.
				var include bool
				add(tomlBool(label, attrs, "includeFolders", &include))
				add(tomlSize(label, attrs, "maxFileCount", &c.Local.MaxFileCount))
				var depth int64
				if include {
					depth = -1
				}
				add(tomlSize(label, attrs, "maxFolderDepth", &depth))
				c.Local.MaxFolderDepth = int(depth)
			}
		}
	}

	if operationData, err := section(raw, "operation", "[operation]"); err != nil {
		add(err)
	} else if operationData != nil {
		for _, name := range sortedKeys(operationData) {
			s := fmt.Sprintf("[operation.%s]", name)
			sectionMap, err := section(operationData, name, s)
			if err != nil {
				add(err)
				continue
			}
			oc := &OperationConfig{}
			err = tomlString(s, sectionMap, "collector", &oc.Collector)
			_, present := sectionMap["collector"]
			_, known := collectorAttrs[oc.Collector]
			switch {
			case err != nil:
				add(err)
			case present && !known:
				add(fmt.Errorf("%s collector must be \"LocalCollector\" or \"CkanCollector\", got %q", s, oc.Collector))
			}
			c.Operation[name] = oc
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if err := secretsTimeoutWithinRequestBudget(c); err != nil {
		return nil, err
	}
	return c, nil
}

// The keys each section accepts. Any other key fails the load: TOML accepts
// every key, so a typo like maxCore = 1 would otherwise be silently inert.
// [[rule]] tables are checked by parseRuleSpec.
var (
	generalKeys = []string{
		"maxArchiveFileSize", "maxTotalArchiveMemory", "maxArchiveMemberCount",
		"maxPDFPages", "maxPDFFileSize", "maxContentScanFileSize", "maxCores",
		"summaryIntroText", "summaryMaxIssuesBeforeTruncation", "summaryMinGroupSizeForTruncation",
	}
	serverKeys = []string{
		"listenAddress", "trustedProxies", "allowedClients", "allowedOrigins",
		"perIPRequestsPerHour", "globalRequestsPerHour", "analysisBusyWaitSeconds",
		"maxTrackedRateKeys", "contactMessage", "logClientIP", "requestTimeoutSeconds",
		"ckanRequestTimeoutSeconds", "resultCacheDir", "resultCacheMaxEntries",
		"resultCacheMaxAgeHours", "smtp",
	}
	smtpKeys      = []string{"host", "port", "from", "to"}
	operationKeys = []string{"collector"}
	collectorKeys = []string{"attrs"}
	// collectorAttrs names the known collectors and the attrs each one reads.
	collectorAttrs = map[string][]string{
		"LocalCollector": {"includeFolders", "maxFolderDepth", "maxFileCount"},
		"CkanCollector":  {"url", "token", "verify", "ckan_storage_path"},
	}
)

// checkKnownKeys refuses every unknown key, operation and collector section
// outside [[rule]], all of them in one error. A section of the wrong shape (not
// a table) is left to the value parsing that follows.
func checkKnownKeys(raw map[string]interface{}) error {
	var errs []error
	unknown := func(section string, m map[string]interface{}, known []string) {
		for _, key := range sortedKeys(m) {
			if !slices.Contains(known, key) {
				errs = append(errs, fmt.Errorf("%s unknown key %q", section, key))
			}
		}
	}
	if general, ok := raw["general"].(map[string]interface{}); ok {
		unknown("[general]", general, generalKeys)
	}
	if server, ok := raw["server"].(map[string]interface{}); ok {
		unknown("[server]", server, serverKeys)
		if smtp, ok := server["smtp"].(map[string]interface{}); ok {
			unknown("[server.smtp]", smtp, smtpKeys)
		}
	}
	if operations, ok := raw["operation"].(map[string]interface{}); ok {
		for _, name := range sortedKeys(operations) {
			if name != "main" {
				errs = append(errs, fmt.Errorf("unknown section [operation.%s]: the only operation is [operation.main]", name))
				continue
			}
			if op, ok := operations[name].(map[string]interface{}); ok {
				unknown("[operation.main]", op, operationKeys)
			}
		}
	}
	if collectors, ok := raw["collector"].(map[string]interface{}); ok {
		for _, name := range sortedKeys(collectors) {
			attrs, known := collectorAttrs[name]
			if !known {
				errs = append(errs, fmt.Errorf("unknown section [collector.%s]: the collectors are CkanCollector and LocalCollector", name))
				continue
			}
			section, ok := collectors[name].(map[string]interface{})
			if !ok {
				continue
			}
			unknown(fmt.Sprintf("[collector.%s]", name), section, collectorKeys)
			if a, ok := section["attrs"].(map[string]interface{}); ok {
				unknown(fmt.Sprintf("[collector.%s] attrs:", name), a, attrs)
			}
		}
	}
	return errors.Join(errs...)
}

// sortedKeys returns the keys of m in sorted order: map order is random, the
// reported keys must not be.
func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// parseRuleSpec decodes one [[rule]] table. name and check are required; every
// key is typed fail-fast and an unknown key is a load error, so a typo like
// "includ" cannot silently disable a filter.
func parseRuleSpec(index int, table map[string]interface{}) (RuleSpec, error) {
	label := fmt.Sprintf("[[rule]] #%d", index+1)
	if name, ok := table["name"].(string); ok && name != "" {
		label = fmt.Sprintf("rule %q", name)
	}
	known := map[string]bool{
		"name": true, "check": true, "scope": true, "subject": true,
		"enabled": true, "ignoreCase": true, "include": true, "exclude": true,
		"message": true, "params": true,
	}
	keys := make([]string, 0, len(table))
	for key := range table {
		keys = append(keys, key)
	}
	sort.Strings(keys) // map order is random; the reported key must not be
	for _, key := range keys {
		if !known[key] {
			return RuleSpec{}, fmt.Errorf("%s: unknown key %q", label, key)
		}
	}

	str := func(key string, dst *string) error {
		v, ok := table[key]
		if !ok {
			return nil
		}
		sv, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s: %s must be a string, got %T", label, key, v)
		}
		*dst = sv
		return nil
	}
	boolean := func(key string, dst *bool) error {
		v, ok := table[key]
		if !ok {
			return nil
		}
		bv, ok := v.(bool)
		if !ok {
			return fmt.Errorf("%s: %s must be a boolean, got %T", label, key, v)
		}
		*dst = bv
		return nil
	}
	strs := func(key string, dst *[]string) error {
		v, ok := table[key]
		if !ok {
			return nil
		}
		list, err := stringSlice(v)
		if err != nil {
			return fmt.Errorf("%s: %s %v", label, key, err)
		}
		*dst = list
		return nil
	}

	spec := RuleSpec{Enabled: true}
	// Every decode step runs; their faults are joined, so a rule with several
	// wrong-typed keys reports all of them in one load.
	if err := errors.Join(
		str("name", &spec.Name), str("check", &spec.Check), str("subject", &spec.Subject),
		str("message", &spec.Message),
		boolean("enabled", &spec.Enabled), boolean("ignoreCase", &spec.IgnoreCase),
		strs("scope", &spec.Scope), strs("include", &spec.Include), strs("exclude", &spec.Exclude),
	); err != nil {
		return RuleSpec{}, err
	}
	if spec.Name == "" {
		return RuleSpec{}, fmt.Errorf("%s: name is required", label)
	}
	if strings.HasPrefix(spec.Name, DefaultRulePrefix) {
		return RuleSpec{}, fmt.Errorf("%s: the %q name prefix is reserved for synthesized default rules", label, DefaultRulePrefix)
	}
	if spec.Check == "" {
		return RuleSpec{}, fmt.Errorf("%s: check is required", label)
	}

	// [rule.params] declares ONE parameter set; the repeated [[rule.params]]
	// form declares N, which the check's runner batches. Values keep the shapes
	// the checks' Bind type-checks: string, bool, integer, list of strings.
	// Anything else fails the load here.
	if paramsRaw, present := table["params"]; present {
		var paramsTables []map[string]interface{}
		switch pv := paramsRaw.(type) {
		case map[string]interface{}:
			paramsTables = []map[string]interface{}{pv}
		case []map[string]interface{}:
			paramsTables = pv
		case []interface{}:
			// The inline form params = [{...}, {...}] - one line's spelling of
			// the repeated [[rule.params]] form - decodes as []interface{}.
			paramsTables = make([]map[string]interface{}, 0, len(pv))
			for _, item := range pv {
				m, ok := item.(map[string]interface{})
				if !ok {
					return RuleSpec{}, fmt.Errorf("%s: params must be a table or an array of tables, got a %T element", label, item)
				}
				paramsTables = append(paramsTables, m)
			}
		default:
			return RuleSpec{}, fmt.Errorf("%s: params must be a table or an array of tables, got %T", label, paramsRaw)
		}
		spec.Params = make([]map[string]interface{}, 0, len(paramsTables))
		for _, paramsTable := range paramsTables {
			set := make(map[string]interface{}, len(paramsTable))
			for key, v := range paramsTable {
				switch val := v.(type) {
				case string, bool, int64:
					set[key] = val
				case []interface{}:
					list, err := stringSlice(val)
					if err != nil {
						return RuleSpec{}, fmt.Errorf("%s: params.%s %v", label, key, err)
					}
					set[key] = list
				default:
					return RuleSpec{}, fmt.Errorf("%s: params.%s has unsupported type %T", label, key, v)
				}
			}
			spec.Params = append(spec.Params, set)
		}
	}
	return spec, nil
}

// stringSlice validates every element, so a typo like include = [1] fails fast
// instead of yielding a silently empty filter.
func stringSlice(v interface{}) ([]string, error) {
	av, ok := v.([]interface{})
	if !ok {
		return nil, fmt.Errorf("must be an array of strings, got %T", v)
	}
	result := make([]string, 0, len(av))
	for _, item := range av {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("must be an array of strings, got a %T element", item)
		}
		result = append(result, s)
	}
	return result, nil
}

// The tomlXxx helpers read one key of a decoded TOML table. Each OVERRIDES
// *dst only when the key is PRESENT and of the expected type; a missing key is
// a no-op (the default stands). A present key of another type returns an error
// naming the section label and the key, so a wrong-typed setting fails the
// load instead of silently keeping the default.

// section returns the table under key, nil when the key is missing, and an
// error when it holds something other than a table.
func section(m map[string]interface{}, key, label string) (map[string]interface{}, error) {
	v, ok := m[key]
	if !ok {
		return nil, nil
	}
	t, ok := v.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("%s must be a table, got %T", label, v)
	}
	return t, nil
}

// tomlString sets *dst when key holds a string.
func tomlString(label string, m map[string]interface{}, key string, dst *string) error {
	v, ok := m[key]
	if !ok {
		return nil
	}
	sv, ok := v.(string)
	if !ok {
		return fmt.Errorf("%s %s must be a string, got %T", label, key, v)
	}
	*dst = sv
	return nil
}

// tomlInt sets *dst when key holds a TOML integer.
func tomlInt(label string, m map[string]interface{}, key string, dst *int) error {
	v, ok := m[key]
	if !ok {
		return nil
	}
	iv, ok := v.(int64)
	if !ok {
		return fmt.Errorf("%s %s must be an integer, got %T", label, key, v)
	}
	*dst = int(iv)
	return nil
}

// tomlCount is tomlInt for counts, which must not be negative.
func tomlCount(label string, m map[string]interface{}, key string, dst *int) error {
	n := int64(*dst)
	if err := tomlSize(label, m, key, &n); err != nil {
		return err
	}
	*dst = int(n)
	return nil
}

// tomlSize sets *dst when key holds a non-negative TOML integer. Byte sizes
// keep their int64 width, which exceeds int range on 32-bit builds.
func tomlSize(label string, m map[string]interface{}, key string, dst *int64) error {
	v, ok := m[key]
	if !ok {
		return nil
	}
	iv, ok := v.(int64)
	if !ok {
		return fmt.Errorf("%s %s must be an integer, got %T", label, key, v)
	}
	if iv < 0 {
		return fmt.Errorf("%s %s must be >= 0, got %d", label, key, iv)
	}
	*dst = iv
	return nil
}

// tomlBool sets *dst when key holds a bool.
func tomlBool(label string, m map[string]interface{}, key string, dst *bool) error {
	v, ok := m[key]
	if !ok {
		return nil
	}
	bv, ok := v.(bool)
	if !ok {
		return fmt.Errorf("%s %s must be a boolean, got %T", label, key, v)
	}
	*dst = bv
	return nil
}

// tomlStringSlice sets *dst when key holds a TOML array of strings. Every
// element is validated, so a typo like trustedProxies = [1, 2] fails the load
// instead of yielding a silently empty or partial slice.
func tomlStringSlice(label string, m map[string]interface{}, key string, dst *[]string) error {
	v, ok := m[key]
	if !ok {
		return nil
	}
	list, err := stringSlice(v)
	if err != nil {
		return fmt.Errorf("%s %s %v", label, key, err)
	}
	*dst = list
	return nil
}

// LoadConfig loads the configuration from a TOML file. ParseConfig owns every
// check the load performs, so both entry points accept and reject exactly the
// same configs; this wrapper only names the file in the error.
func LoadConfig(file string) (*Config, error) {
	config, err := ParseConfig(file)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file '%s': %w", file, err)
	}
	return config, nil
}

// FindConfigFile returns ./pc.toml if it exists, otherwise "". (Tilde-prefixed
// home paths were listed here historically but never worked: os.Stat sees a
// literal "~", so only the working-directory file could ever match.)
func FindConfigFile() string {
	if _, err := os.Stat("./pc.toml"); err == nil {
		return "./pc.toml"
	}
	return ""
}
