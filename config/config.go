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

// DefaultRulePrefix marks the names of the default rules checks synthesizes for
// the checks a config names no rule for. parseRuleSpec refuses it on declared
// rules, so synthesis can never collide with an operator's rule name.
const DefaultRulePrefix = "default:"

// SecretsCheck is the secrets scan's check name; checks.FreeOfSecrets is it.
const SecretsCheck = "IsFreeOfSecrets"

// RuleSpec is the declarative form of one rule: a named instance of a check
// with its own parameters and its own file selector.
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
	Priority   string   // the level of the rule's findings (checks validates it); empty: the default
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
// run on; a nil section is a missing one.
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
const defaultSummaryIntroText = "We have analyzed your data package and found a few issues. Please address them and get back to us once you're done. Then, we can continue with the publication process. Feel free to get back to us, if something is unclear."

// Default truncation settings for summary
const (
	defaultSummaryMaxIssuesBeforeTruncation = 5 // Lines shown per group of like lines (same folder, same message) before "... and X more"
	defaultSummaryMinGroupSizeForTruncation = 3 // Minimum group size to trigger truncation
)

// defaultMaxCores is the CPU cores pc may use; every pool and the leak scanner
// size from it.
const defaultMaxCores = 4

// GeneralConfig is [general] as configured: a size or count key left out is 0
// here. The scan limits are read through Limits, which applies the defaults.
type GeneralConfig struct {
	MaxFileSize                      int64  // Largest file or archive member whose content is read (bytes)
	MaxUnpackedSize                  int64  // Most data unpacked from one archive (bytes)
	MaxMemory                        int64  // RAM pool for file content held at once, whole run (bytes)
	MaxArchiveMemberCount            int    // Max members per archive: content scan counts unpack candidates, name walk counts all entries (0 = default, not unlimited)
	MaxPDFPages                      int    // Page ceiling per PDF; over it nothing is extracted (0 = default, not unlimited)
	MaxPDFFileSize                   int64  // PDF admission gate in bytes; over it nothing is read (0 = default, not unlimited)
	MaxCores                         int    // CPU cores pc may use, whole process (0 = default, not unlimited)
	SummaryIntroText                 string // Introductory text shown at the top of the summary
	SummaryMaxIssuesBeforeTruncation int    // Lines shown per group of like lines (same folder, same message) before "... and X more"
	SummaryMinGroupSizeForTruncation int    // Minimum group size to trigger truncation

	MaxSizeZip, MaxSize7z, MaxSizeTar, MaxSizeTarGz int64 // Package totals per archive type (bytes)
}

// EffectiveMaxCores applies the documented default to non-positive values (same
// convention as Limits; 0 never means "every core").
func (g *GeneralConfig) EffectiveMaxCores() int {
	if g.MaxCores <= 0 {
		return defaultMaxCores
	}
	return g.MaxCores
}

// Default values for the [server] section.
const (
	defaultServerListenAddress             = "127.0.0.1:8080"
	defaultServerPerIPRequestsPerHour      = 6
	defaultServerGlobalRequestsPerHour     = 30
	defaultServerAnalysisBusyWaitSeconds   = 2
	defaultServerMaxTrackedRateKeys        = 10000
	DefaultServerContactMessage            = "If you can't resolve this yourself, please contact rdm@eawag.ch."
	defaultServerLogClientIP               = true
	defaultServerRequestTimeoutSeconds     = 300
	defaultServerCKANRequestTimeoutSeconds = 10
	defaultServerResultCacheMaxEntries     = 500
	defaultServerResultCacheMaxAgeHours    = 0 // no age limit: metadata_modified alone keys freshness
)

// Default values for the [server.smtp] sub-section.
const (
	DefaultServerSMTPPort = 25
)

// SMTPConfig holds the [server.smtp] sub-section: a plain SMTP relay (no auth)
// used to email admins when the server returns a server-fault response
// (internal_error, recovered panic, or resource_unreadable).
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

// parseConfig parses the TOML file into a Config
func parseConfig(filename string) (*Config, error) {
	var raw map[string]interface{}
	if _, err := toml.DecodeFile(filename, &raw); err != nil {
		return nil, err
	}
	if err := checkTopLevelKeys(raw); err != nil {
		return nil, err
	}
	if err := checkKnownKeys(raw); err != nil {
		return nil, err
	}

	c := defaultConfig()
	// Every key outside [[rule]] is read through a typed getter that overrides
	// the default only when the key is PRESENT.
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	parseGeneral(raw, c, add)
	parseServer(raw, c, add)
	parseRules(raw, c, add)
	add(c.General.Limits().validateMemory(secretsEnabled(c.Rules)))
	parseCollectors(raw, c, add)
	parseOperations(raw, c, add)
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if err := secretsTimeoutWithinRequestBudget(c); err != nil {
		return nil, err
	}
	return c, nil
}

// checkTopLevelKeys refuses unknown top-level tables: TOML accepts any table
// name, so a typo like [[rules]] would drop every rule and run on defaults.
func checkTopLevelKeys(raw map[string]interface{}) error {
	var unknownTop []string
	for key := range raw {
		switch key {
		case "general", "server", "rule", "collector", "operation":
		default:
			unknownTop = append(unknownTop, key)
		}
	}
	if len(unknownTop) == 0 {
		return nil
	}
	sort.Strings(unknownTop) // map order is random; the reported keys must not be
	noun := "key"
	if len(unknownTop) > 1 {
		noun = "keys"
	}
	return fmt.Errorf("unknown top-level config %s: %s", noun, strings.Join(unknownTop, ", "))
}

func defaultConfig() *Config {
	return &Config{
		General: &GeneralConfig{
			MaxCores:                         defaultMaxCores,
			SummaryIntroText:                 defaultSummaryIntroText,
			SummaryMaxIssuesBeforeTruncation: defaultSummaryMaxIssuesBeforeTruncation,
			SummaryMinGroupSizeForTruncation: defaultSummaryMinGroupSizeForTruncation,
		},
		Server: &ServerConfig{
			ListenAddress:             defaultServerListenAddress,
			TrustedProxies:            nil,
			AllowedClients:            nil,
			AllowedOrigins:            nil,
			PerIPRequestsPerHour:      defaultServerPerIPRequestsPerHour,
			GlobalRequestsPerHour:     defaultServerGlobalRequestsPerHour,
			AnalysisBusyWaitSeconds:   defaultServerAnalysisBusyWaitSeconds,
			MaxTrackedRateKeys:        defaultServerMaxTrackedRateKeys,
			ContactMessage:            DefaultServerContactMessage,
			LogClientIP:               defaultServerLogClientIP,
			RequestTimeoutSeconds:     defaultServerRequestTimeoutSeconds,
			CKANRequestTimeoutSeconds: defaultServerCKANRequestTimeoutSeconds,
			ResultCacheDir:            "",
			ResultCacheMaxEntries:     defaultServerResultCacheMaxEntries,
			ResultCacheMaxAgeHours:    defaultServerResultCacheMaxAgeHours,
			SMTP: &SMTPConfig{
				Port: DefaultServerSMTPPort,
			},
		},
		Operation: map[string]*OperationConfig{},
	}
}

func parseGeneral(raw map[string]interface{}, c *Config, add func(error)) {
	generalData, err := section(raw, "general", "[general]")
	if err != nil || generalData == nil {
		add(err)
		return
	}
	const s = "[general]"
	add(tomlSize(s, generalData, "maxFileSize", &c.General.MaxFileSize))
	add(tomlSize(s, generalData, "maxUnpackedSize", &c.General.MaxUnpackedSize))
	add(tomlSize(s, generalData, "maxMemory", &c.General.MaxMemory))
	add(tomlCount(generalData, "maxArchiveMemberCount", &c.General.MaxArchiveMemberCount))
	add(tomlCount(generalData, "maxPDFPages", &c.General.MaxPDFPages))
	add(tomlSize(s, generalData, "maxPDFFileSize", &c.General.MaxPDFFileSize))
	add(tomlCount(generalData, "maxCores", &c.General.MaxCores))
	add(tomlSize(s, generalData, "maxSizeZip", &c.General.MaxSizeZip))
	add(tomlSize(s, generalData, "maxSize7z", &c.General.MaxSize7z))
	add(tomlSize(s, generalData, "maxSizeTar", &c.General.MaxSizeTar))
	add(tomlSize(s, generalData, "maxSizeTarGz", &c.General.MaxSizeTarGz))
	add(tomlString(s, generalData, "summaryIntroText", &c.General.SummaryIntroText))
	add(tomlCount(generalData, "summaryMaxIssuesBeforeTruncation", &c.General.SummaryMaxIssuesBeforeTruncation))
	add(tomlCount(generalData, "summaryMinGroupSizeForTruncation", &c.General.SummaryMinGroupSizeForTruncation))
}

// parseServer checks only the types: the [server] ranges are checked by the
// server itself (package server), which the CLI does not run.
func parseServer(raw map[string]interface{}, c *Config, add func(error)) {
	serverData, err := section(raw, "server", "[server]")
	if err != nil || serverData == nil {
		add(err)
		return
	}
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

// parseRules reads the [[rule]] sections, the primary check-configuration
// surface; a [[rule]] that is not an array of tables adds an error and no rules.
func parseRules(raw map[string]interface{}, c *Config, add func(error)) {
	rulesRaw, present := raw["rule"]
	if !present {
		return
	}
	ruleTables, ok := rulesRaw.([]map[string]interface{})
	if !ok {
		add(fmt.Errorf("[[rule]] must be an array of tables, got %T", rulesRaw))
		return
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

// parseCollectors reads collectors in key order: joined errors keep a stable order.
func parseCollectors(raw map[string]interface{}, c *Config, add func(error)) {
	collectorData, err := section(raw, "collector", "[collector]")
	if err != nil || collectorData == nil {
		add(err)
		return
	}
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

func parseOperations(raw map[string]interface{}, c *Config, add func(error)) {
	operationData, err := section(raw, "operation", "[operation]")
	if err != nil || operationData == nil {
		add(err)
		return
	}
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

// The keys each section accepts. Any other key fails the load: TOML accepts
// every key, so a typo like maxCore = 1 would otherwise be silently inert.
var (
	generalKeys = []string{
		"maxFileSize", "maxUnpackedSize", "maxMemory", "maxArchiveMemberCount",
		"maxPDFPages", "maxPDFFileSize", "maxCores", "maxSizeZip", "maxSize7z", "maxSizeTar", "maxSizeTarGz",
		"summaryIntroText", "summaryMaxIssuesBeforeTruncation", "summaryMinGroupSizeForTruncation",
	}
	serverKeys = []string{
		"listenAddress", "trustedProxies", "allowedClients", "allowedOrigins",
		"perIPRequestsPerHour", "globalRequestsPerHour", "analysisBusyWaitSeconds",
		"maxTrackedRateKeys", "contactMessage", "logClientIP", "requestTimeoutSeconds",
		"ckanRequestTimeoutSeconds", "resultCacheDir", "resultCacheMaxEntries",
		"resultCacheMaxAgeHours", "smtp",
	}
	// retiredGeneralKeys names the [general] keys pc no longer reads and what
	// replaced each: an old config is told where its value went, not only
	// that the key is unknown.
	retiredGeneralKeys = map[string]string{
		"maxTotalArchiveMemory":  "maxUnpackedSize (most data unpacked from one archive); memory is bounded by maxMemory",
		"maxContentScanFileSize": "maxFileSize (largest file whose content is read, at top level and in archives)",
		"maxArchiveFileSize":     "maxFileSize (largest file whose content is read, at top level and in archives); memory is bounded by maxMemory",
	}
	smtpKeys       = []string{"host", "port", "from", "to"}
	operationKeys  = []string{"collector"}
	collectorKeys  = []string{"attrs"}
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
			if by, ok := retiredGeneralKeys[key]; ok && section == "[general]" {
				errs = append(errs, fmt.Errorf("%s %s was replaced by %s", section, key, by))
			} else if !slices.Contains(known, key) {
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
		"message": true, "priority": true, "params": true,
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

	spec := RuleSpec{Enabled: true}
	// Every decode step runs; their faults are joined, so a rule with several
	// wrong-typed keys reports all of them in one load.
	l := label + ":"
	if err := errors.Join(
		tomlString(l, table, "name", &spec.Name), tomlString(l, table, "check", &spec.Check),
		tomlString(l, table, "subject", &spec.Subject), tomlString(l, table, "message", &spec.Message),
		tomlString(l, table, "priority", &spec.Priority),
		tomlBool(l, table, "enabled", &spec.Enabled), tomlBool(l, table, "ignoreCase", &spec.IgnoreCase),
		tomlStringSlice(l, table, "scope", &spec.Scope), tomlStringSlice(l, table, "include", &spec.Include),
		tomlStringSlice(l, table, "exclude", &spec.Exclude),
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
	// An empty Priority means "not set"; a written priority = "" must not
	// pass for that.
	if _, set := table["priority"]; set && spec.Priority == "" {
		return RuleSpec{}, fmt.Errorf("%s: priority must not be empty", label)
	}

	// [rule.params] declares one parameter set; the repeated [[rule.params]]
	// form declares N, which the check's runner batches.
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

// The tomlXxx helpers read one key of a decoded TOML table.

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

// tomlCount is tomlInt for [general] counts, which must not be negative.
func tomlCount(m map[string]interface{}, key string, dst *int) error {
	n := int64(*dst)
	if err := tomlSize("[general]", m, key, &n); err != nil {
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

// LoadConfig loads the configuration from a TOML file. parseConfig owns every
// check the load performs; this wrapper only names the file in the error.
func LoadConfig(file string) (*Config, error) {
	config, err := parseConfig(file)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file '%s': %w", file, err)
	}
	return config, nil
}

// FindConfigFile returns ./pc.toml if it exists, otherwise "".
func FindConfigFile() string {
	if _, err := os.Stat("./pc.toml"); err == nil {
		return "./pc.toml"
	}
	return ""
}

// DefaultSecretsTimeoutSeconds is the default IsFreeOfSecrets timeoutSeconds;
// the leak check reads it from here (config cannot import checks), so there is
// exactly one copy.
const DefaultSecretsTimeoutSeconds = 120

// secretsTimeoutWithinRequestBudget rejects a secrets timeout longer than the
// server's request timeout.
func secretsTimeoutWithinRequestBudget(c *Config) error {
	if c.Server == nil || c.Server.RequestTimeoutSeconds <= 0 {
		return nil
	}
	budget := int64(c.Server.RequestTimeoutSeconds)
	exceeds := func(timeout int64) error {
		if timeout > budget {
			return fmt.Errorf("IsFreeOfSecrets timeoutSeconds (%d) must not exceed [server] requestTimeoutSeconds (%d)", timeout, budget)
		}
		return nil
	}
	for _, rule := range c.Rules {
		if rule.Check != SecretsCheck {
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
		// A rule declaring no timeout runs the default, which must fit too.
		if !declared {
			if err := exceeds(int64(DefaultSecretsTimeoutSeconds)); err != nil {
				return err
			}
		}
	}
	return nil
}
