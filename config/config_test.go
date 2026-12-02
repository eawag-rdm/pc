package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// createTempConfigFile writes content as a config file in a test-owned
// directory and returns its path.
func createTempConfigFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigFile(t *testing.T) {
	// Read the config file in testdata
	cfg, err := parseConfig("../testdata/test_config.toml")
	if err != nil {
		t.Fatal(err)
	}
	// Check if the config file is loaded correctly: the checks are configured
	// as [[rule]] sections since the rules migration.
	assert.Equal(t, 5, len(cfg.Rules))
	assert.Equal(t, &CKANConfig{URL: "https://example.com", Verify: true, StoragePath: "/nfsmount/ckan/default"}, cfg.CKAN)
	assert.Equal(t, LocalConfig{MaxFolderDepth: -1}, cfg.Local)

	rule := func(name string) RuleSpec {
		for _, r := range cfg.Rules {
			if r.Name == name {
				return r
			}
		}
		t.Fatalf("no rule %q", name)
		return RuleSpec{}
	}

	// The secret-scan rule is disabled and carries its knobs as ONE typed
	// parameter set.
	secrets := rule("secret-scan")
	assert.Equal(t, "IsFreeOfSecrets", secrets.Check)
	assert.False(t, secrets.Enabled)
	assert.Equal(t, 1, len(secrets.Params))
	assert.Equal(t, "betterleaks", secrets.Params[0]["binary"])
	assert.Equal(t, int64(120), secrets.Params[0]["timeoutSeconds"])

	// The keyword rule carries its three [[rule.params]] groups on one rule.
	keywords := rule("sensitive-content")
	assert.Equal(t, "IsFreeOfKeywords", keywords.Check)
	assert.Equal(t, []string{"b"}, keywords.Include)
	assert.Equal(t, 3, len(keywords.Params))
	paths, ok := keywords.Params[2]["keywords"].([]string)
	assert.True(t, ok)
	assert.Equal(t, 1, len(paths))
	assert.Contains(t, paths, "/Users/")
}

func TestParseConfig(t *testing.T) {
	// Create a temporary TOML file for testing
	tomlContent := `
	[operation.main]
	collector = "CkanCollector"

	[collector.CkanCollector]
	attrs = { "url" = "https://ckan.example.org", "token" = "" }
	`
	config, err := parseConfig(createTempConfigFile(t, tomlContent))
	if err != nil {
		t.Fatal(err)
	}

	// Validate the parsed data
	// The attrs the file left out are named, for Validate to refuse.
	assert.Equal(t, &CKANConfig{URL: "https://ckan.example.org", missing: []string{"verify", "ckan_storage_path"}}, config.CKAN)

	operationConfig, ok := config.Operation["main"]
	assert.True(t, ok)
	assert.Equal(t, "CkanCollector", operationConfig.Collector)

}

func TestParseSummaryIntroText(t *testing.T) {
	t.Run("CustomIntroText", func(t *testing.T) {
		tomlContent := `
		[general]
		summaryIntroText = "Custom intro text for testing."
		`
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.Equal(t, "Custom intro text for testing.", config.General.SummaryIntroText)
	})

	t.Run("EmptyIntroText", func(t *testing.T) {
		tomlContent := `
		[general]
		summaryIntroText = ""
		`
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.Equal(t, "", config.General.SummaryIntroText)
	})

	t.Run("DefaultIntroText", func(t *testing.T) {
		tomlContent := `
		[general]
		maxFileSize = 1000
		`
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.Equal(t, defaultSummaryIntroText, config.General.SummaryIntroText)
	})

	t.Run("NoGeneralSection", func(t *testing.T) {
		tomlContent := ""
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.Equal(t, defaultSummaryIntroText, config.General.SummaryIntroText)
	})
}

func TestParseSummaryTruncationSettings(t *testing.T) {
	t.Run("CustomValues", func(t *testing.T) {
		tomlContent := `
		[general]
		summaryMaxIssuesBeforeTruncation = 10
		summaryMinGroupSizeForTruncation = 5
		`
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.Equal(t, 10, config.General.SummaryMaxIssuesBeforeTruncation)
		assert.Equal(t, 5, config.General.SummaryMinGroupSizeForTruncation)
	})

	t.Run("DefaultValues", func(t *testing.T) {
		tomlContent := `
		[general]
		maxFileSize = 1000
		`
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.Equal(t, defaultSummaryMaxIssuesBeforeTruncation, config.General.SummaryMaxIssuesBeforeTruncation)
		assert.Equal(t, defaultSummaryMinGroupSizeForTruncation, config.General.SummaryMinGroupSizeForTruncation)
	})

	t.Run("NoGeneralSection", func(t *testing.T) {
		tomlContent := ""
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.Equal(t, defaultSummaryMaxIssuesBeforeTruncation, config.General.SummaryMaxIssuesBeforeTruncation)
		assert.Equal(t, defaultSummaryMinGroupSizeForTruncation, config.General.SummaryMinGroupSizeForTruncation)
	})
}

func TestParseServerConfig(t *testing.T) {
	t.Run("DefaultsWhenAbsent", func(t *testing.T) {
		tomlContent := ""
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.NotNil(t, config.Server)
		assert.Nil(t, config.Server.TrustedProxies)
		assert.Nil(t, config.Server.AllowedClients)
		assert.Nil(t, config.Server.AllowedOrigins)
		assert.Equal(t, defaultServerPerIPRequestsPerHour, config.Server.PerIPRequestsPerHour)
		assert.Equal(t, defaultServerGlobalRequestsPerHour, config.Server.GlobalRequestsPerHour)
		assert.Equal(t, defaultServerAnalysisBusyWaitSeconds, config.Server.AnalysisBusyWaitSeconds)
		assert.Equal(t, defaultServerMaxTrackedRateKeys, config.Server.MaxTrackedRateKeys)
		assert.Equal(t, DefaultServerContactMessage, config.Server.ContactMessage)
		assert.Equal(t, defaultServerLogClientIP, config.Server.LogClientIP)
		assert.Equal(t, defaultServerRequestTimeoutSeconds, config.Server.RequestTimeoutSeconds)
	})

	t.Run("OverriddenWhenPresent", func(t *testing.T) {
		tomlContent := `
		[server]
		trustedProxies     = ["10.0.0.0/8", "192.168.0.0/16"]
		allowedClients     = ["192.0.2.0/24", "2001:db8::/32"]
		allowedOrigins     = ["https://a.example.org", "https://b.example.org"]
		perIPRequestsPerHour  = 7
		globalRequestsPerHour = 42
		analysisBusyWaitSeconds = 9
		maxTrackedRateKeys    = 500
		contactMessage        = "Contact ops."
		logClientIP           = false
		requestTimeoutSeconds = 120
		`
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.Equal(t, []string{"10.0.0.0/8", "192.168.0.0/16"}, config.Server.TrustedProxies)
		assert.Equal(t, []string{"192.0.2.0/24", "2001:db8::/32"}, config.Server.AllowedClients)
		assert.Equal(t, []string{"https://a.example.org", "https://b.example.org"}, config.Server.AllowedOrigins)
		assert.Equal(t, 7, config.Server.PerIPRequestsPerHour)
		assert.Equal(t, 42, config.Server.GlobalRequestsPerHour)
		assert.Equal(t, 9, config.Server.AnalysisBusyWaitSeconds)
		assert.Equal(t, 500, config.Server.MaxTrackedRateKeys)
		assert.Equal(t, "Contact ops.", config.Server.ContactMessage)
		assert.False(t, config.Server.LogClientIP)
		assert.Equal(t, 120, config.Server.RequestTimeoutSeconds)
	})

	t.Run("SMTPDefaultsWhenAbsent", func(t *testing.T) {
		tomlContent := ""
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		// SMTP defaults: port 25, no host/from/to (alerts disabled).
		assert.NotNil(t, config.Server.SMTP)
		assert.Equal(t, "", config.Server.SMTP.Host)
		assert.Equal(t, DefaultServerSMTPPort, config.Server.SMTP.Port)
		assert.Equal(t, "", config.Server.SMTP.From)
		assert.Nil(t, config.Server.SMTP.To)
	})

	t.Run("SMTPOverriddenWhenPresent", func(t *testing.T) {
		tomlContent := `
		[server.smtp]
		host = "smtp.example.org"
		port = 587
		from = "alerts@example.org"
		to   = ["admin1@example.org", "admin2@example.org"]
		`
		configFile := createTempConfigFile(t, tomlContent)

		config, err := parseConfig(configFile)
		assert.NoError(t, err)
		assert.Equal(t, "smtp.example.org", config.Server.SMTP.Host)
		assert.Equal(t, 587, config.Server.SMTP.Port)
		assert.Equal(t, "alerts@example.org", config.Server.SMTP.From)
		assert.Equal(t, []string{"admin1@example.org", "admin2@example.org"}, config.Server.SMTP.To)
	})
}

func TestParseCollectorAttrTypes(t *testing.T) {
	// includeFolders = true means unlimited depth unless maxFolderDepth says
	// otherwise; a missing section is the zero value (top level, no cap).
	for name, tc := range map[string]struct {
		toml string
		want LocalConfig
	}{
		"explicit depth wins over includeFolders": {"[collector.LocalCollector]\nattrs = {maxFolderDepth = 3, maxFileCount = 500, includeFolders = true}\n", LocalConfig{MaxFolderDepth: 3, MaxFileCount: 500}},
		"explicit depth 0 wins too":               {"[collector.LocalCollector]\nattrs = {maxFolderDepth = 0, includeFolders = true}\n", LocalConfig{}},
		"includeFolders alone is unlimited":       {"[collector.LocalCollector]\nattrs = {includeFolders = true}\n", LocalConfig{MaxFolderDepth: -1}},
		"includeFolders false":                    {"[collector.LocalCollector]\nattrs = {includeFolders = false}\n", LocalConfig{}},
		"no section":                              {"", LocalConfig{}},
	} {
		t.Run(name, func(t *testing.T) {
			configFile := createTempConfigFile(t, tc.toml)
			config, err := parseConfig(configFile)
			assert.NoError(t, err)
			assert.Equal(t, tc.want, config.Local)
		})
	}

	t.Run("UnsupportedTypeFailsFast", func(t *testing.T) {
		configFile := createTempConfigFile(t, `
		[collector.LocalCollector]
		attrs = {maxFolderDepth = 1.5}
		`)
		_, err := parseConfig(configFile)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "maxFolderDepth")
	})
}

// TestParseGeneralLimitKeys pins the [general] count and size keys alike: a
// configured value is kept, a missing one or 0 takes the default, and a
// negative or wrongly typed value fails the load naming the key.
func TestParseGeneralLimitKeys(t *testing.T) {
	for _, tc := range []struct {
		key   string
		value int64
		def   int64
		get   func(*GeneralConfig) int64
	}{
		{"maxFileSize", 99, defaultMaxFileSize,
			func(g *GeneralConfig) int64 { return g.Limits().MaxFileSize }},
		{"maxUnpackedSize", 3 << 30, defaultMaxUnpackedSize,
			func(g *GeneralConfig) int64 { return g.Limits().MaxUnpackedSize }},
		{"maxMemory", 128 << 20, defaultMaxMemory,
			func(g *GeneralConfig) int64 { return g.Limits().MaxMemory }},
		{"maxArchiveMemberCount", 250, defaultMaxArchiveMemberCount,
			func(g *GeneralConfig) int64 { return int64(g.Limits().MaxArchiveMemberCount) }},
		{"maxPDFPages", 42, defaultMaxPDFPages,
			func(g *GeneralConfig) int64 { return int64(g.Limits().MaxPDFPages) }},
		{"maxPDFFileSize", 1234567, defaultMaxPDFFileSize,
			func(g *GeneralConfig) int64 { return g.Limits().MaxPDFFileSize }},
		{"maxCores", 2, defaultMaxCores,
			func(g *GeneralConfig) int64 { return int64(g.EffectiveMaxCores()) }},
		{"maxSizeZip", 7, defaultMaxSizeZip, func(g *GeneralConfig) int64 { return g.Limits().MaxSizeZip }},
		{"maxSize7z", 7, defaultMaxSize7z, func(g *GeneralConfig) int64 { return g.Limits().MaxSize7z }},
		{"maxSizeTar", 7, defaultMaxSizeTar, func(g *GeneralConfig) int64 { return g.Limits().MaxSizeTar }},
		{"maxSizeTarGz", 7, defaultMaxSizeTarGz, func(g *GeneralConfig) int64 { return g.Limits().MaxSizeTarGz }},
	} {
		t.Run(tc.key, func(t *testing.T) {
			load := func(line string) (*Config, error) {
				return parseConfig(createTempConfigFile(t, "[general]\n"+line+"\n"))
			}
			for line, want := range map[string]int64{
				fmt.Sprintf("%s = %d", tc.key, tc.value): tc.value,
				"":                                       tc.def,
				tc.key + " = 0":                          tc.def,
			} {
				cfg, err := load(line)
				if assert.NoError(t, err, line) {
					assert.Equal(t, want, tc.get(cfg.General), line)
				}
			}
			for _, bad := range []string{tc.key + " = -1", tc.key + ` = "5"`} {
				_, err := load(bad)
				if assert.Error(t, err, bad) {
					assert.Contains(t, err.Error(), tc.key)
				}
			}
			assert.Equal(t, tc.def, tc.get(&GeneralConfig{}), "zero means the default")
		})
	}
}

// TestLimitsDefaultEveryField: every field of Limits gets its default when
// [general] holds 0 or a negative value, so a limit added later cannot miss
// one and silently fail closed.
func TestLimitsDefaultEveryField(t *testing.T) {
	for _, v := range []int64{0, -1} {
		var g GeneralConfig
		gv := reflect.ValueOf(&g).Elem()
		for i := range gv.NumField() {
			if f := gv.Field(i); f.CanInt() {
				f.SetInt(v)
			}
		}
		lv := reflect.ValueOf(g.Limits())
		for i := range lv.NumField() {
			if got := lv.Field(i).Int(); got <= 0 {
				t.Errorf("[general] set to %d: Limits.%s = %d, want its default", v, lv.Type().Field(i).Name, got)
			}
		}
	}
}

// TestParseServerConfigMissingKeyKeepsDefault confirms a MISSING [server] key
// still yields the built-in default with no error (only present-but-wrong-typed
// keys are rejected).
func TestParseServerConfigMissingKeyKeepsDefault(t *testing.T) {
	// [server] present but with only one key set; the rest must keep defaults.
	tomlContent := `
	[server]
	listenAddress = "0.0.0.0:9090"
	`
	configFile := createTempConfigFile(t, tomlContent)

	config, err := parseConfig(configFile)
	if err != nil {
		t.Fatal(err)
	}
	// Overridden key took effect.
	assert.Equal(t, "0.0.0.0:9090", config.Server.ListenAddress)
	// Missing keys keep their defaults.
	assert.Equal(t, defaultServerPerIPRequestsPerHour, config.Server.PerIPRequestsPerHour)
	assert.Equal(t, defaultServerRequestTimeoutSeconds, config.Server.RequestTimeoutSeconds)
	assert.Equal(t, DefaultServerSMTPPort, config.Server.SMTP.Port)
	assert.Nil(t, config.Server.TrustedProxies)
	assert.Nil(t, config.Server.AllowedOrigins)
	assert.Nil(t, config.Server.SMTP.To)
}

// TestParseShippedConfigsLoad confirms the shipped, correctly-typed configs
// still load cleanly.
func TestParseShippedConfigsLoad(t *testing.T) {
	for _, path := range []string{
		"../pc.toml.example",
		"../testdata/test_config.toml",
		"../docs/demo/demo.toml",
	} {
		t.Run(path, func(t *testing.T) {
			cfg, err := LoadConfig(path)
			assert.NoError(t, err)
			assert.NotNil(t, cfg)
		})
	}
}

// TestRuleSpecDecode pins the [[rule]] decode: defaults, typed values, and the
// fail-fast rejections (missing identity, unknown key, wrong-typed key,
// unsupported params value).
func TestRuleSpecDecode(t *testing.T) {
	cfg, err := loadTOML(t, `
[[rule]]
name       = "credentials"
check      = "IsFreeOfKeywords"
scope      = ["file", "archive-member"]
subject    = "path"
enabled    = false
ignoreCase = true
include    = ["\\.csv$"]
exclude    = ["^raw/"]
message    = "Remove credentials before you publish."
priority   = "must"
  [rule.params]
  keywords = ["password", "api_key"]
  info     = "Possible credentials"
  depth    = 3
  strict   = true

[[rule]]
name  = "defaults"
check = "HasOnlyASCII"
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(cfg.Rules))
	}
	full := cfg.Rules[0]
	if full.Name != "credentials" || full.Check != "IsFreeOfKeywords" ||
		full.Subject != "path" || full.Enabled || !full.IgnoreCase ||
		full.Message != "Remove credentials before you publish." || full.Priority != "must" {
		t.Errorf("rule fields decoded wrong: %+v", full)
	}
	if len(full.Scope) != 2 || full.Scope[0] != "file" || full.Scope[1] != "archive-member" {
		t.Errorf("scope decoded wrong: %v", full.Scope)
	}
	if len(full.Include) != 1 || full.Include[0] != `\.csv$` || len(full.Exclude) != 1 {
		t.Errorf("selector lists decoded wrong: %v / %v", full.Include, full.Exclude)
	}
	if len(full.Params) != 1 {
		t.Fatalf("a single [rule.params] table must decode as ONE set: %v", full.Params)
	}
	set := full.Params[0]
	if kw, ok := set["keywords"].([]string); !ok || len(kw) != 2 {
		t.Errorf("string list param decoded wrong: %T %v", set["keywords"], set["keywords"])
	}
	if set["info"] != "Possible credentials" || set["depth"] != int64(3) || set["strict"] != true {
		t.Errorf("scalar params decoded wrong: %v", set)
	}
	minimal := cfg.Rules[1]
	if !minimal.Enabled || minimal.IgnoreCase || minimal.Subject != "" || minimal.Message != "" || minimal.Priority != "" || minimal.Params != nil {
		t.Errorf("defaults decoded wrong: %+v", minimal)
	}

	rejected := []struct {
		name string
		doc  string
		want string
	}{
		{"missing name", "[[rule]]\ncheck = \"HasOnlyASCII\"\n", "name is required"},
		{"missing check", "[[rule]]\nname = \"x\"\n", "check is required"},
		{"reserved default prefix", "[[rule]]\nname = \"default:HasReadme\"\ncheck = \"HasOnlyASCII\"\n", "reserved for synthesized default rules"},
		{"unknown key", "[[rule]]\nname = \"x\"\ncheck = \"C\"\nincludes = []\n", `unknown key "includes"`},
		{"wrong-typed enabled", "[[rule]]\nname = \"x\"\ncheck = \"C\"\nenabled = \"yes\"\n", "must be a boolean"},
		{"wrong-typed message", "[[rule]]\nname = \"x\"\ncheck = \"C\"\nmessage = [\"a\"]\n", "message must be a string"},
		{"wrong-typed priority", "[[rule]]\nname = \"x\"\ncheck = \"C\"\npriority = 1\n", "priority must be a string"},
		{"empty priority", "[[rule]]\nname = \"x\"\ncheck = \"C\"\npriority = \"\"\n", "priority must not be empty"},
		{"wrong-typed include", "[[rule]]\nname = \"x\"\ncheck = \"C\"\ninclude = [1]\n", "array of strings"},
		{"nested params table", "[[rule]]\nname = \"x\"\ncheck = \"C\"\n[rule.params]\nnested = {a = 1}\n", "unsupported type"},
		{"mixed params list", "[[rule]]\nname = \"x\"\ncheck = \"C\"\n[rule.params]\nlist = [\"a\", 1]\n", "array of strings"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadTOML(t, tc.doc)
			if err == nil {
				t.Fatal("expected a load error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error must name %q: %v", tc.want, err)
			}
		})
	}
}

// TestRuleSpecDecodeMultipleParamSets pins the repeated [[rule.params]] form:
// one rule, N parameter sets, in declaration order.
func TestRuleSpecDecodeMultipleParamSets(t *testing.T) {
	cfg, err := loadTOML(t, `
[[rule]]
name  = "multi"
check = "IsFreeOfKeywords"
  [[rule.params]]
  keywords = ["password"]
  info     = "credentials"
  [[rule.params]]
  keywords = ["Q:"]
  info     = "internal"
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Rules) != 1 || len(cfg.Rules[0].Params) != 2 {
		t.Fatalf("expected one rule with two parameter sets: %+v", cfg.Rules)
	}
	if cfg.Rules[0].Params[0]["info"] != "credentials" || cfg.Rules[0].Params[1]["info"] != "internal" {
		t.Errorf("sets must keep declaration order: %v", cfg.Rules[0].Params)
	}
}

// TestParseConfigRejectsUnknownTopLevel pins the strict top-level surface: a
// typo like [[rules]] must refuse the load instead of silently discarding
// every declared rule and running on defaults.
func TestParseConfigRejectsUnknownTopLevel(t *testing.T) {
	_, err := loadTOML(t, "[[rules]]\nname = \"x\"\ncheck = \"HasOnlyASCII\"\n")
	if err == nil || !strings.Contains(err.Error(), "rules") {
		t.Fatalf("a [[rules]] typo must be a load error naming the key: %v", err)
	}
	_, err = loadTOML(t, "[generall]\nmaxPDFPages = 3\n")
	if err == nil || !strings.Contains(err.Error(), "generall") {
		t.Fatalf("an unknown top-level table must be a load error naming it: %v", err)
	}
	// The same guard is what an operator whose config still carries a [test.X]
	// section hits: the surface is gone, so the section is an unknown key and
	// the load fails instead of silently dropping what it configured.
	_, err = loadTOML(t, "[test.HasOnlyASCII]\nwhitelist = [\"\\\\.csv$\"]\n")
	if err == nil || !strings.Contains(err.Error(), "unknown top-level config key: test") {
		t.Fatalf("a leftover [test.X] section must be a load error naming the key: %v", err)
	}
	_, err = loadTOML(t, "[rules]\n[tests]\n")
	if err == nil || !strings.Contains(err.Error(), "unknown top-level config keys: rules, tests") {
		t.Fatalf("two unknown tables must be named in one plural error: %v", err)
	}
}

// TestParseConfigRetiredKeyNamesReplacement: a retired [general] key fails the
// load with the one sentence naming what replaced it, not as an unknown key.
func TestParseConfigRetiredKeyNamesReplacement(t *testing.T) {
	for key, want := range map[string]string{
		"maxTotalArchiveMemory":  "replaced by maxUnpackedSize (most data unpacked from one archive); memory is bounded by maxMemory",
		"maxContentScanFileSize": "replaced by maxFileSize (largest file whose content is read, at top level and in archives)",
		"maxArchiveFileSize":     "replaced by maxFileSize (largest file whose content is read, at top level and in archives); memory is bounded by maxMemory",
	} {
		_, err := loadTOML(t, "[general]\n"+key+" = 536870912\n")
		want = "[general] " + key + " was " + want
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "unknown key") {
			t.Errorf("want a load error containing only %q, got %v", want, err)
		}
	}
}

// TestParseConfigRejectsUnknownKeys pins that a misspelled key, operation or
// collector section outside [[rule]] fails the load instead of being silently
// inert, and that every fault is reported in one load.
func TestParseConfigRejectsUnknownKeys(t *testing.T) {
	cases := []struct {
		name, toml, want string
	}{
		{"general", "[general]\nmaxCore = 1\n", `[general] unknown key "maxCore"`},
		{"retired key outside [general]", "[server]\nmaxTotalArchiveMemory = 1\n", `[server] unknown key "maxTotalArchiveMemory"`},
		{"server", "[server]\nperIPRequestPerHour = 4\n", `[server] unknown key "perIPRequestPerHour"`},
		// Keys removed with the rate-limiter simplification: a leftover fails the load.
		{"removed burstFactor", "[server]\nburstFactor = 0.5\n", `[server] unknown key "burstFactor"`},
		{"removed cachedRequestLimitFactor", "[server]\ncachedRequestLimitFactor = 100\n", `[server] unknown key "cachedRequestLimitFactor"`},
		{"removed trustProxyHeaders", "[server]\ntrustProxyHeaders = true\n", `[server] unknown key "trustProxyHeaders"`},
		{"smtp", "[server.smtp]\nhots = \"relay\"\n", `[server.smtp] unknown key "hots"`},
		{"operation key", "[operation.main]\ncolector = \"LocalCollector\"\n", `[operation.main] unknown key "colector"`},
		{"operation name", "[operation.mian]\ncollector = \"LocalCollector\"\n", "unknown section [operation.mian]"},
		{"collector name", "[collector.LocalColector]\nattrs = {maxFolderDepth = 3}\n", "unknown section [collector.LocalColector]"},
		{"collector section key", "[collector.LocalCollector]\natrs = {maxFolderDepth = 3}\n", `[collector.LocalCollector] unknown key "atrs"`},
		{"local attr", "[collector.LocalCollector]\nattrs = {maxFolderDepht = 0}\n", `[collector.LocalCollector] attrs: unknown key "maxFolderDepht"`},
		{"ckan attr", "[collector.CkanCollector]\nattrs = {verify = true, verfy = false}\n", `[collector.CkanCollector] attrs: unknown key "verfy"`},
		{"ckan attrs table", "[collector.CkanCollector.attrs]\nurl = \"https://x\"\ntokn = \"\"\n", `[collector.CkanCollector] attrs: unknown key "tokn"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadTOML(t, tc.toml)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a load error containing %q, got %v", tc.want, err)
			}
		})
	}

	t.Run("all faults in one load", func(t *testing.T) {
		_, err := loadTOML(t, "[general]\nmaxCore = 1\n[server]\nlistenaddress = \"x\"\n[server.smtp]\nhots = \"relay\"\n")
		if err == nil {
			t.Fatal("expected a load error")
		}
		for _, want := range []string{`"maxCore"`, `"listenaddress"`, `"hots"`} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("aggregated error must name %s: %v", want, err)
			}
		}
	})
}

// TestParseConfigRejectsBadValues pins that a wrong-typed value or a negative
// size or count outside [[rule]] fails the load with the section and key
// named, instead of silently keeping the built-in value.
func TestParseConfigRejectsBadValues(t *testing.T) {
	cases := []struct {
		name, toml, want string
	}{
		{"size type", "[general]\nmaxFileSize = \"10MB\"\n", "[general] maxFileSize must be an integer, got string"},
		{"size float", "[general]\nmaxFileSize = 1.5\n", "[general] maxFileSize must be an integer, got float64"},
		{"unpacked type", "[general]\nmaxUnpackedSize = \"1\"\n", "[general] maxUnpackedSize must be an integer"},
		{"intro text type", "[general]\nsummaryIntroText = 5\n", "[general] summaryIntroText must be a string, got int64"},
		{"summary count type", "[general]\nsummaryMaxIssuesBeforeTruncation = \"5\"\n", "[general] summaryMaxIssuesBeforeTruncation must be an integer"},
		{"size negative", "[general]\nmaxFileSize = -5\n", "[general] maxFileSize must be >= 0, got -5"},
		{"unpacked negative", "[general]\nmaxUnpackedSize = -5\n", "[general] maxUnpackedSize must be >= 0, got -5"},
		{"summary negative", "[general]\nsummaryMaxIssuesBeforeTruncation = -5\n", "[general] summaryMaxIssuesBeforeTruncation must be >= 0, got -5"},
		{"group negative", "[general]\nsummaryMinGroupSizeForTruncation = -5\n", "[general] summaryMinGroupSizeForTruncation must be >= 0, got -5"},
		{"general not a table", "general = 5\n", "[general] must be a table"},
		{"server count type", "[server]\nperIPRequestsPerHour = \"4\"\n", "[server] perIPRequestsPerHour must be an integer, got string"},
		{"server global count type", "[server]\nglobalRequestsPerHour = \"20\"\n", "[server] globalRequestsPerHour must be an integer, got string"},
		{"server timeout type", "[server]\nrequestTimeoutSeconds = true\n", "[server] requestTimeoutSeconds must be an integer, got bool"},
		{"server busy wait type", "[server]\nanalysisBusyWaitSeconds = \"2\"\n", "[server] analysisBusyWaitSeconds must be an integer, got string"},
		{"server keys float", "[server]\nmaxTrackedRateKeys = 1.5\n", "[server] maxTrackedRateKeys must be an integer, got float64"},
		{"server address type", "[server]\nlistenAddress = 123\n", "[server] listenAddress must be a string, got int64"},
		{"server contact type", "[server]\ncontactMessage = 7\n", "[server] contactMessage must be a string, got int64"},
		{"server log type", "[server]\nlogClientIP = \"true\"\n", "[server] logClientIP must be a boolean, got string"},
		{"server proxies type", "[server]\ntrustedProxies = \"10.0.0.0/8\"\n", "[server] trustedProxies must be an array of strings, got string"},
		{"server proxies element", "[server]\ntrustedProxies = [1, 2]\n", "[server] trustedProxies must be an array of strings, got a int64 element"},
		{"server origins type", "[server]\nallowedOrigins = \"https://a.example.org\"\n", "[server] allowedOrigins must be an array of strings, got string"},
		{"server origins element", "[server]\nallowedOrigins = [\"ok\", 5]\n", "[server] allowedOrigins must be an array of strings, got a int64 element"},
		{"smtp port type", "[server.smtp]\nport = \"25\"\n", "[server.smtp] port must be an integer, got string"},
		{"smtp host type", "[server.smtp]\nhost = 25\n", "[server.smtp] host must be a string, got int64"},
		{"smtp from type", "[server.smtp]\nfrom = 1\n", "[server.smtp] from must be a string, got int64"},
		{"smtp to type", "[server.smtp]\nto = \"admin@example.org\"\n", "[server.smtp] to must be an array of strings, got string"},
		{"smtp to element", "[server.smtp]\nto = [\"a@b.c\", 7]\n", "[server.smtp] to must be an array of strings, got a int64 element"},
		{"local depth type", "[collector.LocalCollector]\nattrs = {maxFolderDepth = \"2\"}\n", "[collector.LocalCollector] attrs: maxFolderDepth must be an integer, got string"},
		{"local count type", "[collector.LocalCollector]\nattrs = {maxFileCount = \"5\"}\n", "[collector.LocalCollector] attrs: maxFileCount must be an integer"},
		{"local include type", "[collector.LocalCollector]\nattrs = {includeFolders = 1}\n", "[collector.LocalCollector] attrs: includeFolders must be a boolean, got int64"},
		{"local depth negative", "[collector.LocalCollector]\nattrs = {maxFolderDepth = -5}\n", "[collector.LocalCollector] attrs: maxFolderDepth must be >= 0, got -5"},
		{"local count negative", "[collector.LocalCollector]\nattrs = {maxFileCount = -5}\n", "[collector.LocalCollector] attrs: maxFileCount must be >= 0, got -5"},
		{"ckan verify type", "[collector.CkanCollector]\nattrs = {verify = \"false\"}\n", "[collector.CkanCollector] attrs: verify must be a boolean, got string"},
		{"ckan url type", "[collector.CkanCollector]\nattrs = {url = 5}\n", "[collector.CkanCollector] attrs: url must be a string"},
		{"attrs not a table", "[collector.CkanCollector]\nattrs = 5\n", "[collector.CkanCollector] attrs must be a table"},
		{"operation type", "[operation.main]\ncollector = 5\n", "[operation.main] collector must be a string, got int64"},
		{"operation value", "[operation.main]\ncollector = \"LocalColector\"\n", `[operation.main] collector must be "LocalCollector" or "CkanCollector", got "LocalColector"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadTOML(t, tc.toml)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a load error containing %q, got %v", tc.want, err)
			}
		})
	}

	t.Run("zero keeps its meaning", func(t *testing.T) {
		if _, err := loadTOML(t, "[collector.LocalCollector]\nattrs = {maxFolderDepth = 0, maxFileCount = 0}\n"); err != nil {
			t.Fatalf("0 must load: %v", err)
		}
	})

	t.Run("all faults in one load", func(t *testing.T) {
		_, err := loadTOML(t, "[general]\nmaxFileSize = -1\nsummaryIntroText = 5\n[server.smtp]\nport = \"25\"\n[operation.main]\ncollector = 5\n")
		if err == nil {
			t.Fatal("expected a load error")
		}
		for _, want := range []string{"maxFileSize", "summaryIntroText", "[server.smtp] port", "[operation.main] collector"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("aggregated error must name %s: %v", want, err)
			}
		}
	})
}

// TestRuleDecodeAggregatesErrors pins that every faulty [[rule]] is reported
// in one load, not one per run - and that several faults WITHIN one rule are
// all reported too.
func TestRuleDecodeAggregatesErrors(t *testing.T) {
	_, err := loadTOML(t, `
[[rule]]
check = "HasOnlyASCII"

[[rule]]
name  = "typo"
check = "HasOnlyASCII"
includes = []
`)
	if err == nil {
		t.Fatal("expected a load error")
	}
	for _, want := range []string{"name is required", `unknown key "includes"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("aggregated error must name %q: %v", want, err)
		}
	}

	_, err = loadTOML(t, `
[[rule]]
name    = "bad-types"
check   = "HasOnlyASCII"
enabled = "yes"
include = [1]
`)
	if err == nil {
		t.Fatal("expected a load error")
	}
	for _, want := range []string{"must be a boolean", "array of strings"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("one rule's faults must all be reported: %q missing from %v", want, err)
		}
	}
}

// TestRuleSpecDecodeInlineParamsArray pins the inline array form - the direct
// spelling of the legacy keywordArguments list operators migrate from.
func TestRuleSpecDecodeInlineParamsArray(t *testing.T) {
	cfg, err := loadTOML(t, `
[[rule]]
name   = "multi-inline"
check  = "IsFreeOfKeywords"
params = [{keywords = ["password"], info = "credentials"}, {keywords = ["Q:"], info = "internal"}]
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Rules) != 1 || len(cfg.Rules[0].Params) != 2 {
		t.Fatalf("expected one rule with two parameter sets: %+v", cfg.Rules)
	}
	if kw, ok := cfg.Rules[0].Params[1]["keywords"].([]string); !ok || len(kw) != 1 || kw[0] != "Q:" {
		t.Errorf("inline sets must decode like [[rule.params]]: %v", cfg.Rules[0].Params)
	}
	// A non-table element keeps a clear error.
	_, err = loadTOML(t, "[[rule]]\nname = \"x\"\ncheck = \"C\"\nparams = [1]\n")
	if err == nil || !strings.Contains(err.Error(), "array of tables") {
		t.Fatalf("a non-table params element must fail the load clearly: %v", err)
	}
}

// TestCKANConfigValidate asserts that a missing required CkanCollector attr
// is refused with a clear error naming the offending attr (so the server
// fails at BOOT instead of as a per-request 500).
func TestCKANConfigValidate(t *testing.T) {
	full := func() CKANConfig {
		return CKANConfig{URL: "https://ckan.example.org", StoragePath: "/srv/ckan/storage"}
	}
	t.Run("complete config is valid", func(t *testing.T) {
		cc := full()
		if err := cc.Validate(); err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
	})

	t.Run("missing CkanCollector section", func(t *testing.T) {
		var cc *CKANConfig
		if err := cc.Validate(); err == nil || !strings.Contains(err.Error(), "CkanCollector configuration is missing") {
			t.Fatalf("err = %v, want the missing section named", err)
		}
	})

	cases := []struct {
		name    string
		mutate  func(c *CKANConfig)
		wantSub string
	}{
		{"missing url", func(c *CKANConfig) { c.URL = ""; c.missing = []string{"url"} }, "url"},
		{"empty url", func(c *CKANConfig) { c.URL = " " }, "url"},
		{"missing token", func(c *CKANConfig) { c.missing = []string{"token"} }, "token"},
		{"missing verify", func(c *CKANConfig) { c.missing = []string{"verify"} }, "verify"},
		{"missing storage path", func(c *CKANConfig) { c.StoragePath = ""; c.missing = []string{"ckan_storage_path"} }, "ckan_storage_path"},
		{"empty storage path", func(c *CKANConfig) { c.StoragePath = "  " }, "ckan_storage_path"},
		// The root below cannot confine resource paths.
		{"filesystem root", func(c *CKANConfig) { c.StoragePath = "/" }, "absolute path below the filesystem root"},
		{"filesystem root, doubled", func(c *CKANConfig) { c.StoragePath = "//" }, "absolute path below the filesystem root"},
		{"relative storage path", func(c *CKANConfig) { c.StoragePath = "srv/ckan" }, "absolute path below the filesystem root"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cc := full()
			tc.mutate(&cc)
			err := cc.Validate()
			if err == nil {
				t.Fatalf("expected an error for %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error %q does not name the offending attr %q", err.Error(), tc.wantSub)
			}
		})
	}
}

// loadTOML writes doc to a temp file and loads it through LoadConfig, the
// entry point both frontends use.
func loadTOML(t *testing.T, doc string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pc.toml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return LoadConfig(path)
}

// TestSecretsTimeoutWithinRequestBudget pins the one cross-section constraint left in config:
// a secret-scan timeout longer than the request timeout is refused at load, even while disabled.
func TestSecretsTimeoutWithinRequestBudget(t *testing.T) {
	cases := []struct {
		name string
		doc  string
		ok   bool
	}{
		{
			"rule params timeout over budget",
			"[server]\nrequestTimeoutSeconds = 60\n" +
				"[[rule]]\nname = \"secret-scan\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n" +
				"  [rule.params]\n  timeoutSeconds = 120\n",
			false,
		},
		{
			"rule params timeout within budget",
			"[server]\nrequestTimeoutSeconds = 300\n" +
				"[[rule]]\nname = \"secret-scan\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n" +
				"  [rule.params]\n  timeoutSeconds = 120\n",
			true,
		},
		{
			// The budget is an upper bound the timeout may reach: a scan that
			// runs exactly as long as the request may is still within it.
			"rule params timeout equal to the budget",
			"[server]\nrequestTimeoutSeconds = 120\n" +
				"[[rule]]\nname = \"secret-scan\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n" +
				"  [rule.params]\n  timeoutSeconds = 120\n",
			true,
		},
		{
			// The gate runs only when a secrets rule exists: with none there is
			// no timeout to hold against a tight budget.
			"no secrets configuration ignores the budget",
			"[server]\nrequestTimeoutSeconds = 60\n",
			true,
		},
		{
			// EVERY rule's timeout is validated, not just the last one's.
			"first of two rules over budget",
			"[server]\nrequestTimeoutSeconds = 60\n" +
				"[[rule]]\nname = \"scan-a\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n" +
				"  [rule.params]\n  timeoutSeconds = 120\n" +
				"[[rule]]\nname = \"scan-b\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n" +
				"  [rule.params]\n  timeoutSeconds = 30\n",
			false,
		},
		{
			// ...and EVERY parameter set's, not just the last set's.
			"first of two parameter sets over budget",
			"[server]\nrequestTimeoutSeconds = 60\n" +
				"[[rule]]\nname = \"scan\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n" +
				"  [[rule.params]]\n  timeoutSeconds = 120\n" +
				"  [[rule.params]]\n  timeoutSeconds = 30\n",
			false,
		},
		{
			// A rule declaring no timeout runs the default, so the DEFAULT is
			// what has to fit the budget.
			"rule without a timeout runs the default over budget",
			"[server]\nrequestTimeoutSeconds = 60\n" +
				"[[rule]]\nname = \"secret-scan\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n",
			false,
		},
		{
			"rule without a timeout runs the default within budget",
			"[server]\nrequestTimeoutSeconds = 300\n" +
				"[[rule]]\nname = \"secret-scan\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n",
			true,
		},
		{
			// A zero timeout is a DECLARED one, not an omission: it is held
			// against the budget as it stands, and the default arm stays out
			// of it. The value itself is refused later, by the check's Bind.
			"zero timeout is declared, not the default",
			"[server]\nrequestTimeoutSeconds = 60\n" +
				"[[rule]]\nname = \"secret-scan\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n" +
				"  [rule.params]\n  timeoutSeconds = 0\n",
			true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadTOML(t, tc.doc)
			if tc.ok && err != nil {
				t.Fatalf("expected the config to load, got: %v", err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatal("expected the load to refuse the timeout combination")
				}
				if !strings.Contains(err.Error(), "timeoutSeconds") {
					t.Errorf("the error must name the setting: %v", err)
				}
			}
		})
	}
}
