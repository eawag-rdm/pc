package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func loadTOML(t *testing.T, doc string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pc.toml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return LoadConfig(path)
}

func TestParseDefaults(t *testing.T) {
	for _, tc := range []struct {
		doc  string
		edit func(*GeneralConfig, *ServerConfig)
	}{
		{"", func(*GeneralConfig, *ServerConfig) {}},
		{"[general]\nmaxFileSize = 1000\n[server]\nlistenAddress = \"0.0.0.0:9090\"\n",
			func(g *GeneralConfig, s *ServerConfig) { g.MaxFileSize, s.ListenAddress = 1000, "0.0.0.0:9090" }},
	} {
		cfg, err := loadTOML(t, tc.doc)
		if err != nil {
			t.Fatal(err)
		}
		general := GeneralConfig{
			MaxCores:                         defaultMaxCores,
			SummaryIntroText:                 defaultSummaryIntroText,
			SummaryMaxIssuesBeforeTruncation: defaultSummaryMaxIssuesBeforeTruncation,
			SummaryMinGroupSizeForTruncation: defaultSummaryMinGroupSizeForTruncation,
		}
		server := ServerConfig{
			ListenAddress:             defaultServerListenAddress,
			PerIPRequestsPerHour:      defaultServerPerIPRequestsPerHour,
			GlobalRequestsPerHour:     defaultServerGlobalRequestsPerHour,
			AnalysisBusyWaitSeconds:   defaultServerAnalysisBusyWaitSeconds,
			MaxTrackedRateKeys:        defaultServerMaxTrackedRateKeys,
			ContactMessage:            DefaultServerContactMessage,
			LogClientIP:               defaultServerLogClientIP,
			RequestTimeoutSeconds:     defaultServerRequestTimeoutSeconds,
			CKANRequestTimeoutSeconds: defaultServerCKANRequestTimeoutSeconds,
			ResultCacheMaxEntries:     defaultServerResultCacheMaxEntries,
			ResultCacheMaxAgeHours:    defaultServerResultCacheMaxAgeHours,
			SMTP:                      &SMTPConfig{Port: DefaultServerSMTPPort},
		}
		tc.edit(&general, &server)
		assert.Equal(t, general, *cfg.General, tc.doc)
		assert.Equal(t, server, *cfg.Server, tc.doc)
		assert.Nil(t, cfg.CKAN, tc.doc)
		assert.Equal(t, LocalConfig{}, cfg.Local, tc.doc)
	}
}

func TestParseOverrides(t *testing.T) {
	cfg, err := loadTOML(t, `
[general]
summaryIntroText = ""
summaryMaxIssuesBeforeTruncation = 10
summaryMinGroupSizeForTruncation = 5

[server]
listenAddress             = "0.0.0.0:9090"
trustedProxies            = ["10.0.0.0/8", "192.168.0.0/16"]
allowedClients            = ["192.0.2.0/24", "2001:db8::/32"]
allowedOrigins            = ["https://a.example.org", "https://b.example.org"]
perIPRequestsPerHour      = 7
globalRequestsPerHour     = 42
analysisBusyWaitSeconds   = 9
maxTrackedRateKeys        = 500
contactMessage            = "Contact ops."
logClientIP               = false
requestTimeoutSeconds     = 120
ckanRequestTimeoutSeconds = 5
resultCacheDir            = "/var/cache/pc"
resultCacheMaxEntries     = 50
resultCacheMaxAgeHours    = 24

[server.smtp]
host = "smtp.example.org"
port = 587
from = "alerts@example.org"
to   = ["admin1@example.org", "admin2@example.org"]

[operation.main]
collector = "CkanCollector"
`)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "", cfg.General.SummaryIntroText)
	assert.Equal(t, 10, cfg.General.SummaryMaxIssuesBeforeTruncation)
	assert.Equal(t, 5, cfg.General.SummaryMinGroupSizeForTruncation)
	assert.Equal(t, ServerConfig{
		ListenAddress:             "0.0.0.0:9090",
		TrustedProxies:            []string{"10.0.0.0/8", "192.168.0.0/16"},
		AllowedClients:            []string{"192.0.2.0/24", "2001:db8::/32"},
		AllowedOrigins:            []string{"https://a.example.org", "https://b.example.org"},
		PerIPRequestsPerHour:      7,
		GlobalRequestsPerHour:     42,
		AnalysisBusyWaitSeconds:   9,
		MaxTrackedRateKeys:        500,
		ContactMessage:            "Contact ops.",
		LogClientIP:               false,
		RequestTimeoutSeconds:     120,
		CKANRequestTimeoutSeconds: 5,
		ResultCacheDir:            "/var/cache/pc",
		ResultCacheMaxEntries:     50,
		ResultCacheMaxAgeHours:    24,
		SMTP: &SMTPConfig{Host: "smtp.example.org", Port: 587, From: "alerts@example.org",
			To: []string{"admin1@example.org", "admin2@example.org"}},
	}, *cfg.Server)
	assert.Equal(t, map[string]*OperationConfig{"main": {Collector: "CkanCollector"}}, cfg.Operation)
}

func TestParseCKANCollector(t *testing.T) {
	for doc, want := range map[string]*CKANConfig{
		`attrs = { url = "https://ckan.example.org", token = "t", verify = true, ckan_storage_path = "/nfsmount/ckan/default" }`: {URL: "https://ckan.example.org", Token: "t", Verify: true, StoragePath: "/nfsmount/ckan/default"},
		// The attrs left out are named, for Validate to refuse.
		`attrs = { url = "https://ckan.example.org", token = "" }`: {URL: "https://ckan.example.org", missing: []string{"verify", "ckan_storage_path"}},
	} {
		cfg, err := loadTOML(t, "[collector.CkanCollector]\n"+doc+"\n")
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, want, cfg.CKAN, doc)
	}
}

func TestParseLocalCollector(t *testing.T) {
	for name, tc := range map[string]struct {
		toml string
		want LocalConfig
	}{
		"explicit depth wins over includeFolders": {"[collector.LocalCollector]\nattrs = {maxFolderDepth = 3, maxFileCount = 500, includeFolders = true}\n", LocalConfig{MaxFolderDepth: 3, MaxFileCount: 500}},
		"explicit depth 0 wins too":               {"[collector.LocalCollector]\nattrs = {maxFolderDepth = 0, includeFolders = true}\n", LocalConfig{}},
		"includeFolders alone is unlimited":       {"[collector.LocalCollector]\nattrs = {includeFolders = true}\n", LocalConfig{MaxFolderDepth: -1}},
		"includeFolders false":                    {"[collector.LocalCollector]\nattrs = {includeFolders = false}\n", LocalConfig{}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := loadTOML(t, tc.toml)
			assert.NoError(t, err)
			assert.Equal(t, tc.want, cfg.Local)
		})
	}
}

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
		{"empty priority", "[[rule]]\nname = \"x\"\ncheck = \"C\"\npriority = \"\"\n", "priority must not be empty"},
		{"wrong-typed include", "[[rule]]\nname = \"x\"\ncheck = \"C\"\ninclude = [1]\n", "array of strings"},
		{"nested params table", "[[rule]]\nname = \"x\"\ncheck = \"C\"\n[rule.params]\nnested = {a = 1}\n", "unsupported type"},
		{"mixed params list", "[[rule]]\nname = \"x\"\ncheck = \"C\"\n[rule.params]\nlist = [\"a\", 1]\n", "array of strings"},
		{"params element not a table", "[[rule]]\nname = \"x\"\ncheck = \"C\"\nparams = [1]\n", "array of tables"},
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

func TestRuleParamSets(t *testing.T) {
	for name, doc := range map[string]string{
		"repeated [[rule.params]]": "[[rule.params]]\nkeywords = [\"password\"]\ninfo = \"credentials\"\n[[rule.params]]\nkeywords = [\"Q:\"]\ninfo = \"internal\"\n",
		"inline params array":      "params = [{keywords = [\"password\"], info = \"credentials\"}, {keywords = [\"Q:\"], info = \"internal\"}]\n",
	} {
		cfg, err := loadTOML(t, "[[rule]]\nname = \"multi\"\ncheck = \"IsFreeOfKeywords\"\n"+doc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(cfg.Rules) != 1 || len(cfg.Rules[0].Params) != 2 {
			t.Fatalf("%s: expected one rule with two parameter sets: %+v", name, cfg.Rules)
		}
		sets := cfg.Rules[0].Params
		if kw, ok := sets[1]["keywords"].([]string); sets[0]["info"] != "credentials" || sets[1]["info"] != "internal" || !ok || len(kw) != 1 || kw[0] != "Q:" {
			t.Errorf("%s: sets must decode in declaration order: %v", name, sets)
		}
	}
}

func TestParseConfigRejectsUnknownTopLevel(t *testing.T) {
	for doc, want := range map[string]string{
		"[[rules]]\nname = \"x\"\ncheck = \"HasOnlyASCII\"\n": "unknown top-level config key: rules",
		"[rules]\n[tests]\n": "unknown top-level config keys: rules, tests",
	} {
		if _, err := loadTOML(t, doc); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want a load error containing %q, got %v", want, err)
		}
	}
}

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

func TestParseConfigRejectsUnknownKeys(t *testing.T) {
	cases := []struct {
		name, toml, want string
	}{
		{"general", "[general]\nmaxCore = 1\n", `[general] unknown key "maxCore"`},
		{"retired key outside [general]", "[server]\nmaxTotalArchiveMemory = 1\n", `[server] unknown key "maxTotalArchiveMemory"`},
		{"server", "[server]\nperIPRequestPerHour = 4\n", `[server] unknown key "perIPRequestPerHour"`},
		{"smtp", "[server.smtp]\nhots = \"relay\"\n", `[server.smtp] unknown key "hots"`},
		{"operation key", "[operation.main]\ncolector = \"LocalCollector\"\n", `[operation.main] unknown key "colector"`},
		{"operation name", "[operation.mian]\ncollector = \"LocalCollector\"\n", "unknown section [operation.mian]"},
		{"collector name", "[collector.LocalColector]\nattrs = {maxFolderDepth = 3}\n", "unknown section [collector.LocalColector]"},
		{"collector section key", "[collector.LocalCollector]\natrs = {maxFolderDepth = 3}\n", `[collector.LocalCollector] unknown key "atrs"`},
		{"local attr", "[collector.LocalCollector]\nattrs = {maxFolderDepht = 0}\n", `[collector.LocalCollector] attrs: unknown key "maxFolderDepht"`},
		{"ckan attr", "[collector.CkanCollector]\nattrs = {verify = true, verfy = false}\n", `[collector.CkanCollector] attrs: unknown key "verfy"`},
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

func TestParseRefusesWrongTypePerKey(t *testing.T) {
	// A TOML datetime is a type no key accepts.
	const bad = " = 1979-05-27T07:32:00Z"
	docs := map[string]string{} // document -> the key it gets wrong
	add := func(section string, keys []string) {
		for _, key := range keys {
			docs[section+key+bad+"\n"] = key
		}
	}
	add("[general]\n", generalKeys)
	add("[server]\n", slices.DeleteFunc(slices.Clone(serverKeys), func(k string) bool { return k == "smtp" }))
	add("[server.smtp]\n", smtpKeys)
	add("[operation.main]\n", operationKeys)
	for name, attrs := range collectorAttrs {
		for _, key := range attrs {
			docs["[collector."+name+"]\nattrs = { "+key+bad+" }\n"] = key
		}
	}
	// parseRuleSpec keeps its keys in a local map; name and check are written apart.
	add("[[rule]]\nname = \"r\"\ncheck = \"C\"\n", []string{"scope", "subject", "enabled", "ignoreCase", "include", "exclude", "message", "priority", "params"})
	add("[[rule]]\ncheck = \"C\"\n", []string{"name"})
	add("[[rule]]\nname = \"r\"\n", []string{"check"})
	for doc, key := range docs {
		if _, err := loadTOML(t, doc); err == nil || !strings.Contains(err.Error(), " "+key+" must be") {
			t.Errorf("%q: want a load error naming %s, got %v", doc, key, err)
		}
	}
}

func TestParseConfigRejectsBadValues(t *testing.T) {
	cases := []struct {
		name, toml, want string
	}{
		{"size type", "[general]\nmaxFileSize = \"10MB\"\n", "[general] maxFileSize must be an integer, got string"},
		{"intro text type", "[general]\nsummaryIntroText = 5\n", "[general] summaryIntroText must be a string, got int64"},
		{"size negative", "[general]\nmaxFileSize = -5\n", "[general] maxFileSize must be >= 0, got -5"},
		{"summary negative", "[general]\nsummaryMaxIssuesBeforeTruncation = -5\n", "[general] summaryMaxIssuesBeforeTruncation must be >= 0, got -5"},
		{"group negative", "[general]\nsummaryMinGroupSizeForTruncation = -5\n", "[general] summaryMinGroupSizeForTruncation must be >= 0, got -5"},
		{"general not a table", "general = 5\n", "[general] must be a table"},
		{"server count type", "[server]\nperIPRequestsPerHour = \"4\"\n", "[server] perIPRequestsPerHour must be an integer, got string"},
		{"server address type", "[server]\nlistenAddress = 123\n", "[server] listenAddress must be a string, got int64"},
		{"server log type", "[server]\nlogClientIP = \"true\"\n", "[server] logClientIP must be a boolean, got string"},
		{"server proxies type", "[server]\ntrustedProxies = \"10.0.0.0/8\"\n", "[server] trustedProxies must be an array of strings, got string"},
		{"server proxies element", "[server]\ntrustedProxies = [1, 2]\n", "[server] trustedProxies must be an array of strings, got a int64 element"},
		{"smtp port type", "[server.smtp]\nport = \"25\"\n", "[server.smtp] port must be an integer, got string"},
		{"smtp host type", "[server.smtp]\nhost = 25\n", "[server.smtp] host must be a string, got int64"},
		{"smtp to type", "[server.smtp]\nto = \"admin@example.org\"\n", "[server.smtp] to must be an array of strings, got string"},
		{"local depth type", "[collector.LocalCollector]\nattrs = {maxFolderDepth = \"2\"}\n", "[collector.LocalCollector] attrs: maxFolderDepth must be an integer, got string"},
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

	t.Run("all faults in one load", func(t *testing.T) {
		_, err := loadTOML(t, "rule = 5\n[general]\nmaxFileSize = -1\nsummaryIntroText = 5\n[server.smtp]\nport = \"25\"\n[operation.main]\ncollector = 5\n")
		if err == nil {
			t.Fatal("expected a load error")
		}
		for _, want := range []string{"maxFileSize", "summaryIntroText", "[server.smtp] port", "[[rule]] must be an array of tables, got int64", "[operation.main] collector"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("aggregated error must name %s: %v", want, err)
			}
		}
	})
}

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

func TestCKANConfigValidate(t *testing.T) {
	full := func() CKANConfig {
		return CKANConfig{URL: "https://ckan.example.org", StoragePath: "/srv/ckan/storage"}
	}
	if cc := full(); cc.Validate() != nil {
		t.Fatalf("expected a valid config, got %v", cc.Validate())
	}
	var none *CKANConfig
	if err := none.Validate(); err == nil || !strings.Contains(err.Error(), "CkanCollector configuration is missing") {
		t.Errorf("err = %v, want the missing section named", err)
	}
	for _, tc := range []struct {
		name    string
		mutate  func(c *CKANConfig)
		wantSub string
	}{
		{"empty url", func(c *CKANConfig) { c.URL = " " }, "url"},
		{"missing token", func(c *CKANConfig) { c.missing = []string{"token"} }, "token"},
		{"missing verify", func(c *CKANConfig) { c.missing = []string{"verify"} }, "verify"},
		{"empty storage path", func(c *CKANConfig) { c.StoragePath = "  " }, "ckan_storage_path"},
		{"filesystem root", func(c *CKANConfig) { c.StoragePath = "/" }, "absolute path below the filesystem root"},
		{"relative storage path", func(c *CKANConfig) { c.StoragePath = "srv/ckan" }, "absolute path below the filesystem root"},
	} {
		cc := full()
		tc.mutate(&cc)
		if err := cc.Validate(); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("%s: err = %v, want it to name %q", tc.name, err, tc.wantSub)
		}
	}
}

func TestSecretsTimeoutWithinRequestBudget(t *testing.T) {
	rule := func(name string, timeouts ...string) string {
		doc := "[[rule]]\nname = \"" + name + "\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n"
		for _, n := range timeouts {
			doc += "[[rule.params]]\ntimeoutSeconds = " + n + "\n"
		}
		return doc
	}
	for _, tc := range []struct {
		name, budget, rules string
		ok                  bool
	}{
		{"timeout over budget", "60", rule("s", "120"), false},
		{"timeout equal to the budget", "120", rule("s", "120"), true},
		{"no secrets rule", "60", "", true},
		{"first of two rules over budget", "60", rule("a", "120") + rule("b", "30"), false},
		{"first of two parameter sets over budget", "60", rule("s", "120", "30"), false},
		{"no timeout runs the default, over budget", "60", rule("s"), false},
		// A declared 0 is not the default; Bind refuses the value itself later.
		{"zero timeout is declared", "60", rule("s", "0"), true},
	} {
		_, err := loadTOML(t, "[server]\nrequestTimeoutSeconds = "+tc.budget+"\n"+tc.rules)
		if tc.ok && err != nil {
			t.Errorf("%s: expected the config to load, got: %v", tc.name, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "timeoutSeconds")) {
			t.Errorf("%s: want a load error naming timeoutSeconds, got %v", tc.name, err)
		}
	}
}
