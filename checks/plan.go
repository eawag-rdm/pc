package checks

import (
	"errors"
	"fmt"
	"maps"
	"math/bits"
	"slices"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// PlanEntry pairs one check with bound rules: in the Plan, every rule of that
// scope which names the check; in a work item, the ones that matched the file.
// Def and Batch are POINTERS into the Plan, which owns both and outlives every
// work item - a work item is built per file, and copying a CheckType into each
// one costs more than the selection pass it belongs to.
type PlanEntry struct {
	Def   *CheckType
	Batch *Batch
	Rules []*BoundRule
}

// pairScansDiffer reports whether rules a and b of this entry drive at least one
// scan the other does not. Rules that bound the same parameter set share every
// unit, so a file both admit yields ONE finding naming both - there is nothing
// for an overlap notice to warn about. Rules whose parameters differ each keep a
// unit the other does not, and a file both admit can be reported twice. A rule
// that bound no unit at all - an empty keyword list binds none - drives no scan,
// and what runs no scan can double nothing.
//
// a and b are positions in Rules, the same ones the rule report indexes
// its marks by: rule i contributed the units whose mask carries 1<<i.
func (e PlanEntry) pairScansDiffer(a, b int) bool {
	if e.Batch == nil || e.Batch.merged == nil {
		// In a Compile-built plan that is the unmerged scope - repository -
		// which hands every rule its own pass, so any two of them scan
		// separately. An entry assembled by hand (NewPlan) can carry neither,
		// and a diagnostic is the wrong place to panic over a wiring bug.
		return true
	}
	merged := e.Batch.merged
	pair := uint64(1)<<a | uint64(1)<<b
	// contributed collects the two bits that drive any scan at all, sole the
	// ones that drive a scan the other does not.
	var contributed, sole uint64
	for i := range merged.units {
		shared := merged.units[i].mask & pair
		contributed |= shared
		if shared != 0 && shared != pair {
			sole |= shared
		}
	}
	return contributed == pair && sole != 0
}

// Plan is the compiled rule set, per dispatch scope. It is built once at
// startup by each frontend, hard-failing on error, and is immutable afterwards,
// so every worker reads it without locking. It is carried explicitly - it never
// lives in config.Config, which the server copies per request.
type Plan struct {
	scopes [numScopes][]PlanEntry

	// limits are the scan limits, resolved once from [general] by Compile;
	// every batch of the plan carries the same.
	limits config.Limits

	// rules is each enabled declared rule's own data, by rule name.
	rules map[string]RuleInfo

	// junkFiles and junkMembers decide which folders are junk - at the top
	// level and inside archives - from the IsValidName rules of the file and
	// the archive-file-list scope: what lies below a junk folder is left out
	// of every check. nil finds no junk.
	junkFiles, junkMembers *junkTest

	// onBegin, when set, is handed every Session Begin starts: a test seam
	// (export_test.go), set before the plan's first run.
	onBegin func(*Session)
}

// NewPlan builds a plan from ready-made entries. It is the only writer outside
// Compile, and a TEST SEAM: it exists so a dispatch test can drive a synthetic
// plan without a config. Nothing may call it on a plan Compile has returned -
// the workers read one locklessly, so a plan is immutable once it is out.
func NewPlan(entries map[Scope][]PlanEntry) *Plan {
	plan := newPlan(&config.GeneralConfig{})
	for scope, scoped := range entries {
		plan.scopes[scope] = scoped
	}
	return plan
}

// newPlan returns an empty plan with the scan limits of general resolved.
func newPlan(general *config.GeneralConfig) *Plan {
	return &Plan{limits: general.Limits()}
}

// add files one bound rule under its check, keeping one entry per check so the
// invocation unit stays (file, check) with that check's rules batched. The
// entry owns the check definition and the batch its rules share.
func (p *Plan) add(scope Scope, ct CheckType, rule *BoundRule) {
	entries := p.scopes[scope]
	for i := range entries {
		if entries[i].Def.Name == ct.Name {
			entries[i].Rules = append(entries[i].Rules, rule)
			return
		}
	}
	owned := ct
	p.scopes[scope] = append(entries, PlanEntry{
		Def:   &owned,
		Batch: &Batch{limits: p.limits},
		Rules: []*BoundRule{rule},
	})
}

// RuleInfo is a declared rule's own data, which the outputs show with its
// findings.
type RuleInfo struct {
	Message  string         // explains the rule's findings; empty: none
	Priority model.Priority // as configured, else model.DefaultPriority
}

// RuleInfo returns the data of each enabled declared rule by rule name. A
// synthesized default rule has no entry. The map is a fresh copy, nil when
// the plan has no declared rule.
func (p *Plan) RuleInfo() map[string]RuleInfo {
	if len(p.rules) == 0 {
		return nil
	}
	return maps.Clone(p.rules)
}

// scope returns the bound rules of one dispatch scope, grouped by check. It is
// for inspection - the rule report, tests; a run dispatches Session.scope,
// whose batches carry the run.
func (p *Plan) scope(s Scope) []PlanEntry {
	return p.scopes[s]
}

// Compile turns the configured rules into the plan the engine dispatches. It is
// the boot gate for the whole rule surface: ruleSpecs assembles the specs
// ([[rule]] sections and synthesized defaults - refusing a config silent about
// the anchored checks), every rule's parameters are bound and its selectors
// compiled - DISABLED rules included, so a config the checks could not honour
// fails at load, not on the day a rule is re-enabled; an enabled rule also fails
// when the host lacks what it runs (the secret scanner). Only enabled rules enter
// the plan. Every load error is aggregated and named with its rule, so a config
// author is told all of them at once rather than one per run.
//
// A bad include/exclude pattern is reported as a *config.SelectorError, which
// errors.As pulls out of the aggregate - callers that want the faulty patterns
// rather than the message can match on it.
func Compile(cfg *config.Config, reg Registry) (*Plan, error) {
	// A nil config is a caller bug, not a plan: dereferencing it below would
	// panic, and a fabricated empty config would scan nothing.
	if cfg == nil {
		return nil, errors.New("config must not be nil")
	}
	// A zero-value Registry{} is constructible anywhere and would compile to a
	// plan with no entries: every package scans clean and the server caches
	// that as authoritative. An empty registry is a load error, not a plan.
	if reg.len() == 0 {
		return nil, errors.New("check registry has no definitions (an empty plan would report every package clean)")
	}
	// [general] carries the scan bounds every acquisition reads, so a missing
	// section is a load error, not a fabricated default.
	if cfg.General == nil {
		return nil, errors.New("config section [general] is required (it carries the scan and memory limits)")
	}
	general := cfg.General

	var errs []error
	specs, err := ruleSpecs(cfg, reg)
	if err != nil {
		errs = append(errs, err)
	}

	plan := newPlan(general)
	named := make(map[string]struct{}, len(specs))
	for _, spec := range specs {
		if _, duplicate := named[spec.Name]; duplicate {
			errs = append(errs, fmt.Errorf("rule %q: duplicate rule name", spec.Name))
			continue
		}
		named[spec.Name] = struct{}{}
		// Independent of the rest of the rule, so its fault joins theirs.
		priority := model.DefaultPriority
		if spec.Priority != "" {
			var err error
			if priority, err = model.ParsePriority(spec.Priority); err != nil {
				errs = append(errs, fmt.Errorf("rule %q: %w", spec.Name, err))
			}
		}
		def, known := reg.lookup(spec.Check)
		if !known {
			// ruleSpecs filtered unknown checks already; hand-built spec lists
			// get the same verdict.
			errs = append(errs, fmt.Errorf("rule %q: unknown check %q", spec.Name, spec.Check))
			continue
		}
		scopes, err := ruleScopes(spec, def)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", spec.Name, err))
			continue
		}
		if err := contradictorySelector(spec); err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", spec.Name, err))
			continue
		}
		// Bind ONCE per rule: the parameters do not depend on the scope, and a
		// per-scope bind would report every parameter fault once per scope.
		bound, err := def.Bind(spec, general)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", spec.Name, err))
			continue
		}
		declared := !strings.HasPrefix(spec.Name, config.DefaultRulePrefix)
		if !declared {
			// A synthesized default rule names no configuration an operator
			// wrote and its findings are rendered to end users, so they stay
			// untagged. Decided ONCE here rather than per message in tag.
			bound.Rules = nil
		}
		// Selectors likewise compile ONCE per rule; the result carries one
		// placement per scope.
		selectors, err := compileRuleSelectors(spec, scopes)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", spec.Name, err))
			continue
		}
		if spec.Enabled && declared {
			if plan.rules == nil {
				plan.rules = make(map[string]RuleInfo)
			}
			plan.rules[spec.Name] = RuleInfo{Message: spec.Message, Priority: priority}
		}
		for i, scope := range scopes {
			// Validated like any other rule, but a disabled rule stays out of
			// the plan.
			if !spec.Enabled {
				continue
			}
			// One copy per scope, sharing the bound closures: each scope carries
			// its own selectors, and nothing in a bound rule reads itself.
			scoped := *bound
			scoped.setSelectors(selectors[i])
			plan.add(scope, def, &scoped)
		}
	}
	// Merging is a post-pass over the finished plan, so its faults join the
	// rules' own: a config author is told about a check that outgrew the merge
	// mask beside whatever else the load found.
	errs = append(errs, plan.buildMergeNodes()...)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	plan.buildMemberAdmission()
	plan.buildJunkTests()
	return plan, nil
}

// buildJunkTests records the junk tests of the plan, and hands the archive
// one to every entry's batch: every archive walk asks it.
func (p *Plan) buildJunkTests() {
	p.junkFiles = newJunkTest(p.scopes[ScopeFile])
	p.junkMembers = newJunkTest(p.scopes[ScopeArchiveFileList])
	junk := p.junkMembers.walkTest()
	for _, entries := range p.scopes {
		for i := range entries {
			entries[i].Batch.junk = junk
		}
	}
}

// ruleScopes resolves the scopes a rule serves: the ones it names, or - through
// defaultScopes - the check's own when it names none. It is the ONE reading of
// a declared scope list: Compile plans by it and the duplicate refusal takes a
// rule's identity under it, so a name no scope answers to cannot be a load
// error on one path and a silent omission on the other. A scope the check does
// not support is a load error, and so is a scope named twice - the rule would
// be added to that scope's plan twice, doubling its findings.
func ruleScopes(spec config.RuleSpec, ct CheckType) ([]Scope, error) {
	if len(spec.Scope) == 0 {
		return defaultScopes(ct), nil
	}
	scopes := make([]Scope, 0, len(spec.Scope))
	for _, name := range spec.Scope {
		scope, err := parseScope(name)
		if err != nil {
			return nil, err
		}
		if !ct.Scopes.has(scope) {
			return nil, fmt.Errorf("check %q does not support scope %q", spec.Check, name)
		}
		if slices.Contains(scopes, scope) {
			return nil, fmt.Errorf("scope %q is declared twice", name)
		}
		scopes = append(scopes, scope)
	}
	return scopes, nil
}

// contradictorySelector implements the honest subset of include/exclude
// contradiction detection: an identical pattern in both lists can never match,
// because exclude wins. Full regex intersection is undecidable, and a
// recognizer for "exclude matches everything" could only ever spell out a
// handful of its infinitely many forms, so the rest is the run-scoped
// dead-rule report's job.
func contradictorySelector(spec config.RuleSpec) error {
	for _, excluded := range spec.Exclude {
		for _, included := range spec.Include {
			if included == excluded {
				return fmt.Errorf("%q is in include AND exclude; exclude wins, so the rule can never match it", included)
			}
		}
	}
	return nil
}

// buildMemberAdmission records, on every archive-member entry, the member
// pre-filter the iterator runs and whether the per-rule member gates still
// have to run behind it. The decision is memberAdmission's, made over the WHOLE
// plan and recorded on the entry: it describes what the iterator was given,
// which the rules matching one archive cannot tell.
func (p *Plan) buildMemberAdmission() {
	entries := p.scopes[ScopeArchiveMember]
	var rules []*BoundRule
	for _, entry := range entries {
		rules = append(rules, entry.Rules...)
	}
	if len(rules) == 0 {
		return
	}
	admit, perRule := memberAdmission(rules)
	for i := range entries {
		entries[i].Batch.admit = admit
		entries[i].Batch.perRule = perRule
	}
}

// mergedScopes are the dispatch scopes whose entries are merged: the ones that
// acquire ONCE per (file, check) and hand that acquisition to every rule that
// matched the file, which is exactly what a shared unit set can serve. The
// archive-member scope is among them: its member gate decides per MEMBER, which
// the walk folds into the contributor mask of the member in hand rather than
// into the node.
//
// The repository scope is out because each of its rules is handed a file set
// narrowed by its own selector - the one thing a merged pass would have to
// share.
var mergedScopes = [...]Scope{ScopeFile, ScopeArchiveFileList, ScopeArchiveMember}

// buildMergeNodes records, on every entry of the merged scopes, the entry's
// rules folded into one pass over deduplicated units.
//
// Rule i of the entry becomes bit 1<<i - the same i the rule report
// indexes its per-rule marks by, so the ENTRY'S RULE LIST STAYS AS COMPILED:
// nothing here reorders it, filters it or renumbers it, and the node is a
// sibling structure that only references it.
func (p *Plan) buildMergeNodes() []error {
	var errs []error
	for _, scope := range mergedScopes {
		entries := p.scopes[scope]
		for i := range entries {
			node, err := mergeUnits(entries[i].Rules)
			if err != nil {
				errs = append(errs, fmt.Errorf("check %q (scope %s): %w", entries[i].Def.Name, scope, err))
				continue
			}
			entries[i].Batch.merged = node
		}
	}
	return errs
}

// maxMergedRules is what one entry's contributor mask holds. Past it the load
// fails rather than falling back to a per-rule pass: an untested second loop on
// the acquisition's hot path is worse than a refusal a config author can read,
// and no configuration comes near 64 rules of ONE check in ONE scope.
const maxMergedRules = 64

// mergeUnits folds one entry's rules into its merge node: every rule's units in
// declared order, each either a new unit or a contributor bit on the unit whose
// parameters it repeats. It also stamps each rule with its bit.
func mergeUnits(rules []*BoundRule) (*mergeNode, error) {
	if len(rules) > maxMergedRules {
		return nil, fmt.Errorf("%d rules exceed the %d one check may hold in one scope", len(rules), maxMergedRules)
	}
	node := &mergeNode{trivial: len(rules) == 1}
	for i, rule := range rules {
		rule.bit = 1 << i
		for _, u := range rule.units {
			if j := node.find(u.key); j >= 0 {
				node.units[j].mask |= rule.bit
				continue
			}
			u.mask = rule.bit
			node.units = append(node.units, u)
		}
	}
	// Attribution is interned once every contributor of a unit is known, so a
	// finding is tagged with a slice built here rather than one per message.
	for i := range node.units {
		u := &node.units[i]
		u.single = make([][]string, len(rules))
		for j := range rules {
			if u.mask&(1<<j) != 0 {
				u.single[j] = rules[j].Rules
			}
		}
		if bits.OnesCount64(u.mask) == 1 {
			// One contributor: its own interned names, nil for a synthesized
			// default rule - which is how a default's findings stay untagged.
			u.names = u.single[bits.TrailingZeros64(u.mask)]
			continue
		}
		names := make([]string, 0, bits.OnesCount64(u.mask))
		for rest := u.mask; rest != 0; rest &= rest - 1 {
			names = append(names, u.single[bits.TrailingZeros64(rest)]...)
		}
		u.names = names
	}
	return node, nil
}

// find returns the index of the unit these parameters already bound, or -1. A
// unit that binds no key merges with nothing: every bind that emits one sets a
// key, and folding two unkeyed units into one would silently drop a check's
// findings.
func (m *mergeNode) find(key any) int {
	if key == nil {
		return -1
	}
	for i := range m.units {
		if m.units[i].key == key {
			return i
		}
	}
	return -1
}
