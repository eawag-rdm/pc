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
type PlanEntry struct {
	Def   *CheckType
	Batch *Batch
	Rules []*BoundRule
}

// Plan is the compiled rule set, per dispatch scope. It is immutable once
// built, so workers read it without locks. It is passed explicitly and never
// stored in config.Config.
type Plan struct {
	scopes [numScopes][]PlanEntry

	// limits are the scan limits, resolved once from [general] by Compile;
	// every batch of the plan carries the same.
	limits config.Limits

	rules map[string]model.RuleInfo

	// junkFiles and junkMembers are the junk tests (junkTest) of the file and
	// the archive-file-list scope; nil finds no junk.
	junkFiles, junkMembers *junkTest

	// onBegin, when set, is handed every Session Begin starts: a test seam
	// for tests, set before the plan's first run.
	onBegin func(*Session)
}

// NewPlan builds a plan from ready-made entries, for tests only. Never use it
// on a plan Compile returned: workers read plans without locks.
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

// RuleInfo returns the data of each enabled declared rule by rule name. A
// synthesized default rule has no entry. The map is a fresh copy, nil when
// the plan has no declared rule.
func (p *Plan) RuleInfo() map[string]model.RuleInfo {
	if len(p.rules) == 0 {
		return nil
	}
	return maps.Clone(p.rules)
}

// Compile turns the configured rules into the plan the engine dispatches.
// Disabled rules are validated too; only enabled ones enter the plan. All load
// errors are joined.
func Compile(cfg *config.Config, reg Registry) (*Plan, error) {
	if err := checkInputs(cfg, reg); err != nil {
		return nil, err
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
		priority, err := rulePriority(spec)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", spec.Name, err))
		}
		if err := plan.compileRule(spec, priority, reg, general); err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", spec.Name, err))
		}
	}
	errs = append(errs, plan.buildMergeNodes()...)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	plan.buildMemberAdmission()
	plan.junkFiles = newJunkTest(plan.scopes[ScopeFile])
	plan.junkMembers = newJunkTest(plan.scopes[ScopeArchiveFileList])
	return plan, nil
}

// checkInputs refuses what would compile to a plan that lies. A nil config is a caller
// bug (a made-up empty one would scan nothing); a zero Registry{} would report every
// package clean and the server would cache that; [general] carries the scan bounds.
func checkInputs(cfg *config.Config, reg Registry) error {
	if cfg == nil {
		return errors.New("config must not be nil")
	}
	if reg.len() == 0 {
		return errors.New("check registry has no definitions (an empty plan would report every package clean)")
	}
	if cfg.General == nil {
		return errors.New("config section [general] is required (it carries the scan and memory limits)")
	}
	return nil
}

// rulePriority parses the rule's priority, the default when it names none. It does not
// depend on the rest of the rule, so Compile joins its fault with theirs.
func rulePriority(spec config.RuleSpec) (model.Priority, error) {
	if spec.Priority == "" {
		return model.DefaultPriority, nil
	}
	return model.ParsePriority(spec.Priority)
}

// compileRule validates one rule and, when it is enabled, files it under each of its scopes.
// An unknown check is refused here too: ruleSpecs filtered those, hand-built spec lists not.
func (p *Plan) compileRule(spec config.RuleSpec, priority model.Priority, reg Registry, general *config.GeneralConfig) error {
	def, known := reg.lookup(spec.Check)
	if !known {
		return fmt.Errorf("unknown check %q", spec.Check)
	}
	scopes, err := ruleScopes(spec, def)
	if err != nil {
		return err
	}
	if err := contradictorySelector(spec); err != nil {
		return err
	}
	bound, selectors, err := bindWithSelectors(spec, def, scopes, general)
	if err != nil {
		return err
	}
	declared := !strings.HasPrefix(spec.Name, config.DefaultRulePrefix)
	if !declared {
		// A default rule names no config an operator wrote: untagged findings, decided here, not in tag.
		bound.Rules = nil
	}
	if !spec.Enabled {
		return nil
	}
	if declared {
		if p.rules == nil {
			p.rules = make(map[string]model.RuleInfo)
		}
		p.rules[spec.Name] = model.RuleInfo{Message: spec.Message, Priority: priority}
	}
	p.addPerScope(def, bound, scopes, selectors)
	return nil
}

// bindWithSelectors binds the rule's parameters and compiles its selectors once per rule: neither
// depends on the scope, and a bind per scope would report every parameter fault once per
// scope. The selectors come back with one placement per scope.
func bindWithSelectors(spec config.RuleSpec, def CheckType, scopes []Scope, general *config.GeneralConfig) (*BoundRule, []ruleSelectors, error) {
	bound, err := def.Bind(spec, general)
	if err != nil {
		return nil, nil, err
	}
	selectors, err := compileRuleSelectors(spec, scopes)
	if err != nil {
		return nil, nil, err
	}
	return bound, selectors, nil
}

// addPerScope files one copy of the bound rule per scope, sharing its closures: each
// scope carries its own selectors, and nothing in a bound rule reads itself.
func (p *Plan) addPerScope(def CheckType, bound *BoundRule, scopes []Scope, selectors []ruleSelectors) {
	for i, scope := range scopes {
		scoped := *bound
		scoped.setSelectors(selectors[i])
		p.add(scope, def, &scoped)
	}
}

// ruleScopes resolves the scopes a rule serves: the ones it names, or - through
// defaultScopes - the check's own when it names none.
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
// because exclude wins.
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
// pre-filter the iterator runs and whether the per-rule member gates still have
// to run behind it.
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

// mergedScopes are the scopes that acquire once per (file, check) and share
// that acquisition among the matching rules. The repository scope is not one:
// each rule gets its own narrowed file set.
var mergedScopes = [...]Scope{ScopeFile, ScopeArchiveFileList, ScopeArchiveMember}

// buildMergeNodes records, on every entry of the merged scopes, the entry's
// rules folded into one pass over deduplicated units. It runs after every rule
// is compiled, so its faults join the rules' own in the same load.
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

// mergeUnits folds one entry's rules into its merge node, each unit new or a contributor bit on an equal one.
func mergeUnits(rules []*BoundRule) (*mergeNode, error) {
	if len(rules) > config.MergedRulesMax {
		return nil, fmt.Errorf("%d rules exceed the %d one check may hold in one scope", len(rules), config.MergedRulesMax)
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
	// Attribution is interned once all contributors are known, so findings share one tagged slice.
	for i := range node.units {
		u := &node.units[i]
		u.single = make([][]string, len(rules))
		for j := range rules {
			if u.mask&(1<<j) != 0 {
				u.single[j] = rules[j].Rules
			}
		}
		if bits.OnesCount64(u.mask) == 1 {
			// One contributor: its own interned names; nil for a default rule keeps its findings untagged.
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

// find returns the index of the unit these parameters already bound, or -1.
// An unkeyed unit merges with nothing: folding two would drop findings.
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
