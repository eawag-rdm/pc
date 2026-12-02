package checks

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"

	"github.com/eawag-rdm/pc/config"
)

// This file owns the path from declared rules to bindable specs and compiled
// selectors.

// anchoredChecks must each be DECLARED or the load fails: these checks'
// parameters are load-bearing enough that a config silent about them is a
// mistake, not a default. Every other check synthesizes a default rule.
var anchoredChecks = []string{"IsFreeOfKeywords", "IsValidName", "HasReadme"}

// AnchoredChecks returns, as a copy, the checks that must be explicitly
// configured for a config to load.
func AnchoredChecks() []string {
	return append([]string(nil), anchoredChecks...)
}

// ruleSpecs assembles the rule specs of one config in the registry's declared
// order: a check's [[rule]] sections, else a synthesized default. The specs are
// returned beside a non-nil error.
func ruleSpecs(cfg *config.Config, reg Registry) ([]config.RuleSpec, error) {
	var errs []error
	byCheck := make(map[string][]config.RuleSpec, len(cfg.Rules))
	for _, rule := range cfg.Rules {
		if _, known := reg.lookup(rule.Check); !known {
			errs = append(errs, fmt.Errorf("rule %q: unknown check %q", rule.Name, rule.Check))
			continue
		}
		byCheck[rule.Check] = append(byCheck[rule.Check], rule)
	}

	specs := make([]config.RuleSpec, 0, reg.len()+len(cfg.Rules))
	tocSynthesized := false
	for _, def := range reg.checkDefs() {
		rules, present := byCheck[def.Name]
		switch {
		case present:
			// "What counts as the readme" must have exactly one definition; a
			// second HasReadme rule would declare a second one, switched off
			// today or not.
			if def.Name == "HasReadme" && len(rules) > 1 {
				errs = append(errs, fmt.Errorf("check %q allows exactly one rule (it defines what counts as the readme), got %d", def.Name, len(rules)))
			}
			// The refused rules are assembled anyway, so their other faults are
			// reported in the same load.
			errs = append(errs, duplicateRuleErrors(rules, def)...)
			errs = append(errs, duplicateParamsSiblingErrors(rules, def)...)
			// Within one rule the same question is whether a [[rule.params]]
			// group is declared twice, which buys that rule the duplicate scan a
			// sibling would have bought it.
			for _, rule := range rules {
				if first, again, ok := repeatsParams(rule); ok {
					errs = append(errs, fmt.Errorf("check %q: rule %q declares [[rule.params]] group %d again as group %d; remove one", def.Name, rule.Name, first+1, again+1))
				}
			}
			specs = append(specs, rules...)
		case slices.Contains(anchoredChecks, def.Name):
			errs = append(errs, fmt.Errorf("check %q is not configured: declare a [[rule]] for it", def.Name))
		default:
			if def.Name == "ReadMeContainsTOC" {
				tocSynthesized = true
			}
			specs = append(specs, defaultRuleSpec(def.Name))
		}
	}
	errs = append(errs, shareReadmeNames(specs, tocSynthesized)...)
	return specs, errors.Join(errs...)
}

// duplicateRuleErrors refuses a check's rules that differ only in their name.
func duplicateRuleErrors(rules []config.RuleSpec, ct CheckType) []error {
	identities := make([]ruleIdentity, len(rules))
	resolved := make([]bool, len(rules))
	for i, rule := range rules {
		scopes, err := ruleScopes(rule, ct)
		if err != nil {
			// An unresolved scope list gives no identity to compare; Compile
			// reports the ruleScopes error.
			continue
		}
		identities[i], resolved[i] = ruleIdentityOf(rule, scopes), true
	}
	var errs []error
	for j := 1; j < len(identities); j++ {
		if !resolved[j] {
			continue
		}
		// An unresolved i needs no guard of its own: its identity is the zero
		// value, which no resolved identity equals - Check is the check's name
		// and Scope a non-nil slice.
		for i := 0; i < j; i++ {
			if reflect.DeepEqual(identities[i], identities[j]) {
				note := ""
				if rules[i].Priority != rules[j].Priority {
					note = " (a different priority does not make a rule distinct)"
				}
				errs = append(errs, fmt.Errorf("rule %q: resolves to the same rule as %q%s; remove one", rules[j].Name, rules[i].Name, note))
				break
			}
		}
	}
	return errs
}

// ruleIdentity is what makes two rules of one check the same rule: every
// declared field that does work. Name, Message and Priority are not part of it.
type ruleIdentity struct {
	Check      string
	Scope      []string // resolved and sorted: a set, not a declaration order
	Enabled    bool
	IgnoreCase bool
	Include    []string
	Exclude    []string
	Params     []map[string]interface{}

	// NameSubject and PathSubject are the rule's subject reading per scope
	// class, each set only where the rule's scopes read it.
	NameSubject string
	PathSubject string
}

// ruleIdentityOf reads one declared spec into its identity key: empty equals
// omitted, scopes are resolved and sorted, the subject is read per scope class.
func ruleIdentityOf(spec config.RuleSpec, scopes []Scope) ruleIdentity {
	id := ruleIdentity{
		Check:      spec.Check,
		Enabled:    spec.Enabled,
		IgnoreCase: spec.IgnoreCase,
	}
	if len(spec.Include) > 0 {
		id.Include = spec.Include
	}
	if len(spec.Exclude) > 0 {
		id.Exclude = spec.Exclude
	}
	if len(spec.Params) > 0 {
		id.Params = spec.Params
	}
	names := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		names = append(names, scope.String())
	}
	sort.Strings(names)
	id.Scope = names
	// The scopes are walked over the same switch compileRuleSelectors compiles
	// by, so the key records the reading each of them is actually gated on.
	declared, resolved := declaredSubject(spec), resolvedSubject(spec, scopes)
	for _, scope := range scopes {
		switch scope {
		case ScopeArchiveMember, ScopeRepository:
			id.PathSubject = resolved
		default:
			id.NameSubject = declared
		}
	}
	return id
}

// defaultScopes returns the scopes a rule serves when it declares none: the
// check's own, in dispatch order.
func defaultScopes(ct CheckType) []Scope {
	var scopes []Scope
	for scope := Scope(0); scope < numScopes; scope++ {
		if ct.Scopes.has(scope) {
			scopes = append(scopes, scope)
		}
	}
	return scopes
}

// resolvedSubject is the subject a rule addresses over the given scopes: the
// declared one, else "path" where they include archive-member or repository,
// else "name".
func resolvedSubject(spec config.RuleSpec, scopes []Scope) string {
	if spec.Subject != "" {
		return spec.Subject
	}
	if slices.Contains(scopes, ScopeArchiveMember) || slices.Contains(scopes, ScopeRepository) {
		return "path"
	}
	return "name"
}

// declaredSubject is the reading every scope but the archive-member and
// repository ones compiles from: the rule's own subject, defaulted through
// config.ParseSubject rather than restated here.
func declaredSubject(spec config.RuleSpec) string {
	subject, _ := config.ParseSubject(spec.Subject)
	return subject.String()
}

// duplicateParamsSiblingErrors refuses one check's rules that bind the same
// parameters where they gate the same strings (same scope, same subject).
func duplicateParamsSiblingErrors(rules []config.RuleSpec, ct CheckType) []error {
	gates := make([]ruleGate, len(rules))
	for i, rule := range rules {
		// An unresolved rule meets nothing; Compile reports the ruleScopes
		// error.
		scopes, err := ruleScopes(rule, ct)
		if err != nil {
			continue
		}
		gates[i] = ruleGate{scopes: scopes, name: declaredSubject(rule), path: resolvedSubject(rule, scopes)}
	}
	var errs []error
	for i, rule := range rules {
		for j := i + 1; j < len(rules); j++ {
			if !gates[i].meets(gates[j]) || !bindsSameParams(rule, rules[j]) {
				continue
			}
			// bindsSameParams pairs a rule declaring no group only with another
			// one, so one side decides which of the two the message is about.
			if len(rule.Params) == 0 {
				errs = append(errs, fmt.Errorf("check %q: rules %q and %q both drive its only scan (no parameters declared); one rule per scope", ct.Name, rule.Name, rules[j].Name))
				continue
			}
			errs = append(errs, fmt.Errorf("check %q: rules %q and %q bind the same parameters at the same scope; one rule per parameter set", ct.Name, rule.Name, rules[j].Name))
		}
	}
	return errs
}

// bindsSameParams reports whether two rules share a parameter group (or both
// have none) under one case folding.
func bindsSameParams(a, b config.RuleSpec) bool {
	if a.IgnoreCase != b.IgnoreCase {
		return false
	}
	if len(a.Params) == 0 || len(b.Params) == 0 {
		return len(a.Params) == 0 && len(b.Params) == 0
	}
	for _, groupA := range a.Params {
		for _, groupB := range b.Params {
			if reflect.DeepEqual(groupA, groupB) {
				return true
			}
		}
	}
	return false
}

// repeatsParams reports the first [[rule.params]] group one rule declares
// twice: the index of the group repeated and of the copy repeating it, which is
// what the operator has to find in a rule holding several groups.
func repeatsParams(spec config.RuleSpec) (first, again int, ok bool) {
	for i := 1; i < len(spec.Params); i++ {
		for j := 0; j < i; j++ {
			if reflect.DeepEqual(spec.Params[j], spec.Params[i]) {
				return j, i, true
			}
		}
	}
	return 0, 0, false
}

// ruleGate is what one rule of a compared pair gates on: the scopes it serves
// and its subject reading per scope CLASS.
type ruleGate struct {
	scopes []Scope
	name   string // read at every scope but the archive-member and repository ones
	path   string // read at the archive-member and repository scopes
}

// meets reports whether two rules gate the same strings anywhere: a scope both
// serve, over the subject each of them reads there. The scopes are walked over
// the same switch compileRuleSelectors compiles by.
func (g ruleGate) meets(other ruleGate) bool {
	for _, scope := range g.scopes {
		if !slices.Contains(other.scopes, scope) {
			continue
		}
		switch scope {
		case ScopeArchiveMember, ScopeRepository:
			if g.path == other.path {
				return true
			}
		default:
			if g.name == other.name {
				return true
			}
		}
	}
	return false
}

// shareReadmeNames makes every ReadMeContainsTOC spec read the parameters of
// the one enabled HasReadme rule; parameters on a TOC rule are refused.
func shareReadmeNames(specs []config.RuleSpec, tocSynthesized bool) []error {
	var errs []error
	readme := electReadme(specs)
	for i := range specs {
		spec := &specs[i]
		if spec.Check != "ReadMeContainsTOC" {
			continue
		}
		if len(spec.Params) > 0 {
			errs = append(errs, fmt.Errorf("rule %q: ReadMeContainsTOC takes no parameters (what counts as the readme is the HasReadme rule's readme_names)", spec.Name))
			continue
		}
		if readme == nil {
			continue
		}
		spec.Params = readme.Params
		if tocSynthesized {
			spec.Include, spec.Exclude = readme.Include, readme.Exclude
			spec.Subject, spec.IgnoreCase = readme.Subject, readme.IgnoreCase
		}
	}
	return errs
}

// electReadme returns the one enabled HasReadme spec, or nil when none is
// enabled or more than one is declared.
func electReadme(specs []config.RuleSpec) *config.RuleSpec {
	var readme *config.RuleSpec
	declared := 0
	for i := range specs {
		if specs[i].Check != "HasReadme" {
			continue
		}
		declared++
		if specs[i].Enabled {
			readme = &specs[i]
		}
	}
	if declared > 1 {
		return nil
	}
	return readme
}

// defaultRuleSpec synthesizes the default rule of a check no config names,
// under a name outside the operator's namespace.
func defaultRuleSpec(name string) config.RuleSpec {
	return config.RuleSpec{Name: config.DefaultRulePrefix + name, Check: name, Enabled: name != "IsFreeOfSecrets" && name != "IsNotPublisherPDF"}
}

// ruleSelectors is one rule's compiled filters for one scope: the dispatch
// gate, the archive-member gate (nil admits every member), and whether the
// gate's "name" subject means the BASE name of a member path.
type ruleSelectors struct {
	Gate      config.Selector
	Member    *config.Selector
	BaseNames bool
}

// compileRuleSelectors compiles one rule's file filters for the scopes it
// serves; the result is parallel to scopes. An archive-member rule gates
// members, never the container; its undeclared subject is "path".
func compileRuleSelectors(spec config.RuleSpec, scopes []Scope) ([]ruleSelectors, error) {
	sel, err := config.CompileSelector(ruleSelectorSpec(spec, spec.Subject))
	if err != nil {
		return nil, err
	}
	pathSel := sel
	if subject := resolvedSubject(spec, scopes); subject != sel.Subject().String() {
		// The scope set resolves an undeclared subject to one sel was not
		// compiled for, so the scopes that address the path get their own.
		pathSel, err = config.CompileSelector(ruleSelectorSpec(spec, subject))
		if err != nil {
			return nil, err // unreachable: same patterns as above, valid subject
		}
	}
	compiled := make([]ruleSelectors, len(scopes))
	for i, scope := range scopes {
		switch scope {
		case ScopeArchiveMember:
			if !pathSel.Unfiltered() {
				scoped := pathSel
				compiled[i].Member = &scoped
			}
		case ScopeRepository:
			compiled[i].Gate = pathSel
		default:
			compiled[i].Gate = sel
			compiled[i].BaseNames = scope == ScopeArchiveFileList && sel.Subject() == config.SubjectName
		}
	}
	return compiled, nil
}

// ruleSelectorSpec is a rule's SelectorSpec under the given subject.
func ruleSelectorSpec(spec config.RuleSpec, subject string) config.SelectorSpec {
	return config.SelectorSpec{
		Rule:       spec.Name,
		Subject:    subject,
		IgnoreCase: spec.IgnoreCase,
		Include:    spec.Include,
		Exclude:    spec.Exclude,
	}
}

// memberAdmission decides the member pre-filter of a plan's member-scope rules:
// one rule hands over its own selector, several share a union and keep their
// own gates.
func memberAdmission(rules []*BoundRule) (admit *config.Selector, perRule bool) {
	if len(rules) == 0 {
		return nil, false
	}
	if len(rules) == 1 {
		return rules[0].Member, false
	}
	return unionMemberAdmission(rules), true
}

// unionMemberAdmission builds the one pre-filter pass the iterator runs in
// front of several member rules' own gates: the union of their include
// literals, matched over the member PATH.
func unionMemberAdmission(rules []*BoundRule) *config.Selector {
	var include []string
	for _, rule := range rules {
		if rule.Member == nil {
			return nil // admits every member: nothing may be skipped for it
		}
		literals, ok := rule.Member.UnionLiterals()
		if !ok {
			return nil
		}
		for _, literal := range literals {
			include = append(include, regexp.QuoteMeta(literal))
		}
	}
	union, err := config.CompileSelector(config.SelectorSpec{Rule: "archive members", Subject: "path", Include: include})
	if err != nil {
		return nil
	}
	return &union
}
