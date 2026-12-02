package checks

import (
	"context"
	"fmt"
	"math/bits"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// Scope names one of the four dispatch phases.
type Scope uint8

const (
	ScopeFile            Scope = iota // a collected file
	ScopeArchiveFileList              // one entry of an archive's member-name list
	ScopeArchiveMember                // the content of an archive's members
	ScopeRepository                   // the whole collected file set
	numScopes
)

var scopeNames = [numScopes]string{"file", "archive-file-list", "archive-member", "repository"}

func (s Scope) String() string {
	if s < numScopes {
		return scopeNames[s]
	}
	return fmt.Sprintf("scope(%d)", uint8(s))
}

// parseScope maps a declared scope name onto its Scope.
func parseScope(name string) (Scope, error) {
	for i, known := range scopeNames {
		if known == name {
			return Scope(i), nil
		}
	}
	return 0, fmt.Errorf("unknown scope %q (want one of %s)", name, strings.Join(scopeNames[:], ", "))
}

// ScopeSet is the set of scopes a check may serve. A rule may name a subset,
// defaulting to the CheckType's.
type ScopeSet uint8

// ScopesOf builds the set of the given scopes. It is exported so a CheckType
// literal built outside this package (the dispatch tests) can declare its
// scopes.
func ScopesOf(list ...Scope) ScopeSet {
	var set ScopeSet
	for _, s := range list {
		set |= 1 << s
	}
	return set
}

func (s ScopeSet) has(scope Scope) bool { return s&(1<<scope) != 0 }

// CheckType describes one type of check built into pc, such as
// IsFreeOfKeywords: its name, the levels it may run at, how a [[rule]] binds
// its parameters, and the function that runs it.
type CheckType struct {
	// Name is rendered verbatim by every renderer; renaming it changes user-facing output.
	Name   string
	Scopes ScopeSet

	// Bind decodes and type-checks a rule's parameters ONCE, at load, and
	// returns a rule bound to them - so nothing is type-asserted afterwards.
	Bind func(spec config.RuleSpec, general *config.GeneralConfig) (*BoundRule, error)

	// RunFile acquires the file's content once and hands it to every rule that
	// matched it. ctx is observed between members, body entries or chunks at
	// most; a fired ctx returns the messages collected so far.
	RunFile func(ctx context.Context, file model.File, scope Scope, batch *Batch, rules []*BoundRule) []model.Message

	// RunRepository is RunFile's twin for the checks that need the whole file
	// set rather than one file.
	RunRepository func(ctx context.Context, repository model.Repository, batch *Batch, rules []*BoundRule) []model.Message
}

// Batch is the state one (check, scope) plan entry shares across all its rules.
type Batch struct {
	// limits are the scan limits, resolved once at load. The acquisition
	// reads them here rather than from [general] at scan time, so per-rule
	// overrides later are a config-surface change only.
	limits config.Limits

	// admit is the member filter run in front of the per-rule gates; nil admits
	// every member.
	admit *config.Selector

	// perRule says the per-rule member gates must still be consulted after
	// admit, because admit is not one rule's own filter.
	perRule bool

	// merged is the entry's rules folded into one pass over deduplicated units,
	// which every acquisition of a merged scope walks.
	merged *mergeNode

	// junk is the run's archive junk test (junkRun), which the archive walks
	// and the name listing ask. Only a Session's batches carry it; nil finds
	// no junk.
	junk *junkRun

	// run is the analysis run the batch serves, which owns the secrets
	// scan's temp directory. It is nil in the Plan, and in a Session that runs
	// no secrets scan; only the batch copies such a Session serves carry it.
	run *Session

	// logger is the diagnostics of the run the batch serves: every batch copy
	// a Session serves carries it. It is nil in the Plan, which discards.
	logger *model.Logger

	// pool is the run's RAM pool; nil (grants everything) outside a Session.
	pool *parsers.MemoryPool
}

// Logger returns the diagnostics of the run the batch serves; nil (which
// discards) outside a Session. The checks of this package read the field.
func (b *Batch) Logger() *model.Logger { return b.logger }

// unit is one bound parameter set of one rule: the scan of that set alone,
// closed over what the set binds - its matcher and info string, its
// disallowed-name list.
type unit struct {
	// scan scans one acquisition and its shared lowercase copy. body and
	// lowered are borrowed for the call and must not be retained. Archive
	// members pass the zero File.
	scan func(ctx context.Context, file model.File, body, lowered [][]byte) []model.Message

	// keywords is the set a keyword unit binds, zero for every other check:
	// the streamed acquisition collects its matches across chunks and reports
	// them once, as the whole-file scan does.
	keywords keywordSet

	// key is what makes two units of one (check, scope) entry the same unit:
	// the parameters they bound, compared ONCE at graph build and never at scan
	// time.
	key any

	// mask, names and single belong to a merge node's units: the contributing
	// rules' bits (rule i is 1<<i), the attribution when all of them matched,
	// and each rule's own.
	mask   uint64
	names  []string
	single [][]string
}

// unitKeyOf is the one way a unit's key is set: K comparable makes a
// non-comparable key type fail to compile.
func unitKeyOf[K comparable](key K) any { return key }

// attribution is the rule names a finding of this unit carries: hit is the
// contributors that matched this file, and must name at least one of them -
// every walk skips a unit no matched rule contributed.
func (u *unit) attribution(hit uint64) []string {
	if hit == u.mask {
		return u.names
	}
	return u.partialAttribution(hit)
}

// partialAttribution names the subset of a unit's contributors that matched
// this file, when their gates disagree about the file.
func (u *unit) partialAttribution(hit uint64) []string {
	if hit&(hit-1) == 0 {
		return u.single[bits.TrailingZeros64(hit)]
	}
	names := make([]string, 0, bits.OnesCount64(hit))
	for rest := hit; rest != 0; rest &= rest - 1 {
		names = append(names, u.single[bits.TrailingZeros64(rest)]...)
	}
	return names
}

// mergeNode is one plan entry's rules folded into a single pass: its deduplicated
// units, each knowing which rules contributed it. The entry's rule list stays as
// compiled: rule i is bit 1<<i, the index the rule report uses.
type mergeNode struct {
	units []unit

	// trivial says the entry holds exactly one rule - every shipped config's
	// case - so the rules that matched the file need not be folded into a mask:
	// that rule is among them, or the check would not have been dispatched.
	trivial bool
}

// active is the bits of the rules that matched this file, the mask a unit's own
// is tested against.
func (m *mergeNode) active(rules []*BoundRule) uint64 {
	if m.trivial && len(rules) > 0 {
		return 1
	}
	var active uint64
	for _, rule := range rules {
		active |= rule.bit
	}
	return active
}

// BoundRule is one rule of one check, produced once at load.
type BoundRule struct {
	Rule string // rule name, as the dead-rule and overlap diagnostics report it

	// Rules is the name set tag stamps onto this rule's findings, interned here
	// at bind - one allocation per rule, never one per message - and shared by
	// every finding it tags.
	Rules []string

	// bit is this rule's place in its entry's merge node: rule i of
	// PlanEntry.Rules is 1<<i, the same i the rule report indexes its marks by.
	bit uint64

	sel config.Selector // the DISPATCH gate, compiled per scope by Compile

	// Member is the archive-member gate, matched against the member path or its
	// base name (matchMember); nil admits every member.
	Member *config.Selector

	// unfiltered caches "the dispatch selector admits everything", the shipped
	// configs' case: the selection pass tests one bool per (file, rule) instead
	// of walking an empty config. Kept true by setSelectors, its only writer.
	unfiltered bool

	// baseNames says the dispatch gate's "name" subject means the BASE name of
	// the file's member path (archive-file-list scope, where the synthetic
	// file's Name is the full member path).
	baseNames bool

	// units are this rule's parameter sets, one scan each, in declared order.
	// Immutable after bind: workers scan them concurrently.
	units     []unit
	applyRepo func(ctx context.Context, repository model.Repository, batch *Batch, sel *config.Selector) []model.Message

	// junkNames is every name an IsValidName rule disallows, over all its
	// parameter sets (junkTest); nil for every other check.
	junkNames []string

	// secrets is the secrets scan's knobs, nil for every other check. A rule
	// that carries them writes temp copies: Plan.Begin then hands every
	// entry's batch the run, and gates the run's shared extraction by them.
	secrets *secretAttrs
}

// setSelectors gives a rule the selectors compileRuleSelectors compiled for one
// scope.
func (r *BoundRule) setSelectors(s ruleSelectors) {
	r.sel = s.Gate
	r.Member = s.Member
	r.baseNames = s.BaseNames
	r.unfiltered = s.Gate.Unfiltered()
}

// gateSubjects carries one file's three candidate gate subjects for a whole
// selection pass over it: whatever the rules of every check declare, each is
// read from here.
type gateSubjects struct {
	path, name, base config.Scratch
}

// set points the three scratches at the next file.
func (s *gateSubjects) set(file model.File) {
	s.path.Set(file.RelPath)
	s.name.Set(file.Name)
	s.base.Set(path.Base(file.Name))
}

// match reports whether this rule's dispatch gate admits the file the Subjects
// carries.
func (r *BoundRule) match(s *gateSubjects) bool {
	if r.unfiltered {
		return true
	}
	return r.matchSubject(s)
}

// matchSubject matches the gate against the one subject it declares: the
// collection-relative path, the name, or the base of that name where the gate
// reads base names.
func (r *BoundRule) matchSubject(s *gateSubjects) bool {
	if r.sel.Subject() == config.SubjectPath {
		return r.sel.MatchScratch(&s.path)
	}
	if r.baseNames {
		return r.sel.MatchScratch(&s.base)
	}
	return r.sel.MatchScratch(&s.name)
}

// matchMember reports whether this rule's member gate admits the member, read
// from the scratch its subject declares.
func (r *BoundRule) matchMember(pathSc, nameSc *config.Scratch) bool {
	if r.Member == nil {
		return true
	}
	if r.Member.Subject() == config.SubjectName {
		return r.Member.MatchScratch(nameSc)
	}
	return r.Member.MatchScratch(pathSc)
}

// narrow hands a repository rule only the files its selector admits.
func (r *BoundRule) narrow(repository model.Repository) model.Repository {
	if r.sel.Unfiltered() {
		return repository
	}
	files := make([]model.File, 0, len(repository.Files))
	var subjects gateSubjects
	for _, file := range repository.Files {
		subjects.set(file)
		if r.match(&subjects) {
			files = append(files, file)
		}
	}
	repository.Files = files
	return repository
}

// tag stamps the rule names onto the findings (not onto skips). names is
// shared, never copied; empty names tag nothing.
func tag(names []string, messages []model.Message) []model.Message {
	if len(names) == 0 {
		return messages
	}
	for i := range messages {
		if messages[i].Skipped {
			continue
		}
		messages[i].Rules = names
	}
	return messages
}

// scanUnits runs the entry's deduplicated units over one acquisition and
// appends their findings, tagged with the rules that produced them. src, when
// non-nil, is stamped onto every finding.
func scanUnits(ctx context.Context, messages []model.Message, file model.File, batch *Batch, rules []*BoundRule, body, lowered [][]byte, src *model.Source) []model.Message {
	merged := batch.merged
	active := merged.active(rules)
	for i := range merged.units {
		u := &merged.units[i]
		hit := u.mask & active
		if hit == 0 {
			continue
		}
		found := u.scan(ctx, file, body, lowered)
		if src != nil {
			found = sourceAll(src, file, found)
		}
		messages = append(messages, tag(u.attribution(hit), found)...)
	}
	return messages
}

// Registry holds every registered check.
type Registry struct {
	defs  []CheckType
	index map[string]int
}

func (r Registry) lookup(name string) (CheckType, bool) {
	i, known := r.index[name]
	if !known {
		return CheckType{}, false
	}
	return r.defs[i], true
}

// checkDefs returns the definitions in declared order, as a copy: the order is
// load-bearing, so a caller must not be able to reorder the registry's own
// slice through it.
func (r Registry) checkDefs() []CheckType {
	return append([]CheckType(nil), r.defs...)
}

// len returns the number of registered checks.
func (r Registry) len() int { return len(r.defs) }

// NewRegistry returns the check registry: a constructed value, never an
// init()-populated global, so a caller always knows where it came from.
func NewRegistry() Registry {
	defs := []CheckType{
		{Name: "HasOnlyASCII", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindNoParams(hasOnlyASCII), RunFile: runNameRules},
		// Archive members only: CKAN replaces spaces in resource names on download.
		{Name: "HasNoWhiteSpace", Scopes: ScopesOf(ScopeArchiveFileList), Bind: bindNoParams(hasNoWhiteSpace), RunFile: runNameRules},
		{Name: "IsFreeOfKeywords", Scopes: ScopesOf(ScopeFile, ScopeArchiveMember), Bind: bindKeywords, RunFile: runKeywords},
		{Name: "IsValidName", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindValidName, RunFile: runNameRules},
		{Name: "HasFileNameSpecialChars", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindNoParams(hasFileNameSpecialChars), RunFile: runNameRules},
		{Name: "IsFileNameTooLong", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindFileNameTooLong, RunFile: runNameRules},
		{Name: "IsFreeOfSecrets", Scopes: ScopesOf(ScopeRepository), Bind: bindSecrets, RunRepository: runRepositoryRules},
		{Name: "HasReadme", Scopes: ScopesOf(ScopeRepository), Bind: bindHasReadme, RunRepository: runRepositoryRules},
		{Name: "ReadMeContainsTOC", Scopes: ScopesOf(ScopeRepository), Bind: bindReadMeContainsTOC, RunRepository: runRepositoryRules},
		// Appended last, so its finding comes last per file.
		{Name: "IsNotPublisherPDF", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindPublisherPDF, RunFile: runPublisherPDF},
	}
	index := make(map[string]int, len(defs))
	for i, def := range defs {
		index[def.Name] = i
	}
	return Registry{defs: defs, index: index}
}

// runNameRules is RunFile for the checks that read no content. It repeats
// scanUnits' walk instead of calling it: the call frame is measurable here.
func runNameRules(ctx context.Context, file model.File, _ Scope, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message
	merged := batch.merged
	active := merged.active(rules)
	for i := range merged.units {
		u := &merged.units[i]
		hit := u.mask & active
		if hit == 0 {
			continue
		}
		messages = append(messages, tag(u.attribution(hit), u.scan(ctx, file, nil, nil))...)
	}
	return messages
}

// runRepositoryRules is RunRepository for every repository check: each rule
// sees the repository narrowed by its own selector, and is handed that same
// selector plus the batch's scan bounds - it never reads them back off itself.
func runRepositoryRules(ctx context.Context, repository model.Repository, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message
	for _, rule := range rules {
		messages = append(messages, tag(rule.Rules, rule.applyRepo(ctx, rule.narrow(repository), batch, &rule.sel))...)
	}
	return messages
}

// noParams is the dedup key of a check that reads no parameters: every rule of
// such a check binds the same scan, so all of them are one unit - the zero-size
// key makes any two of them equal.
type noParams struct{}

// bindNoParams binds a check that takes no parameters at all: the rule carries
// nothing but its selector, and the zero RuleSpec is as good as any other.
func bindNoParams(check func(model.File) []model.Message) func(config.RuleSpec, *config.GeneralConfig) (*BoundRule, error) {
	return func(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
		if err := rejectParams(spec); err != nil {
			return nil, err
		}
		return &BoundRule{
			Rule:  spec.Name,
			Rules: []string{spec.Name},
			units: []unit{{
				scan: func(_ context.Context, file model.File, _, _ [][]byte) []model.Message {
					return check(file)
				},
				key: unitKeyOf(noParams{}),
			}},
		}, nil
	}
}

// ruleSets returns a rule's parameter sets, the unit the batched runners loop
// over: each [rule.params] table, and each [[rule.params]] entry, is one set.
func ruleSets(spec config.RuleSpec, allowed ...string) ([]map[string]interface{}, error) {
	for _, set := range spec.Params {
		keys := make([]string, 0, len(set))
		for key := range set {
			keys = append(keys, key)
		}
		sort.Strings(keys) // map order is random; the reported key must not be
		for _, key := range keys {
			if !slices.Contains(allowed, key) {
				if len(allowed) == 0 {
					return nil, fmt.Errorf("check %q takes no parameters", spec.Check)
				}
				return nil, fmt.Errorf("params: unknown key %q (check %q takes %s)", key, spec.Check, strings.Join(allowed, ", "))
			}
		}
	}
	return spec.Params, nil
}

// rejectParams refuses parameters on a check that takes none, so a typo in a
// section name is a load error rather than a silently inert setting.
func rejectParams(spec config.RuleSpec) error {
	sets, err := ruleSets(spec)
	if err != nil {
		return err
	}
	if len(sets) > 0 {
		return fmt.Errorf("check %q takes no parameters", spec.Check)
	}
	return nil
}

// stringList type-checks one list parameter of one set, once, at load.
func stringList(set map[string]interface{}, key string, index int) ([]string, error) {
	value, present := set[key]
	if !present {
		return nil, fmt.Errorf("parameter set %d: %q is required", index+1, key)
	}
	list, ok := value.([]string)
	if !ok {
		return nil, fmt.Errorf("parameter set %d: %q must be a list of strings, got %T", index+1, key, value)
	}
	return list, nil
}

// stringParam type-checks one string parameter of one set, once, at load.
func stringParam(set map[string]interface{}, key string, index int) (string, error) {
	value, present := set[key]
	if !present {
		return "", fmt.Errorf("parameter set %d: %q is required", index+1, key)
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("parameter set %d: %q must be a string, got %T", index+1, key, value)
	}
	return text, nil
}
