package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Jobs are the plugin's only writes to Zoraxy outside reconciliation: adopt,
// release and prepare rollback. They rewrite comments, so they must not race a
// cycle — one running on an older snapshot would list a freshly marked entry
// its config does not desire and revoke it. Handlers therefore only queue
// them; the loop goroutine drains the queue between cycles, each job on a
// fresh config snapshot, and stays Zoraxy's single plugin writer.

type JobKind string

const (
	JobAdopt           JobKind = "adopt"
	JobRelease         JobKind = "release"
	JobPrepareRollback JobKind = "prepare_rollback"
)

// Job is a request. Its CIDRs are what the browser asked for, not facts: every
// outcome is decided on a listing taken when the job runs.
type Job struct {
	ID     string
	Kind   JobKind
	RuleID string
	CIDRs  []string
	// Keep, for adopt, names the stored spellings the operator chose: when
	// the canonical key is not listed as manual, the job adopts the first of
	// them that is a manual spelling of the address, and only then the first
	// one in Zoraxy's order, so it keeps what the panel said it would.
	Keep []string
	// Remove, for adopt with RemoveNamedOnly, names the duplicate spellings
	// the operator's dialog listed, each with the comment it showed: only
	// those are removed, and only if the job's re-read still lists them as
	// duplicates with that comment; any other duplicate is reported as still
	// listed. Every adopt route sets RemoveNamedOnly: plain Adopt (Remove
	// empty on the one-click path), the attach dialog's adoption and
	// adopt-as-static. A job without it removes every duplicate spelling.
	Remove          []NamedSpelling
	RemoveNamedOnly bool
}

// NamedSpelling is a stored spelling a dialog listed for removal, with its
// comment as the dialog showed it (decoded from Zoraxy's HTML-escaped form,
// as the rule view shows it).
type NamedSpelling struct {
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

// JobOutcome is what one CIDR of a job came to: done, skipped (nothing
// written, Detail says why) or failed (a write or a listing went wrong).
// RuleID is set only by prepare rollback, which runs over every rule; adopt
// and release name their rule in the request, and their JSON is unchanged.
// A prepare-rollback outcome with an empty CIDR is about the whole rule (its
// listing failed) or the whole job (a too-new config).
type JobOutcome struct {
	CIDR   string `json:"cidr"`
	Result string `json:"result"`
	Detail string `json:"detail"`
	RuleID string `json:"rule_id,omitempty"`
}

const (
	OutcomeDone    = "done"
	OutcomeSkipped = "skipped"
	OutcomeFailed  = "failed"
)

// JobStatus is what api/job answers. State is queued, running or done.
type JobStatus struct {
	ID       string       `json:"id"`
	Kind     string       `json:"kind"`
	State    string       `json:"state"`
	Outcomes []JobOutcome `json:"outcomes"`
}

const (
	jobStatusTTL = time.Hour
	jobStatusMax = 50
	// releasedComment is what a released entry with no text of its own says.
	releasedComment = "released from fqdn-sync"
)

type jobRecord struct {
	status  JobStatus
	updated time.Time
}

// JobQueue holds queued jobs and the statuses of recent ones: each kept an
// hour after its last change, at most jobStatusMax, the oldest dropped first.
type JobQueue struct {
	mu      sync.Mutex
	pending []Job
	records map[string]*jobRecord
	order   []string // ids, oldest first
	now     func() time.Time
}

func NewJobQueue() *JobQueue {
	return &JobQueue{records: map[string]*jobRecord{}, now: time.Now}
}

func newJobID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return "j_" + hex.EncodeToString(b)
}

// Enqueue queues job under a new id and returns it. The caller then wakes the
// loop; nothing here runs the job.
func (q *JobQueue) Enqueue(job Job) string {
	job.ID = newJobID()
	job.CIDRs = append([]string(nil), job.CIDRs...)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pruneLocked()
	q.pending = append(q.pending, job)
	q.records[job.ID] = &jobRecord{
		status:  JobStatus{ID: job.ID, Kind: string(job.Kind), State: "queued", Outcomes: []JobOutcome{}},
		updated: q.now(),
	}
	q.order = append(q.order, job.ID)
	for len(q.order) > jobStatusMax {
		delete(q.records, q.order[0])
		q.order = q.order[1:]
	}
	return job.ID
}

// Status returns a copy of a job's status; false for an unknown or expired id.
func (q *JobQueue) Status(id string) (JobStatus, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pruneLocked()
	rec, ok := q.records[id]
	if !ok {
		return JobStatus{}, false
	}
	st := rec.status
	st.Outcomes = append([]JobOutcome{}, rec.status.Outcomes...)
	return st, true
}

// drain runs every queued job, in order, through run. Only the loop goroutine
// calls it, between cycles: that is what makes it the single writer. A job
// queued while drain runs waits for the next drain. A job hold returns true
// for stays queued, ahead of anything queued since, and is offered again on
// the next drain; hold may be nil.
func (q *JobQueue) drain(run func(Job) []JobOutcome, hold func(Job) bool) {
	q.mu.Lock()
	jobs := q.pending
	q.pending = nil
	q.mu.Unlock()
	var held []Job
	defer func() {
		if len(held) > 0 {
			q.mu.Lock()
			q.pending = append(held, q.pending...)
			q.mu.Unlock()
		}
	}()
	for _, job := range jobs {
		if hold != nil && hold(job) {
			held = append(held, job)
			continue
		}
		q.setState(job.ID, "running", nil)
		outcomes := run(job)
		if outcomes == nil {
			outcomes = []JobOutcome{}
		}
		q.setState(job.ID, "done", outcomes)
	}
}

// queued counts the jobs waiting for the loop.
func (q *JobQueue) queued() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pending)
}

func (q *JobQueue) setState(id, state string, outcomes []JobOutcome) {
	q.mu.Lock()
	defer q.mu.Unlock()
	rec, ok := q.records[id]
	if !ok { // evicted by newer jobs while queued: run, but nothing to report
		return
	}
	rec.status.State = state
	if outcomes != nil {
		rec.status.Outcomes = outcomes
	}
	rec.updated = q.now()
}

func (q *JobQueue) pruneLocked() {
	cutoff := q.now().Add(-jobStatusTTL)
	kept := q.order[:0]
	for _, id := range q.order {
		rec := q.records[id]
		// Only finished statuses expire: a queued job still runs and its
		// caller is still waiting for the outcome.
		if rec.status.State == "done" && rec.updated.Before(cutoff) {
			delete(q.records, id)
			continue
		}
		kept = append(kept, id)
	}
	q.order = kept
}

// RunJob dispatches job to its runner. A config written by a newer version
// refuses every job, as Preview and Apply refuse it: this binary cannot know
// what that config wants, so it rewrites no comment on its behalf. results
// are the reconciler's last ones; only prepare rollback reads them.
func RunJob(client ZoraxyClient, cfg *Config, results []ReconcileResult, job Job) []JobOutcome {
	if cfg.TooNew() {
		if job.Kind == JobPrepareRollback {
			return []JobOutcome{{Result: OutcomeSkipped, Detail: ErrConfigTooNew.Error()}}
		}
		return eachCIDR(job, OutcomeSkipped, ErrConfigTooNew.Error())
	}
	switch job.Kind {
	case JobAdopt:
		return RunAdopt(client, cfg, job)
	case JobRelease:
		return RunRelease(client, cfg, job)
	case JobPrepareRollback:
		return RunPrepareRollback(client, cfg, results, job)
	}
	return eachCIDR(job, OutcomeFailed, fmt.Sprintf("unsupported job kind %q", job.Kind))
}

// writeCounter counts the writes a job sends to Zoraxy, failed ones
// included: a failed write may still have landed.
type writeCounter struct {
	ZoraxyClient
	n int
}

func (w *writeCounter) AddWhitelistIP(ruleID, ip, comment string) error {
	w.n++
	return w.ZoraxyClient.AddWhitelistIP(ruleID, ip, comment)
}

func (w *writeCounter) RemoveWhitelistIP(ruleID, ip string) error {
	w.n++
	return w.ZoraxyClient.RemoveWhitelistIP(ruleID, ip)
}

// runQueuedJob is how the loop runs a job: on a fresh snapshot, and, when the
// job wrote anything, moving the store's revision afterwards, so a preview
// taken before the job no longer confirms.
func runQueuedJob(client ZoraxyClient, store *ConfigStore, last []ReconcileResult, job Job) []JobOutcome {
	wc := &writeCounter{ZoraxyClient: client}
	out := RunJob(wc, store.Snapshot(), last, job)
	if wc.n > 0 {
		store.NoteJobWrite()
	}
	return out
}

func eachCIDR(job Job, result, detail string) []JobOutcome {
	out := make([]JobOutcome, 0, len(job.CIDRs))
	for _, c := range job.CIDRs {
		out = append(out, JobOutcome{CIDR: c, Result: result, Detail: detail})
	}
	return out
}

// adoptedComment is the comment an adopted entry carries: the marker, then
// the original comment exactly as Zoraxy stored it (HTML-escaped by its
// sanitiser; re-sanitising is idempotent, so it is sent back undecoded).
func adoptedComment(stored string) string {
	if stored == "" {
		return MarkerPrefix + ReservedOwner
	}
	return MarkerPrefix + ReservedOwner + " " + stored
}

// releasedCommentOf is the comment a released entry carries: the text after
// the owner token, or a note saying where the entry came from.
func releasedCommentOf(stored string) string {
	if _, rest, ok := parseMarker(stored); ok && rest != "" {
		return rest
	}
	return releasedComment
}

// jobTarget is one requested CIDR: the request as sent and its canonical form.
type jobTarget struct {
	asked, canonical string
}

// jobTargets canonicalises and deduplicates the requested CIDRs; those that do
// not parse are reported as skipped straight away.
func jobTargets(job Job) ([]jobTarget, []JobOutcome) {
	var targets []jobTarget
	var skipped []JobOutcome
	seen := map[string]bool{}
	for _, asked := range job.CIDRs {
		p, ok := canonicalPrefix(strings.TrimSpace(asked))
		if !ok {
			skipped = append(skipped, JobOutcome{CIDR: asked, Result: OutcomeSkipped, Detail: "not an IP address or a CIDR"})
			continue
		}
		c := p.String()
		if seen[c] {
			continue
		}
		seen[c] = true
		targets = append(targets, jobTarget{asked: asked, canonical: c})
	}
	return targets, skipped
}

// adoptableStatics are the canonical forms of rule's effective statics that a
// cycle on cfg would actually desire: a static below the width floor or
// overlapping unroutable_cidrs is revoked when owned, so adopting it would
// remove an entry the operator had.
func adoptableStatics(cfg *Config, ruleID string) (map[string]bool, error) {
	var rule RuleConfig
	for _, rc := range cfg.Rules {
		if rc.RuleID == ruleID {
			rule = rc
			break
		}
	}
	u, err := NewUnroutableSet(cfg.UnroutableCIDRs)
	if err != nil {
		return nil, fmt.Errorf("unroutable_cidrs is invalid: %v", err)
	}
	eff, _, _ := Flatten(cfg, rule)
	out := map[string]bool{}
	for _, e := range eff.Static {
		p, ok := canonicalPrefix(strings.TrimSpace(e.CIDR))
		if !ok {
			continue
		}
		c := p.String()
		if _, err := normaliseStatic(c); err != nil || u.Overlaps(c) {
			continue
		}
		out[c] = true
	}
	return out, nil
}

func findIP(entries []WhitelistEntry, ip string) (WhitelistEntry, bool) {
	for _, e := range entries {
		if e.IP == ip {
			return e, true
		}
	}
	return WhitelistEntry{}, false
}

// RunAdopt turns manual entries equal to one of the rule's effective statics
// into plugin-owned statics, keeping their comment after the marker. Every
// decision is taken on a listing made now; the outcome reports the listing
// made after the writes, not what was sent.
func RunAdopt(client ZoraxyClient, cfg *Config, job Job) []JobOutcome {
	targets, out := jobTargets(job)
	statics, err := adoptableStatics(cfg, job.RuleID)
	if err != nil {
		return append(out, eachCIDR(Job{CIDRs: canonicalCIDRs(targets)}, OutcomeSkipped, err.Error())...)
	}
	entries, err := client.ListWhitelistIP(job.RuleID)
	if err != nil {
		return append(out, eachCIDR(Job{CIDRs: canonicalCIDRs(targets)}, OutcomeFailed, "listing the rule failed: "+err.Error())...)
	}
	entries = append([]WhitelistEntry(nil), entries...)
	// The duplicate spellings the job may remove: those the dialog named, or
	// every one (nil) when the job is not bound to names.
	var named map[string]string // stored spelling -> the comment the dialog showed
	if job.RemoveNamedOnly {
		named = map[string]string{}
		for _, n := range job.Remove {
			named[n.IP] = n.Comment
		}
	}

	type written struct {
		target jobTarget
		old    string // a legacy key replaced by the canonical one, if any
		failed string
		// Other manual spellings of the address: removed are those whose
		// remove was accepted, checked against the final listing; dupeNotes
		// say what else became of them.
		removed   []string
		dupeNotes []string
	}
	var done []written
	for _, t := range targets {
		if !statics[t.canonical] {
			out = append(out, JobOutcome{CIDR: t.canonical, Result: OutcomeSkipped, Detail: "not a static this rule wants: nothing to adopt"})
			continue
		}
		// The canonical key itself, if it is already the plugin's, is not
		// touched: rewriting its comment would change who owns it.
		if e, ok := findIP(entries, t.canonical); ok {
			if _, _, marked := parseMarker(e.Comment); marked {
				out = append(out, JobOutcome{CIDR: t.canonical, Result: OutcomeSkipped, Detail: "already managed by the plugin"})
				continue
			}
		}
		manual, found, unmatchable := manualEntryFor(entries, t.canonical, job.Keep)
		if !found {
			detail := "no manual entry for this address any more"
			if unmatchable != "" {
				detail = fmt.Sprintf("the manual entry %s authorises nobody in Zoraxy (a bare IPv6 address): nothing to adopt", unmatchable)
			}
			out = append(out, JobOutcome{CIDR: t.canonical, Result: OutcomeSkipped, Detail: detail})
			continue
		}
		w := written{target: t}
		if err := client.AddWhitelistIP(job.RuleID, t.canonical, adoptedComment(manual.Comment)); err != nil {
			w.failed = "adding the marked entry failed: " + err.Error()
		} else if manual.IP != t.canonical {
			// Another stored form: the old key goes only once the new one is
			// listed, so the address is never authorised by nobody.
			w.old = manual.IP
			now, err := client.ListWhitelistIP(job.RuleID)
			if err != nil {
				w.failed = "re-listing the rule failed, the original entry was kept: " + err.Error()
			} else if _, ok := findIP(now, t.canonical); !ok {
				w.failed = "the canonical form did not appear, the original entry was kept"
			} else if err := client.RemoveWhitelistIP(job.RuleID, manual.IP); err != nil {
				w.failed = fmt.Sprintf("adopted as %s, but removing the old form %s failed: %v", t.canonical, manual.IP, err)
			}
		}
		if w.failed == "" {
			w.removed, w.dupeNotes = removeDuplicateSpellings(client, job.RuleID, entries, t.canonical, manual.IP, named)
		}
		done = append(done, w)
	}
	if len(done) == 0 {
		return out
	}

	final, err := client.ListWhitelistIP(job.RuleID)
	for _, w := range done {
		c := w.target.canonical
		switch {
		case err != nil:
			detail := "the writes were sent but re-listing the rule failed: " + err.Error()
			if w.failed != "" {
				detail = w.failed
			}
			// The final listing cannot confirm them, but a deletion sent
			// is never left out of the report.
			notes := append([]string(nil), w.dupeNotes...)
			for _, d := range w.removed {
				notes = append(notes, "removing duplicate spelling "+d+" was sent")
			}
			if len(notes) > 0 {
				detail += "; " + strings.Join(notes, "; ")
			}
			out = append(out, JobOutcome{CIDR: c, Result: OutcomeFailed, Detail: detail})
			continue
		}
		e, present := findIP(final, c)
		owner, _, marked := parseMarker(e.Comment)
		if !present || !marked || owner != ReservedOwner {
			detail := "the entry is not listed as a plugin static after the write"
			if w.failed != "" {
				detail = w.failed
			}
			out = append(out, JobOutcome{CIDR: c, Result: OutcomeFailed, Detail: detail})
			continue
		}
		o := JobOutcome{CIDR: c, Result: OutcomeDone, Detail: "adopted"}
		if w.old != "" {
			if _, still := findIP(final, w.old); still {
				o.Detail = fmt.Sprintf("adopted as %s; the old form %s is still listed as a manual entry", c, w.old)
			} else {
				o.Detail = fmt.Sprintf("adopted as %s, replacing %s", c, w.old)
			}
		}
		notes := append([]string(nil), w.dupeNotes...)
		for _, d := range w.removed {
			if _, still := findIP(final, d); still {
				notes = append(notes, fmt.Sprintf("the duplicate spelling %s is still listed", d))
			} else {
				notes = append(notes, "removed duplicate spelling "+d)
			}
		}
		if len(notes) > 0 {
			o.Detail += "; " + strings.Join(notes, "; ")
		}
		out = append(out, o)
	}
	return out
}

// removeDuplicateSpellings removes the other manual spellings of canonical
// that Zoraxy can match (adopted is the entry just taken), once a re-read
// shows the canonical key carrying the static marker: the same add, re-read,
// remove-only-if-present rule as a legacy form, so the address is never
// authorised by nobody. A spelling is removed only if the re-read still lists
// it as manual. named, when not nil, holds the only spellings that may go
// (the ones the dialog listed) with the comment the dialog showed: any other
// duplicate, and a named one whose comment changed since, is kept and said to
// be still listed. It returns the spellings whose remove was accepted (the
// caller checks them against its final listing) and notes on the others.
func removeDuplicateSpellings(client ZoraxyClient, ruleID string, entries []WhitelistEntry, canonical, adopted string, named map[string]string) (removed, notes []string) {
	// The stored form as it is, as MarkAdoptable and manualEntryFor read
	// it: a padded spelling is not the address to the view or the dialog,
	// so it is never deleted as a duplicate.
	isDuplicate := func(e WhitelistEntry) bool {
		if e.IP == canonical || e.IP == adopted || canonicalEntry(e.IP) != canonical || !zoraxyCanMatch(e.IP) {
			return false
		}
		_, _, marked := parseMarker(e.Comment)
		return !marked
	}
	var dupes []string
	for _, e := range entries {
		if !isDuplicate(e) {
			continue
		}
		if _, ok := named[e.IP]; named != nil && !ok {
			notes = append(notes, fmt.Sprintf("the duplicate spelling %s is still listed: the adoption did not name it", e.IP))
			continue
		}
		dupes = append(dupes, e.IP)
	}
	if len(dupes) == 0 {
		return nil, notes
	}
	kept := func(why string) []string {
		return append(notes, fmt.Sprintf("the duplicate spelling %s was kept: %s", strings.Join(dupes, ", "), why))
	}
	now, err := client.ListWhitelistIP(ruleID)
	if err != nil {
		return nil, kept("re-listing the rule failed: " + err.Error())
	}
	e, ok := findIP(now, canonical)
	if owner, _, marked := parseMarker(e.Comment); !ok || !marked || owner != ReservedOwner {
		return nil, kept("the canonical form is not listed as a plugin static")
	}
	for _, d := range dupes {
		cur, present := findIP(now, d)
		if !present {
			continue // gone already: nothing to remove
		}
		if !isDuplicate(cur) {
			notes = append(notes, fmt.Sprintf("the duplicate spelling %s was kept: it is no longer a manual entry", d))
			continue
		}
		if shown, ok := named[d]; ok && html.UnescapeString(cur.Comment) != shown {
			notes = append(notes, fmt.Sprintf("the duplicate spelling %s is still listed: its comment changed since the dialog", d))
			continue
		}
		if err := client.RemoveWhitelistIP(ruleID, d); err != nil {
			notes = append(notes, fmt.Sprintf("removing duplicate spelling %s failed: %v", d, err))
			continue
		}
		removed = append(removed, d)
	}
	return removed, notes
}

// manualEntryFor finds the unmarked entry to adopt for canonical: the
// canonical key itself if it is manual, else the first of keep (the stored
// forms the operator chose, in their order) that is another manual form of
// the address Zoraxy can match, else the first such form in the listing.
// unmatchable names a manual form found that Zoraxy cannot match (a bare
// IPv6), for the report.
func manualEntryFor(entries []WhitelistEntry, canonical string, keep []string) (e WhitelistEntry, found bool, unmatchable string) {
	if e, ok := findIP(entries, canonical); ok {
		if _, _, marked := parseMarker(e.Comment); !marked {
			return e, true, ""
		}
	}
	for _, k := range keep {
		e, ok := findIP(entries, k)
		if !ok || e.IP == canonical || canonicalEntry(e.IP) != canonical || !zoraxyCanMatch(e.IP) {
			continue
		}
		if _, _, marked := parseMarker(e.Comment); !marked {
			return e, true, ""
		}
	}
	for _, e := range entries {
		if e.IP == canonical || canonicalEntry(e.IP) != canonical {
			continue
		}
		if _, _, marked := parseMarker(e.Comment); marked {
			continue
		}
		if !zoraxyCanMatch(e.IP) {
			unmatchable = e.IP
			continue
		}
		return e, true, ""
	}
	return WhitelistEntry{}, false, unmatchable
}

// canonicalCIDRs returns the canonical form of every target.
func canonicalCIDRs(targets []jobTarget) []string {
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		out = append(out, t.canonical)
	}
	return out
}

// RunRelease hands plugin statics back as manual entries: one write per
// entry, rewriting its comment without the marker. cfg is unused — whether
// the static is still configured does not matter, release is about the entry
// — and taken for the common runner signature.
func RunRelease(client ZoraxyClient, cfg *Config, job Job) []JobOutcome {
	targets, out := jobTargets(job)
	entries, err := client.ListWhitelistIP(job.RuleID)
	if err != nil {
		return append(out, eachCIDR(Job{CIDRs: canonicalCIDRs(targets)}, OutcomeFailed, "listing the rule failed: "+err.Error())...)
	}
	entries = append([]WhitelistEntry(nil), entries...)

	type written struct {
		canonical, key, failed string
	}
	var done []written
	for _, t := range targets {
		var entry WhitelistEntry
		found, other := false, ""
		for _, e := range entries {
			if canonicalEntry(e.IP) != t.canonical {
				continue
			}
			owner, _, marked := parseMarker(e.Comment)
			if marked && owner == ReservedOwner {
				entry, found = e, true
				break
			}
			if marked {
				other = owner
			}
		}
		if !found {
			detail := "not a static managed by the plugin"
			if other != "" {
				detail = fmt.Sprintf("managed for %q, not a static: only statics can be released", other)
			}
			out = append(out, JobOutcome{CIDR: t.canonical, Result: OutcomeSkipped, Detail: detail})
			continue
		}
		w := written{canonical: t.canonical, key: entry.IP}
		if err := client.AddWhitelistIP(job.RuleID, entry.IP, releasedCommentOf(entry.Comment)); err != nil {
			w.failed = "rewriting the comment failed: " + err.Error()
		}
		done = append(done, w)
	}
	if len(done) == 0 {
		return out
	}

	final, err := client.ListWhitelistIP(job.RuleID)
	for _, w := range done {
		if err != nil {
			detail := "the write was sent but re-listing the rule failed: " + err.Error()
			if w.failed != "" {
				detail = w.failed
			}
			out = append(out, JobOutcome{CIDR: w.canonical, Result: OutcomeFailed, Detail: detail})
			continue
		}
		e, present := findIP(final, w.key)
		_, _, marked := parseMarker(e.Comment)
		if !present || marked {
			detail := "the entry is not listed as a manual entry after the write"
			if !present {
				detail = "the entry is no longer listed"
			}
			if w.failed != "" {
				detail = w.failed
			}
			out = append(out, JobOutcome{CIDR: w.canonical, Result: OutcomeFailed, Detail: detail})
			continue
		}
		out = append(out, JobOutcome{CIDR: w.canonical, Result: OutcomeDone, Detail: "released"})
	}
	return out
}

// RunPrepareRollback is the step before installing v1.2.x. v1.2.1 knows only
// a rule's own fqdns and providers, and its step 3b removes every marked entry
// whose canonical form its own sources do not want right now, whatever the
// owner the marker names. A marker names the first source that wanted the
// address (relabelled only once that source stops), so the owner says little:
// a static sharing an address with one of the rule's own FQDNs carries that
// FQDN's marker, and v1.2.1 revokes it as soon as the FQDN moves.
//
// So the decision is by address (rollbackPlan): on every rule of cfg, a marked
// entry this version wants is released exactly as RunRelease does it when
// v1.2.1 would not want it, or when a source v1.2.1 does not know wants it too
// (a static, or a template's FQDN or provider): v1.2.1 keeps it today, but
// would revoke it when its own source moves. Released entries become manual:
// still authorised, no longer synced, and skipped by both versions as an
// administrator's. A marked entry only the rule's own sources want keeps its
// marker, and one this version does not want is reported skipped: both
// versions revoke it, which is what it is waiting for.
//
// results are the reconciler's last results, read on the loop goroutine:
// what v1.2.1 wants is what the rule's own sources answered on the last cycle.
//
// Outcomes list released and skipped entries (and failures), each naming its
// rule, by the key as Zoraxy stores it. job carries no rule and no CIDRs.
func RunPrepareRollback(client ZoraxyClient, cfg *Config, results []ReconcileResult, job Job) []JobOutcome {
	out := []JobOutcome{}
	for _, rule := range cfg.Rules {
		var last *ReconcileResult
		for i := range results {
			if results[i].RuleID == rule.RuleID {
				last = &results[i]
				break
			}
		}
		out = append(out, prepareRollbackRule(client, cfg, rule, last)...)
	}
	return out
}

// rollbackPlan decides, per marked entry of one rule, whether prepare
// rollback releases it. Without a usable last result (none yet, or its
// listing failed) the addresses are unknown: an entry this version wants by
// configuration — an effective static, or an owner that is still an effective
// source — is released rather than risk a lockout, at the cost of one that
// v1.2.1 would have kept turning manual.
type rollbackPlan struct {
	known      bool
	thisWants  map[string]bool // canonical forms this version wants: onlyThis and v121Wants
	onlyThis   map[string]bool // wanted by a source v1.2.1 does not know: statics, templates' FQDNs and providers
	v121Wants  map[string]bool // v1.2.1's desired set: own FQDNs' last addresses, own providers' last prefixes
	statics    map[string]bool // effective statics a cycle would keep
	sources    map[string]bool // effective FQDNs and providers
	unroutable *UnroutableSet  // nil when unroutable_cidrs is invalid
}

func newRollbackPlan(cfg *Config, rule RuleConfig, last *ReconcileResult) rollbackPlan {
	eff, _, _ := Flatten(cfg, rule)
	p := rollbackPlan{
		thisWants: map[string]bool{}, onlyThis: map[string]bool{}, v121Wants: map[string]bool{},
		sources: map[string]bool{},
	}
	statics, err := adoptableStatics(cfg, rule.RuleID)
	if err != nil {
		// unroutable_cidrs is invalid: no filter can be applied, so every
		// effective static counts, as the address was configured.
		statics = map[string]bool{}
		for _, e := range eff.Static {
			if pr, ok := canonicalPrefix(strings.TrimSpace(e.CIDR)); ok {
				statics[pr.String()] = true
			}
		}
	}
	p.statics = statics
	if u, err := NewUnroutableSet(cfg.UnroutableCIDRs); err == nil {
		p.unroutable = u
	}
	own := map[string]bool{}
	for _, f := range rule.FQDNs {
		own[f] = true
	}
	for _, pr := range rule.Providers {
		own[pr] = true
	}
	for _, f := range eff.FQDNs {
		p.sources[f] = true
	}
	for _, pr := range eff.Providers {
		p.sources[pr] = true
	}
	if last == nil || last.ListFailed {
		return p
	}
	p.known = true
	// What this version wants is the last cycle's Desired, read per source
	// and kept only for sources the job's snapshot still has: the queue
	// drains before the cycle that follows a config change, and a source
	// removed since must not have its addresses released into permanent
	// manual entries. Statics are read from the snapshot itself.
	for c := range statics {
		p.onlyThis[c] = true
	}
	// Resolved holds addresses as answered (or, in grace, the canonical
	// forms kept); v1.2.1 stores the CIDR of each.
	mark := func(set map[string]bool, addrs []string) {
		for _, a := range addrs {
			set[canonicalEntry(a)] = true
		}
	}
	for _, f := range eff.FQDNs {
		if own[f] {
			mark(p.v121Wants, last.Resolved[f])
		} else {
			mark(p.onlyThis, last.Resolved[f])
		}
	}
	for _, ps := range last.Providers {
		if !p.sources[ps.ID] {
			continue
		}
		if own[ps.ID] {
			mark(p.v121Wants, ps.Prefixes)
		} else {
			mark(p.onlyThis, ps.Prefixes)
		}
	}
	for _, set := range []map[string]bool{p.onlyThis, p.v121Wants} {
		for c := range set {
			p.thisWants[c] = true
		}
	}
	return p
}

// decide answers whether to release the marked entry with owner at canonical,
// and, when not, why (reported as skipped; "" for an entry v1.2.1 keeps
// anyway, which is left alone without a word).
func (p rollbackPlan) decide(owner, canonical string) (release bool, skipped string) {
	// Nothing overlapping unroutable_cidrs is wanted: the cycle revokes it.
	// Releasing it would turn a pending revocation into a permanent manual
	// authorisation.
	if p.unroutable != nil && p.unroutable.Overlaps(canonical) {
		return false, "overlaps unroutable_cidrs, not wanted by this version: left marked"
	}
	if !p.known {
		if p.statics[canonical] || (owner != ReservedOwner && p.sources[owner]) {
			return true, ""
		}
		return false, "not wanted by any source of this rule: left marked"
	}
	switch {
	case !p.thisWants[canonical]:
		return false, "not wanted by this version: left marked"
	case p.onlyThis[canonical] || !p.v121Wants[canonical]:
		return true, ""
	}
	return false, ""
}

func prepareRollbackRule(client ZoraxyClient, cfg *Config, rule RuleConfig, last *ReconcileResult) []JobOutcome {
	// A frozen rule cannot know what it wants: an unknown template's sources
	// would look unwanted here, while this version's cycle keeps them. Write
	// nothing and say so.
	if reason := IncompleteReason(cfg, rule); reason != "" {
		return []JobOutcome{{RuleID: rule.RuleID, Result: OutcomeFailed,
			Detail: fmt.Sprintf("rule is incomplete (%s): fix it before preparing a rollback", reason)}}
	}
	plan := newRollbackPlan(cfg, rule, last)

	entries, err := client.ListWhitelistIP(rule.RuleID)
	if err != nil {
		return []JobOutcome{{RuleID: rule.RuleID, Result: OutcomeFailed, Detail: "listing the rule failed: " + err.Error()}}
	}
	entries = append([]WhitelistEntry(nil), entries...)

	type written struct {
		key, failed string
	}
	var out []JobOutcome
	var done []written
	for _, e := range entries {
		owner, _, marked := parseMarker(e.Comment)
		if !marked {
			continue
		}
		release, skipped := plan.decide(owner, canonicalEntry(e.IP))
		if !release {
			if skipped != "" {
				out = append(out, JobOutcome{RuleID: rule.RuleID, CIDR: e.IP, Result: OutcomeSkipped, Detail: skipped})
			}
			continue
		}
		w := written{key: e.IP}
		if err := client.AddWhitelistIP(rule.RuleID, e.IP, releasedCommentOf(e.Comment)); err != nil {
			w.failed = "rewriting the comment failed: " + err.Error()
		}
		done = append(done, w)
	}
	if len(done) == 0 {
		return out
	}

	released := "released"
	if !plan.known {
		released = "released: this rule has no usable last cycle, so whether v1.2.1 keeps it could not be told — released rather than risk a lockout"
	}
	final, err := client.ListWhitelistIP(rule.RuleID)
	for _, w := range done {
		o := JobOutcome{RuleID: rule.RuleID, CIDR: w.key, Result: OutcomeDone, Detail: released}
		if err != nil {
			o.Result, o.Detail = OutcomeFailed, "the write was sent but re-listing the rule failed: "+err.Error()
		} else if e, present := findIP(final, w.key); !present {
			o.Result, o.Detail = OutcomeFailed, "the entry is no longer listed"
		} else if _, _, marked := parseMarker(e.Comment); marked {
			o.Result, o.Detail = OutcomeFailed, "the entry is not listed as a manual entry after the write"
		}
		if o.Result == OutcomeFailed && w.failed != "" {
			o.Detail = w.failed
		}
		out = append(out, o)
	}
	return out
}

// splitCIDRs reads the comma-separated cidrs parameter.
func splitCIDRs(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// storedForms splits keep, the stored spellings the panel names: on commas
// only, since a stored form is matched exactly, spaces included.
func storedForms(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if strings.TrimSpace(f) != "" {
			out = append(out, f)
		}
	}
	return out
}

// removeOf reads an adopt route's optional remove: a JSON list of the
// duplicate spellings the dialog listed, {ip, comment} each (the stored form
// exactly, and the comment as shown). Empty or absent names none.
func removeOf(r *http.Request) ([]NamedSpelling, error) {
	raw := strings.TrimSpace(r.FormValue("remove"))
	if raw == "" {
		return nil, nil
	}
	var out []NamedSpelling
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, errors.New("remove must be a JSON list of {ip, comment}")
	}
	for _, n := range out {
		if n.IP == "" {
			return nil, errors.New("remove must not name an empty spelling")
		}
	}
	return out, nil
}

var errJobsUnavailable = errors.New("the job queue is not available")

// jobRequest reads rule_id and cidrs, answering 400 itself when either is
// missing.
func (a *APIServer) jobRequest(w http.ResponseWriter, r *http.Request) (string, []string, bool) {
	if a.Jobs == nil {
		writeErr(w, http.StatusServiceUnavailable, errJobsUnavailable.Error())
		return "", nil, false
	}
	ruleID := r.FormValue("rule_id")
	cidrs := splitCIDRs(r.FormValue("cidrs"))
	if ruleID == "" || len(cidrs) == 0 {
		writeErr(w, http.StatusBadRequest, "rule_id and cidrs are required")
		return "", nil, false
	}
	return ruleID, cidrs, true
}

// handleAdopt queues an adopt job, bound to the duplicate spellings the
// operator's dialog listed (remove, with the comments shown; none on plain
// Adopt's one-click path; the attach dialog lists those of the adoptions
// ticked, from the preview's adoptable): the job removes no other. With
// attach_template it first saves the
// attach under the previewed revision: config first, comment second — the
// reverse, with a failed save, would leave a marked entry nothing desires,
// and the next cycle would revoke it.
func (a *APIServer) handleAdopt(w http.ResponseWriter, r *http.Request) {
	ruleID, cidrs, ok := a.jobRequest(w, r)
	if !ok {
		return
	}
	remove, err := removeOf(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if tpl := r.FormValue("attach_template"); tpl != "" {
		// The sources the operator chose to absorb go in the same save.
		absorb, err := absorbOf(r)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		c := change{Op: OpAttachAbsorb(Target{Rule: ruleID}, tpl, absorb), Revision: r.FormValue("revision"), Required: true}
		if !a.saveChange(w, c) {
			return
		}
	}
	// Bound to the spellings the dialog named: none on the one-click path.
	id := a.Jobs.Enqueue(Job{Kind: JobAdopt, RuleID: ruleID, CIDRs: cidrs, Keep: storedForms(r.FormValue("keep")),
		Remove: remove, RemoveNamedOnly: true})
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": id})
}

func (a *APIServer) handleRelease(w http.ResponseWriter, r *http.Request) {
	ruleID, cidrs, ok := a.jobRequest(w, r)
	if !ok {
		return
	}
	id := a.Jobs.Enqueue(Job{Kind: JobRelease, RuleID: ruleID, CIDRs: cidrs})
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": id})
}

// handlePrepareRollback queues a prepare-rollback job over every rule. The
// panel polls api/job for the released entries.
func (a *APIServer) handlePrepareRollback(w http.ResponseWriter, r *http.Request) {
	if a.Jobs == nil {
		writeErr(w, http.StatusServiceUnavailable, errJobsUnavailable.Error())
		return
	}
	id := a.Jobs.Enqueue(Job{Kind: JobPrepareRollback})
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": id})
}

func (a *APIServer) handleJob(w http.ResponseWriter, r *http.Request) {
	if a.Jobs == nil {
		writeErr(w, http.StatusNotFound, "unknown or expired job")
		return
	}
	st, ok := a.Jobs.Status(r.URL.Query().Get("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown or expired job")
		return
	}
	writeJSON(w, http.StatusOK, st)
}
