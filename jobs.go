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

// Jobs are the plugin's only writes to Zoraxy outside reconciliation: adopt
// and release. They rewrite comments, so they must not race a
// cycle — one running on an older snapshot would list a freshly marked entry
// its config does not desire and revoke it. Handlers therefore only queue
// them; the loop goroutine drains the queue between cycles, each job on a
// fresh config snapshot, and stays Zoraxy's single plugin writer.

type JobKind string

const (
	JobAdopt   JobKind = "adopt"
	JobRelease JobKind = "release"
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
type JobOutcome struct {
	CIDR   string `json:"cidr"`
	Result string `json:"result"`
	Detail string `json:"detail"`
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
// queued while drain runs waits for the next drain.
func (q *JobQueue) drain(run func(Job) []JobOutcome) {
	q.mu.Lock()
	jobs := q.pending
	q.pending = nil
	q.mu.Unlock()
	for _, job := range jobs {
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
// what that config wants, so it rewrites no comment on its behalf.
func RunJob(client ZoraxyClient, cfg *Config, job Job) []JobOutcome {
	if cfg.TooNew() {
		return eachCIDR(job, OutcomeSkipped, ErrConfigTooNew.Error())
	}
	switch job.Kind {
	case JobAdopt:
		return RunAdopt(client, cfg, job)
	case JobRelease:
		return RunRelease(client, cfg, job)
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

// runQueuedJob is how the loop runs a job: on a fresh snapshot, with the store
// refusing the confirmation of any preview until it ends (see beginJob).
func runQueuedJob(client ZoraxyClient, store *ConfigStore, job Job) []JobOutcome {
	wc := &writeCounter{ZoraxyClient: client}
	cfg := store.beginJob()
	defer func() { store.endJob(wc.n > 0) }()
	return RunJob(wc, cfg, job)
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
		addErr := client.AddWhitelistIP(job.RuleID, t.canonical, adoptedComment(manual.Comment))
		if manual.IP != t.canonical {
			w.old = manual.IP
		}
		if addErr != nil || w.old != "" {
			// Another stored form: the old key goes only once the new one is
			// listed, so the address is never authorised by nobody. And a
			// write that answered with an error (a timeout) may have landed:
			// the listing says so, and the adoption is then finished.
			now, err := client.ListWhitelistIP(job.RuleID)
			e, present := findIP(now, t.canonical)
			_, _, marked := parseMarker(e.Comment)
			switch {
			case addErr != nil && (err != nil || !marked):
				w.failed = "adding the marked entry failed: " + addErr.Error()
			case err != nil:
				w.failed = "re-listing the rule failed, the original entry was kept: " + err.Error()
			case !present:
				w.failed = "the canonical form did not appear, the original entry was kept"
			case w.old != "":
				if err := client.RemoveWhitelistIP(job.RuleID, w.old); err != nil {
					w.failed = fmt.Sprintf("adopted as %s, but removing the old form %s failed: %v", t.canonical, w.old, err)
				}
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
