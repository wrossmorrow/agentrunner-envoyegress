// /egress-request comment intake (issue #17): agents request temporary egress
// by posting a comment on the repo that owns the workflow, and this component
// turns that comment into a *pending* EgressGrant CR.
//
//	/egress-request <host> <ttl> <reason>
//
// The controller lives in this repo, with the CRD, the invariants and the
// write path: the agentrunner core never imports any of this, and it never
// reads EgressGrant itself (NOTES.md / docs/ARCHITECTURE.md). Polling (rather
// than a webhook receiver) is deliberate at current scale: no public inbound
// endpoint, no webhook signature secret to manage.
//
// Pending-vs-active (the same convention issue #16 settled, reused here):
// a pending record is an EgressGrant whose spec.approvedBy is empty. The CRD
// reserves status for observation only and nothing reconciles status into
// policy, so a status-based pending state could be misread as allowance;
// instead internal/grants.ConvertGrant *refuses* a CR without spec.approvedBy,
// so the enforcement plane can never allow from a pending comment request.
// Approval flips the existing admin-only marker (spec.approvedBy) through the
// validated write path (`proctor approve`), and a human — never the commenter
// — is the approver. No second CRD, no private grant store.
//
// Commit-then-notify: the CR write commits first; the reply comment on the
// issue/PR is the separately recorded outcome. A failed reply never rolls the
// commit back and is never retried into a second CR (dedup is on the CR
// itself, so a retried comment would only ever answer "already requested").
package intake

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// Command is the comment verb agents post to request temporary egress. It is
// part of the ratified contract (docs/ARCHITECTURE.md § "/egress-request
// comment contract") and is matched case-insensitively as the first word of a
// comment line (markdown quote markers stripped).
const Command = "/egress-request"

// RequestLabel marks EgressGrant CRs committed by the /egress-request comment
// intake. Comment requests carry it *in addition to* EscalationLabel so the
// existing lapsed-pending reaper reaps them; the label never affects
// enforcement (see IsPending).
const RequestLabel = "agentrunner.dev/egress-request"

// minReasonLen mirrors the CRD's spec.reason minLength: an empty or 1-2
// character justification is not attributable provenance.
const minReasonLen = 3

// maxSourceLen mirrors the CRD's spec.source maxLength (the comment URL).
const maxSourceLen = 1024

// usageHelp is appended to every rejection so the rejection is actionable for
// the agent (the agent is the client — same philosophy as the 403 body).
var usageHelp = "usage: `" + Command + " <host> <ttl> <reason>` — <host> is a hostname or a " +
	"`*.example.com` wildcard, <ttl> is a Go duration greater than 0s and no more than " + maxTTL.String() +
	", <reason> is a required justification of at least " + fmt.Sprint(minReasonLen) + " characters"

// ErrNotARequest marks a comment that is not a /egress-request at all: the
// poll loop skips those silently and posts nothing.
var ErrNotARequest = errors.New("intake: comment is not an /egress-request")

// CommentRequest is a validated /egress-request comment.
type CommentRequest struct {
	// Host is the normalized host pattern: a bare hostname or a
	// "*."-prefixed wildcard (the same syntax grants use).
	Host string
	// TTL is the requested duration: positive and <= 168h (the CRD's CEL cap).
	TTL time.Duration
	// Reason is the trimmed justification (caller-controlled, clamped to the
	// CRD's spec.reason maxLength before the CR is built).
	Reason string
}

// ParseRequest parses one comment body into a CommentRequest, or returns an
// error whose message is the rejection text posted back to the commenter.
//
// Parsing is strict and fail closed: one host per comment (multiple hosts
// need multiple comments), a bare hostname or "*.domain" wildcard (no ports,
// paths, URLs, or spaces), a positive Go duration TTL bounded by the CRD's
// 168h cap, and a required reason. Anything else is rejected with an
// actionable message and no CR.
func ParseRequest(body string) (CommentRequest, error) {
	line := requestLine(body)
	if line == "" {
		return CommentRequest{}, ErrNotARequest
	}
	args := strings.Fields(line)[1:]
	if len(args) < 2 {
		return CommentRequest{}, fmt.Errorf("%s rejected: expected <host>, <ttl> and <reason>. %s", Command, usageHelp)
	}
	req := CommentRequest{}
	hostRaw, ttlRaw := args[0], args[1]
	req.Reason = strings.Join(args[2:], " ")

	// Host: identical pattern rules to grants — bare hostname or "*." wildcard,
	// normalized through the same policy.NormalizeHost the decision core uses.
	wildcard := strings.HasPrefix(hostRaw, "*.")
	h, ok := policy.NormalizeHost(strings.TrimPrefix(hostRaw, "*."))
	if !ok {
		return CommentRequest{}, fmt.Errorf("%s rejected: %q is not a valid host pattern. %s", Command, hostRaw, usageHelp)
	}
	if wildcard {
		req.Host = "*." + h
	} else {
		req.Host = h
	}

	ttl, err := time.ParseDuration(ttlRaw)
	if err != nil {
		return CommentRequest{}, fmt.Errorf("%s rejected: %q is not a duration (try 30m or 48h). %s", Command, ttlRaw, usageHelp)
	}
	if ttl <= 0 {
		return CommentRequest{}, fmt.Errorf("%s rejected: %q must be a positive duration — there are no \"no expiry\" grants. %s", Command, ttlRaw, usageHelp)
	}
	// Re-validate the CRD's CEL cap here: admission is best-effort and a
	// bypassed schema must never extend a request past the documented maximum.
	if ttl > maxTTL {
		return CommentRequest{}, fmt.Errorf("%s rejected: %s exceeds the %s maximum (the CRD has no \"no expiry\" grants); request a shorter TTL or split it into separate requests. %s", Command, ttl, maxTTL, usageHelp)
	}
	req.TTL = ttl

	if len([]rune(strings.TrimSpace(req.Reason))) < minReasonLen {
		return CommentRequest{}, fmt.Errorf("%s rejected: a reason is required — grants must be attributable. %s", Command, usageHelp)
	}
	return req, nil
}

// requestLine returns the comment line that carries the command, or "" when
// the comment is not a request. Markdown quote markers are stripped, so a
// request posted as a quoted reply still parses; the command must still be the
// first word of its line, which is what keeps this component's own replies
// (they never start with the command) from being re-intaken.
func requestLine(body string) string {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		for strings.HasPrefix(trimmed, ">") {
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, ">"))
		}
		if trimmed == "" {
			continue
		}
		if fields := strings.Fields(trimmed); len(fields) > 0 && strings.EqualFold(fields[0], Command) {
			return trimmed
		}
	}
	return ""
}

// IssueComment is the subset of a GitHub issue/PR comment the intake needs.
// The comment may sit on an issue or on a pull request; IssueNumber is the
// conversation the reply goes back to.
type IssueComment struct {
	ID          int64
	Body        string
	Author      string
	HTMLURL     string
	IssueNumber int
	CreatedAt   time.Time
}

// CommentClient is the GitHub surface the comment intake uses. Implementations
// must never panic on a bad response: an error means "poll again", never
// "allow".
type CommentClient interface {
	// ListIssueComments returns issue/PR conversation comments created after
	// since, oldest first. since is the previous poll's start time (seeded to
	// the boot time on the first poll), so a comment created during an
	// in-flight poll is picked up by the next one (overlapping windows are
	// fine: comments are deduped by ID).
	ListIssueComments(ctx context.Context, repo string, since time.Time) ([]IssueComment, error)
	// ReplyToIssue posts a comment on the issue/PR conversation.
	ReplyToIssue(ctx context.Context, repo string, issue int, body string) error
}

// Comment outcome labels (used in logs and, on the reply, implied by the
// text; kept as stable tokens).
const (
	OutcomeRequestPending  = "request_pending"
	OutcomeRequestRejected = "request_rejected"
	OutcomeRequestExisting = "request_existing"
)

// CommentOutcome is the result of handling one comment: the reply body to
// post (empty when the comment was not a request) and whether a CR was
// committed for it.
type CommentOutcome struct {
	// Outcome is OutcomeRequestPending, OutcomeRequestRejected or
	// OutcomeRequestExisting.
	Outcome string
	// Ref is the committed (or already-existing) CR reference "namespace/name".
	Ref string
	// Reply is the comment body to post back; empty means post nothing.
	Reply string
	// Committed reports whether this call committed a new pending CR.
	Committed bool
	// Err is the commit error, when the CR write failed. The reply is still
	// posted (fail-open) so the agent learns its request was not recorded.
	Err error
}

// pollCursor is the per-repo poll state: overlapping `since` windows plus a
// monotonic ID high-water mark keep one comment from being handled twice
// without an unbounded set of processed IDs.
type pollCursor struct {
	since  time.Time
	lastID int64
}

// CommentIntake turns /egress-request comments into pending EgressGrant CRs.
type CommentIntake struct {
	store          Store
	gh             CommentClient
	logger         *slog.Logger
	namespace      string
	serviceAccount string
	now            func() time.Time
	// cursors holds one pollCursor per repo. Cursors must be per-repo: the
	// `since` window and the comment-ID high-water mark are only meaningful
	// within a single repository (comment IDs are global across GitHub, so a
	// shared high-water mark would skip another repo's newer comments, and a
	// shared `since` would drop the interval a second repo polled in the same
	// tick). `since` is seeded to the boot time (see boot), so the first List
	// for any repo after a restart never replays its comment history.
	cursors map[string]*pollCursor
	boot    time.Time
}

// CommentIntakeOption customizes a CommentIntake.
type CommentIntakeOption func(*CommentIntake)

// WithRequestServiceAccount narrows committed requests to one ServiceAccount
// within the namespace (the grant scope key is {namespace, serviceAccount}).
// Empty (default) means the whole namespace.
func WithRequestServiceAccount(sa string) CommentIntakeOption {
	return func(c *CommentIntake) { c.serviceAccount = strings.TrimSpace(sa) }
}

// WithCommentClock overrides the clock (tests).
func WithCommentClock(now func() time.Time) CommentIntakeOption {
	return func(c *CommentIntake) { c.now = now }
}

// NewCommentIntake builds the comment intake. store and gh are required;
// namespace is the Kubernetes namespace committed requests land in. A nil
// logger falls back to slog.Default.
//
// Each repo's poll cursor is seeded to the boot time, so the first List call
// for a repo after a (re)start passes a `since` and GitHub filters out that
// repo's earlier comment history. Without this the zero cursor would replay every historical
// comment on each rollout: stale replies on long-finished threads, and a
// fresh pending CR committed in place of every lapsed record (including
// lapsed approved ones), destroying approval provenance. The trade-off is
// accepted: comments posted while this component was down are missed — a
// missed request stays denied (fail-closed) and the agent can repost it,
// while a replayed one would churn grants nobody asked for.
func NewCommentIntake(store Store, gh CommentClient, namespace string, logger *slog.Logger, opts ...CommentIntakeOption) *CommentIntake {
	if logger == nil {
		logger = slog.Default()
	}
	c := &CommentIntake{store: store, gh: gh, logger: logger, namespace: namespace, now: time.Now,
		cursors: map[string]*pollCursor{}}
	for _, opt := range opts {
		opt(c)
	}
	// Seed every repo's cursor to process start (cold-start guard): cursors
	// are created lazily in PollOnce from c.boot.
	c.boot = c.now()
	return c
}

// PollOnce polls one repo once and handles every not-yet-seen comment. Each
// repo has its own cursor; the first poll after boot passes the boot-seeded
// cursor (see NewCommentIntake), so pre-boot history is never replayed.
//
// Ordering is commit-then-notify per comment: the pending CR is committed
// first, and only then is the reply comment posted. A reply failure is
// recorded (warn log) and never changes the committed state — it is never
// retried into a second CR, because dedup lives on the CR itself.
//
// It returns an error only when the poll itself (listing comments) failed;
// per-comment handling errors are recorded and do not abort the batch.
func (c *CommentIntake) PollOnce(ctx context.Context, repo string) error {
	if c == nil || c.store == nil || c.gh == nil || c.namespace == "" {
		return errors.New("intake: comment intake not wired")
	}
	start := c.now()
	cur := c.cursors[repo]
	if cur == nil {
		cur = &pollCursor{since: c.boot}
		c.cursors[repo] = cur
	}
	comments, err := c.gh.ListIssueComments(ctx, repo, cur.since)
	if err != nil {
		return fmt.Errorf("intake: list comments in %s: %w", repo, err)
	}
	sort.SliceStable(comments, func(i, j int) bool { return comments[i].ID < comments[j].ID })
	for _, cm := range comments {
		if cm.ID <= cur.lastID {
			continue // already handled in an earlier (overlapping) poll
		}
		cur.lastID = cm.ID
		if _, err := ParseRequest(cm.Body); err != nil {
			if errors.Is(err, ErrNotARequest) {
				continue // not a request; never reply to ordinary conversation
			}
			// Malformed request: reply with the actionable rejection, no CR.
			c.record(ctx, repo, cm, CommentOutcome{Outcome: OutcomeRequestRejected, Reply: rejectionReply(err)})
			continue
		}
		c.record(ctx, repo, cm, c.HandleComment(ctx, repo, cm))
	}
	// Back the cursor off one second: GitHub's `since` is exclusive and
	// second-granular, so a comment created in the poll-start second would
	// otherwise never be returned. The 1s overlap is deduplicated by lastID.
	cur.since = start.Add(-time.Second)
	return nil
}

// HandleComment handles one /egress-request comment without posting anything:
// validate (already done by the caller), dedup against open requests, then
// commit the pending CR. Commit failure is returned, never allowed to look
// like success.
func (c *CommentIntake) HandleComment(ctx context.Context, repo string, cm IssueComment) CommentOutcome {
	req, err := ParseRequest(cm.Body)
	if err != nil {
		if errors.Is(err, ErrNotARequest) {
			return CommentOutcome{}
		}
		return CommentOutcome{Outcome: OutcomeRequestRejected, Reply: rejectionReply(err)}
	}

	// Dedup: an existing open request (pending) or approved grant covering the
	// same {host, namespace, scope} means no second CR — reply instead.
	existing, err := c.findCovering(ctx, req.Host)
	if err != nil {
		// Fail closed on the write, not on the answer: no CR is committed and
		// the agent is told to retry rather than shown a false confirmation.
		// This is a transient intake failure (the dedup lookup failed), not a
		// policy decision, so the reply uses the retry-suggesting copy.
		return CommentOutcome{Outcome: OutcomeRequestRejected, Err: err,
			Reply: commitFailedReply(fmt.Errorf("could not check existing requests: %w", err))}
	}
	if existing != nil {
		return CommentOutcome{Outcome: OutcomeRequestExisting, Ref: Ref(existing),
			Reply: alreadyReply(existing, req.Host)}
	}

	obj, err := c.requestCR(cm, req)
	if err != nil {
		return CommentOutcome{Outcome: OutcomeRequestRejected, Reply: rejectionReply(err)}
	}
	committed, isNew, cerr := c.commitRequestCR(ctx, obj, req.Host)
	if cerr != nil {
		return CommentOutcome{Outcome: OutcomeRequestRejected, Err: cerr, Reply: commitFailedReply(cerr)}
	}
	if !isNew {
		// Lost a race for the same deterministic name and the winner is a
		// live record (a concurrent comment, or an admin/escalation CR for
		// the same tuple): the winner is the record. Never fan out a second
		// CR.
		return CommentOutcome{Outcome: OutcomeRequestExisting, Ref: Ref(committed), Reply: alreadyReply(committed, req.Host)}
	}
	ref := Ref(committed)
	c.logger.Info("egress request recorded as pending",
		slog.String("ref", ref),
		slog.String("repo", repo),
		slog.String("author", cm.Author),
		slog.String("host", req.Host),
		slog.Duration("ttl", req.TTL))
	return CommentOutcome{
		Outcome:   OutcomeRequestPending,
		Ref:       ref,
		Committed: true,
		Reply:     pendingReply(ref, req, cm),
	}
}

// commitRequestCR commits the pending CR for one request. When the
// deterministic name already exists, a lapsed record is stale, not a dedup
// target: it is deleted (resourceVersion-preconditioned, exactly like the
// sibling escalation path in commitEscalation) and the fresh CR is committed,
// so a lapsed pending or — worse, since approved CRs are never reaped —
// lapsed approved record can never permanently wedge this
// {host, namespace, serviceAccount} tuple with "already pending/approved".
// A terminal denied record is NOT a lapse, even once its TTL has passed:
// it is never deleted or replaced (issue #48: the pre-commit covering
// scans treat the denial as blocking, and the record stands until an
// operator deletes it), so the denial is
// reused as-is and answered with the deny-specific reply. A live record,
// or one that changed concurrently between the expiry check and the delete,
// is reused instead: never more than one CR for the tuple.
// When isNew is false, the returned object is the winning record to reuse.
func (c *CommentIntake) commitRequestCR(ctx context.Context, obj *unstructured.Unstructured, host string) (*unstructured.Unstructured, bool, error) {
	created, cerr := c.store.Create(ctx, obj)
	if cerr == nil {
		if created != nil {
			obj = created
		}
		return obj, true, nil
	}
	if !alreadyExists(cerr) {
		return nil, false, fmt.Errorf("commit pending request: %w", cerr)
	}
	got, gerr := c.store.Get(ctx, obj.GetNamespace(), obj.GetName())
	if gerr != nil {
		return nil, false, fmt.Errorf("commit pending request: %w", cerr)
	}
	if IsDenied(got) {
		// Terminal denied state (issues #46/#48): a denial is not a lapse,
		// however old the record is. Delete-and-recreate would re-open the
		// tuple with no operator action; reuse the denied CR instead and let
		// the reply state the denial. The reaper spares denied CRs, so this
		// record stands until an operator deletes it.
		return got, false, nil
	}
	exp, ok := Expiry(got)
	if !ok || c.now().Before(exp) {
		// Live record (or an undecidable expiry — fail safe: never delete a
		// record whose lapse cannot be established): reuse it.
		return got, false, nil
	}
	c.logger.Info("replacing lapsed request CR to re-open the request path",
		slog.String("ref", Ref(got)), slog.String("host", host))
	if derr := c.store.DeleteIfUnchanged(ctx, got.GetNamespace(), got.GetName(), got.GetResourceVersion()); derr != nil {
		switch {
		case notFound(derr):
			// The reaper got it first: fall through and commit the fresh CR.
		case conflict(derr):
			// The CR changed concurrently (e.g. an approval landed after this
			// read): the lapse decision is stale — reuse the changed record
			// rather than destroy it. Re-read so the reply reflects the new
			// state (falling back to the pre-delete copy on a read failure).
			if fresh, ferr := c.store.Get(ctx, got.GetNamespace(), got.GetName()); ferr == nil {
				return fresh, false, nil
			}
			return got, false, nil
		default:
			return nil, false, fmt.Errorf("delete lapsed request CR %s: %w", Ref(got), derr)
		}
	}
	created, cerr = c.store.Create(ctx, obj)
	if cerr != nil {
		if alreadyExists(cerr) {
			// Another creator won between the delete and this create.
			if got2, gerr := c.store.Get(ctx, obj.GetNamespace(), obj.GetName()); gerr == nil {
				return got2, false, nil
			}
		}
		return nil, false, fmt.Errorf("commit pending request: %w", cerr)
	}
	if created != nil {
		obj = created
	}
	return obj, true, nil
}

// record posts the outcome's reply as the separately-recorded notification.
// Fail-open: a posting failure is logged and never affects the committed CR.
func (c *CommentIntake) record(ctx context.Context, repo string, cm IssueComment, out CommentOutcome) {
	if out.Reply == "" {
		return
	}
	if cm.IssueNumber <= 0 {
		c.logger.Warn("cannot reply: comment has no issue/PR number",
			slog.String("repo", repo), slog.String("comment", cm.HTMLURL))
		return
	}
	if err := c.gh.ReplyToIssue(ctx, repo, cm.IssueNumber, out.Reply); err != nil {
		// Fail-open, like audit shipping: the committed CR stands, the
		// notification is what failed. Never retried (no duplicate CR path).
		c.logger.Error("egress request reply comment failed (fail-open; committed state stands)",
			slog.String("repo", repo),
			slog.Int("issue", cm.IssueNumber),
			slog.String("outcome", out.Outcome),
			slog.String("ref", out.Ref),
			slog.String("error", err.Error()))
		return
	}
	if out.Err != nil {
		// The commit failed but the agent was told; keep it visible.
		c.logger.Error("egress request not recorded",
			slog.String("repo", repo), slog.String("outcome", out.Outcome), slog.String("error", out.Err.Error()))
	}
}

// findCovering returns a covering CR (pending, denied, or approved, not
// lapsed) in the configured namespace whose host patterns cover host in the
// configured scope, or nil when nothing covers it. A denied covering CR is
// returned too, regardless of its TTL: a denial is not a lapse — it stands
// until an operator deletes it (issue #48) — and the reply renders the
// deny-specific copy rather than "already pending". This applies to any
// covering name, not just this path's deterministic one: an escalation-path
// or operator-written denial of the same {host, namespace, scope} must not
// lapse out of coverage and re-open the denied tuple (mirroring
// commitRequestCR's AlreadyExists → IsDenied branch). An
// undecidable expiry counts as covering: dedup is conservative, because a
// duplicate CR is the failure mode to avoid and a stale record is reaped by
// the reaper.
//
// Like the escalation/approval cross-door scans, this one runs pre-commit
// and is best-effort across doors (exact within a single CR): a covering
// denial committed after it is not seen by a concurrent write. See
// findDeniedCovering in intake.go for the remedies considered.
//
// A denied covering record outranks any other covering record in the reply
// (issue #48 review): names sort deterministically, so a pending/approved
// sibling could otherwise suppress the deny-specific copy and tell the agent
// a human will still review a tuple a denial covers. No CR is committed
// either way — this only fixes which reply the agent sees.
//
// It lists every CR in the namespace, not just comment-intake ones: an
// admin-written or escalation CR covering the same {host, namespace, scope}
// is exactly the "already requested/approved" case the contract asks for.
func (c *CommentIntake) findCovering(ctx context.Context, host string) (*unstructured.Unstructured, error) {
	objs, err := c.store.List(ctx, c.namespace, "")
	if err != nil {
		return nil, fmt.Errorf("list existing requests: %w", err)
	}
	var first *unstructured.Unstructured
	for _, obj := range objs {
		if obj == nil || !coversRequest(obj, host, c.serviceAccount) {
			continue
		}
		if IsDenied(obj) {
			// Denied records are exempt from the lapse skip (a denial is
			// terminal, not a stale record, issue #48) and outrank other
			// covering records (issue #48 review): return it immediately so a
			// pending/approved sibling that sorts ahead in list order cannot
			// suppress the deny-specific reply.
			return obj, nil
		}
		if exp, ok := Expiry(obj); ok && !c.now().Before(exp) {
			continue // lapsed: a new request is legitimate
		}
		if first == nil {
			first = obj
		}
	}
	return first, nil
}

// coversRequest reports whether obj's host patterns cover host within the
// given serviceAccount scope. Matching uses the same policy matcher as the
// static allowlist (wildcards include the apex), so a pending request for
// "*.example.com" is recognized as covering "api.example.com"; a requested
// wildcard pattern also matches an identical recorded pattern.
func coversRequest(obj *unstructured.Unstructured, host, serviceAccount string) bool {
	agentJustifiable, ajErr := hostList(obj, "agentJustifiable")
	adminOnly, aoErr := hostList(obj, "adminOnly")
	if ajErr != nil || aoErr != nil {
		return false // malformed host list: never treat it as covering
	}
	hosts := append(append([]string{}, agentJustifiable...), adminOnly...)
	if len(hosts) == 0 {
		return false
	}
	if strings.HasPrefix(host, "*.") {
		if !patternRecorded(hosts, host) {
			return false
		}
	} else if !policy.NewPolicy(hosts).Evaluate(host).Allowed {
		return false
	}
	objSA, _, saErr := unstructured.NestedString(obj.Object, "spec", "scope", "serviceAccount")
	if saErr != nil {
		return false
	}
	return strings.TrimSpace(objSA) == strings.TrimSpace(serviceAccount)
}

// patternRecorded reports whether hosts lists the same wildcard pattern.
func patternRecorded(hosts []string, pattern string) bool {
	for _, h := range hosts {
		if strings.EqualFold(h, pattern) {
			return true
		}
	}
	return false
}

// requestCR builds the pending EgressGrant CR for one request. approvedBy is
// deliberately absent so the CR is pending (IsPending) and grants.ConvertGrant
// refuses it — enforcement cannot allow from a comment request.
func (c *CommentIntake) requestCR(cm IssueComment, req CommentRequest) (*unstructured.Unstructured, error) {
	// Provenance: the commenter is the requester, the reason is the
	// justification, and the comment URL is the source reference. Caller-
	// controlled strings are clamped to the CRD's maxLength limits so the
	// Create cannot be rejected for oversized strings (which would lose the
	// only operator-visible record).
	reason := clampString(fmt.Sprintf("%s (requested by @%s, comment #%d)", req.Reason, cm.Author, cm.IssueNumber), maxReasonLen)
	requestedBy := clampString("@"+cm.Author, maxRequestedByLen)
	if requestedBy == "@" {
		return nil, errors.New("comment has no author; the request is not attributable")
	}
	// Validate through the same constructor the decision core uses, so a
	// malformed request can never be committed.
	if _, err := proctor.NewGrant(proctor.EgressGrant{
		Hosts:          []string{req.Host},
		Namespace:      c.namespace,
		ServiceAccount: c.serviceAccount,
		ExpiresAt:      c.now().Add(req.TTL),
		Justification:  reason,
		RequestedBy:    requestedBy,
	}); err != nil {
		return nil, err
	}
	spec := map[string]any{
		"ttl":         req.TTL.String(),
		"requestedBy": requestedBy,
		"reason":      reason,
		"hosts": map[string]any{
			"agentJustifiable": []any{req.Host},
		},
	}
	if url := clampString(cm.HTMLURL, maxSourceLen); url != "" {
		spec["source"] = url
	}
	if c.serviceAccount != "" {
		spec["scope"] = map[string]any{"serviceAccount": c.serviceAccount}
	}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "egress.agentrunner.dev/v1alpha1",
		"kind":       "EgressGrant",
		"metadata": map[string]any{
			"name":      requestCRName(req.Host, c.namespace, c.serviceAccount),
			"namespace": c.namespace,
			"labels": map[string]any{
				EscalationLabel: "true", // reuse the lapsed-pending reaper
				RequestLabel:    "true",
			},
		},
		"spec": spec,
	}}
	return obj, nil
}

// requestCRName derives a deterministic CR name from the request scope
// {host, namespace, serviceAccount} so a repeated comment reuses (and is
// answered by) the one open record instead of fanning out CRs.
func requestCRName(host, namespace, serviceAccount string) string {
	sum := sha256.Sum256([]byte(host + "\x00" + namespace + "\x00" + serviceAccount))
	return "egress-req-" + hex.EncodeToString(sum[:])[:16]
}

// Reply texts. The agent is the client: every outcome states what happened
// and that access stays denied until a human approves. Replies deliberately
// never start with the command verb, so they are never re-intaken.
// None of these start with the command verb: a reply is itself a comment the
// poller sees, and a reply that re-parsed as a request would loop.
func rejectionReply(err error) string {
	return fmt.Sprintf("Egress request rejected: %s\n\nNo EgressGrant was created; egress to this host stays denied.", errMessage(err))
}

func commitFailedReply(err error) string {
	return fmt.Sprintf("Egress request could not be recorded: %s\n\nNo EgressGrant was created; egress stays denied. "+
		"This is an intake failure, not a policy decision — please post the request again shortly.", errMessage(err))
}

func pendingReply(ref string, req CommentRequest, cm IssueComment) string {
	return fmt.Sprintf("Egress request recorded as pending `%s` for `%s` (ttl %s, requested by @%s).\n\n"+
		"A human reviewer must still approve it; egress to this host stays denied until then.",
		ref, req.Host, req.TTL, cm.Author)
}

func alreadyReply(obj *unstructured.Unstructured, host string) string {
	if IsDenied(obj) {
		// Denied is terminal (issue #48): a denied CR carries no approvedBy,
		// so without this branch it would render as "already pending" and
		// tell the agent a human reviewer will still approve it — false for
		// a record that was explicitly rejected. Check before IsPending.
		return fmt.Sprintf("Egress request for `%s` was denied: `%s` is a terminal denial record.\n\n"+
			"The request is not pending and no new EgressGrant was created; egress stays denied until an operator deletes the denial record.", host, Ref(obj))
	}
	if IsPending(obj) {
		return fmt.Sprintf("Egress request for `%s` is already pending: `%s` covers it.\n\n"+
			"No duplicate EgressGrant was created; egress stays denied until a human approves that request.", host, Ref(obj))
	}
	return fmt.Sprintf("Egress request for `%s` is already approved: `%s` covers it.\n\nNo new EgressGrant was created.", host, Ref(obj))
}

func errMessage(err error) string {
	if err == nil {
		return "invalid request"
	}
	return strings.TrimSpace(err.Error())
}
