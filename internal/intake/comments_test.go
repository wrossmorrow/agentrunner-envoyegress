package intake

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// fakeGitHub is an in-memory CommentClient: canned comments per repo, and
// recorded replies. It can be made to fail the reply (fail-open path) or the
// listing (poll failure).
type fakeGitHub struct {
	comments []IssueComment
	// byRepo, when non-nil, overrides comments per repo: ListIssueComments
	// returns only the comments registered for the polled repo.
	byRepo  map[string][]IssueComment
	replies []fakeReply
	// since records the cursor of the last poll (windows overlap by design).
	since time.Time
	// sinceByRepo records the `since` cursor per repo (per-repo cursors must
	// never bleed into each other).
	sinceByRepo map[string]time.Time
	polls       int
	failGet     error
	failPut     error
}

type fakeReply struct {
	repo  string
	issue int
	body  string
}

func (f *fakeGitHub) ListIssueComments(_ context.Context, repo string, since time.Time) ([]IssueComment, error) {
	f.polls++
	f.since = since
	if f.sinceByRepo == nil {
		f.sinceByRepo = map[string]time.Time{}
	}
	f.sinceByRepo[repo] = since
	if f.failGet != nil {
		return nil, f.failGet
	}
	comments := f.comments
	if f.byRepo != nil {
		comments = f.byRepo[repo]
	}
	var out []IssueComment
	for _, c := range comments {
		if !since.IsZero() && !c.CreatedAt.After(since) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeGitHub) ReplyToIssue(_ context.Context, repo string, issue int, body string) error {
	if f.failPut != nil {
		return f.failPut
	}
	f.replies = append(f.replies, fakeReply{repo: repo, issue: issue, body: body})
	return nil
}

var _ CommentClient = (*fakeGitHub)(nil)

func testClock(t time.Time) CommentIntakeOption {
	return WithCommentClock(func() time.Time { return t })
}

func requestComment(host, ttl, reason string) IssueComment {
	return requestCommentBody(Command + " " + host + " " + ttl + " " + reason)
}

// requestCommentBody builds a valid /egress-request comment. CreatedAt is one
// second past the fixed test clock: NewCommentIntake seeds the poll cursor to
// the boot time, so the comment must be created strictly after it (the fake
// honors `since` like GitHub does).
func requestCommentBody(body string) IssueComment {
	return IssueComment{
		ID:          101,
		Body:        body,
		Author:      "agent-runner",
		HTMLURL:     "https://github.com/o/r/issues/7#issuecomment-101",
		IssueNumber: 7,
		CreatedAt:   time.Date(2026, 12, 8, 12, 0, 1, 0, time.UTC),
	}
}

// TestParseRequest covers the ratified comment contract: one host (exact or
// wildcard), a bounded positive TTL, a required reason.
func TestParseRequest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		body    string
		want    CommentRequest
		reject  string
		notACmd bool
	}{
		{
			name: "exact host",
			body: "/egress-request wrossmorrowart.com 48h need to fetch release notes",
			want: CommentRequest{Host: "wrossmorrowart.com", TTL: 48 * time.Hour, Reason: "need to fetch release notes"},
		},
		{
			name: "wildcard host, case-insensitive command, uppercase host",
			body: "/EGRESS-REQUEST *.Example.COM 30m mirror traffic",
			want: CommentRequest{Host: "*.example.com", TTL: 30 * time.Minute, Reason: "mirror traffic"},
		},
		{
			name: "quoted reply still parses",
			body: "> /egress-request api.example.com 1h retrying the request",
			want: CommentRequest{Host: "api.example.com", TTL: time.Hour, Reason: "retrying the request"},
		},
		{name: "not a request", body: "looks fine to me", notACmd: true},
		{name: "empty", body: "   ", notACmd: true},
		{
			name:   "missing ttl and reason",
			body:   "/egress-request api.example.com",
			reject: "usage:",
		},
		{
			name:   "host with a port",
			body:   "/egress-request api.example.com:443 1h port in the host",
			reject: "not a valid host pattern",
		},
		{
			name:   "host is a URL",
			body:   "/egress-request https://api.example.com 1h url as host",
			reject: "not a valid host pattern",
		},
		{
			name:   "ttl is not a duration",
			body:   "/egress-request api.example.com soon fetch something",
			reject: "not a duration",
		},
		{
			name:   "ttl is zero",
			body:   "/egress-request api.example.com 0s fetch something",
			reject: "positive duration",
		},
		{
			name:   "ttl above the 168h cap",
			body:   "/egress-request api.example.com 169h fetch something for a long migration",
			reject: "exceeds the 168h0m0s maximum",
		},
		{
			name:   "reason missing",
			body:   "/egress-request api.example.com 1h",
			reject: "reason is required",
		},
		{
			name:   "reason too short",
			body:   "/egress-request api.example.com 1h no",
			reject: "reason is required",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseRequest(tc.body)
			switch {
			case tc.notACmd:
				if !errors.Is(err, ErrNotARequest) {
					t.Fatalf("ParseRequest(%q) error = %v, want ErrNotARequest", tc.body, err)
				}
			case tc.reject != "":
				if err == nil || !strings.Contains(err.Error(), tc.reject) {
					t.Fatalf("ParseRequest(%q) error = %v, want it to mention %q", tc.body, err, tc.reject)
				}
				if got != (CommentRequest{}) {
					t.Fatalf("rejected request must not return a request: %+v", got)
				}
			default:
				if err != nil {
					t.Fatalf("ParseRequest(%q): unexpected error %v", tc.body, err)
				}
				if got != tc.want {
					t.Fatalf("ParseRequest(%q) = %+v, want %+v", tc.body, got, tc.want)
				}
			}
		})
	}
}

// TestParseRequestFindsTheCommandLine covers comments that carry the command
// on a later line (and quoted replies), while never treating an arbitrary
// mention of the verb as a request.
func TestParseRequestFindsTheCommandLine(t *testing.T) {
	t.Parallel()
	got, err := ParseRequest("Please review this:\n> /egress-request api.example.com 2h quoted request line\nthanks")
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	if got.Host != "api.example.com" || got.Reason != "quoted request line" {
		t.Fatalf("ParseRequest = %+v", got)
	}
	for _, body := range []string{
		"see /egress-request docs for details",           // mid-line mention
		"Egress request recorded as pending `ns/x` here", // this component's own reply
	} {
		if _, err := ParseRequest(body); !errors.Is(err, ErrNotARequest) {
			t.Fatalf("ParseRequest(%q) = %v, want ErrNotARequest", body, err)
		}
	}
}

// TestPollOnceRecordsPendingRequest is verification (a): a valid comment
// commits a pending CR with the commenter's provenance and the requested TTL,
// and confirms by reply. It must not be enforceable (no approvedBy).
func TestPollOnceRecordsPendingRequest(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := newFakeStore()
	gh := &fakeGitHub{comments: []IssueComment{requestComment("wrossmorrowart.com", "48h", "need the release notes")}}
	ci := NewCommentIntake(store, gh, "agentrunner-egress", nil,
		WithRequestServiceAccount("agent-runner"), testClock(now))

	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if store.count() != 1 {
		t.Fatalf("store has %d CRs, want 1", store.count())
	}
	obj, err := store.Get(context.Background(), "agentrunner-egress", onlyCRName(t, store))
	if err != nil {
		t.Fatal(err)
	}
	if !IsPending(obj) {
		t.Fatal("committed CR must be pending (empty spec.approvedBy): it must never allow egress")
	}
	if !IsEscalation(obj) || obj.GetLabels()[RequestLabel] != "true" {
		t.Fatalf("CR labels = %v, want the escalation + request markers", obj.GetLabels())
	}
	ttl, _, _ := unstructured.NestedString(obj.Object, "spec", "ttl")
	if ttl != (48 * time.Hour).String() {
		t.Errorf("spec.ttl = %q, want %q", ttl, (48 * time.Hour).String())
	}
	requestedBy, _, _ := unstructured.NestedString(obj.Object, "spec", "requestedBy")
	if requestedBy != "@agent-runner" {
		t.Errorf("spec.requestedBy = %q, want the comment author", requestedBy)
	}
	reason, _, _ := unstructured.NestedString(obj.Object, "spec", "reason")
	for _, want := range []string{"need the release notes", "@agent-runner"} {
		if !strings.Contains(reason, want) {
			t.Errorf("spec.reason = %q, want it to contain %q", reason, want)
		}
	}
	source, _, _ := unstructured.NestedString(obj.Object, "spec", "source")
	if source != "https://github.com/o/r/issues/7#issuecomment-101" {
		t.Errorf("spec.source = %q, want the comment URL", source)
	}
	sa, _, _ := unstructured.NestedString(obj.Object, "spec", "scope", "serviceAccount")
	if sa != "agent-runner" {
		t.Errorf("spec.scope.serviceAccount = %q, want the configured scope", sa)
	}
	hosts, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "hosts", "agentJustifiable")
	if len(hosts) != 1 || hosts[0] != "wrossmorrowart.com" {
		t.Errorf("spec.hosts.agentJustifiable = %v, want [wrossmorrowart.com]", hosts)
	}
	if len(gh.replies) != 1 {
		t.Fatalf("got %d replies, want 1", len(gh.replies))
	}
	if gh.replies[0].issue != 7 || !strings.Contains(gh.replies[0].body, "pending") {
		t.Errorf("reply = %+v, want a pending confirmation on issue 7", gh.replies[0])
	}
	if strings.HasPrefix(gh.replies[0].body, Command) {
		t.Error("the reply must never start with the command verb (it would be re-intaken)")
	}
}

// TestPollOnceRejectsInvalidRequests is verification (b): an invalid host or
// TTL gets an actionable rejection reply and no CR.
func TestPollOnceRejectsInvalidRequests(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, body, want string }{
		{"bad host", Command + " https://api.example.com 1h a URL is not a host pattern", "not a valid host pattern"},
		{"ttl over cap", Command + " api.example.com 200h a TTL beyond the CRD cap", "exceeds the 168h0m0s maximum"},
		{"bad ttl", Command + " api.example.com yesterday a TTL that is not a duration", "not a duration"},
		{"no reason", Command + " api.example.com 1h", "reason is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newFakeStore()
			gh := &fakeGitHub{comments: []IssueComment{requestCommentBody(tc.body)}}
			ci := NewCommentIntake(store, gh, "ns", nil, testClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)))
			if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
				t.Fatalf("PollOnce: %v", err)
			}
			if store.count() != 0 {
				t.Fatalf("store has %d CRs, want 0 for a rejected request", store.count())
			}
			if len(gh.replies) != 1 {
				t.Fatalf("got %d replies, want 1 rejection", len(gh.replies))
			}
			if !strings.Contains(gh.replies[0].body, tc.want) {
				t.Errorf("reply = %q, want it to mention %q", gh.replies[0].body, tc.want)
			}
			if !strings.Contains(gh.replies[0].body, "denied") {
				t.Errorf("reply = %q, want it to state that egress stays denied", gh.replies[0].body)
			}
		})
	}
}

// TestPollOnceIgnoresOrdinaryComments makes sure the poller never replies to
// conversation that is not a request.
func TestPollOnceIgnoresOrdinaryComments(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	gh := &fakeGitHub{comments: []IssueComment{{ID: 5, Body: "thanks!", Author: "human", IssueNumber: 3,
		CreatedAt: time.Now().Add(time.Hour)}}}
	ci := NewCommentIntake(store, gh, "ns", nil)
	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if len(gh.replies) != 0 || store.count() != 0 {
		t.Fatalf("replies = %d, CRs = %d, want 0/0", len(gh.replies), store.count())
	}
}

// TestPollOnceDedupes is verification (c): an existing open request or an
// approved grant covering the same {host, namespace, scope} produces no
// second CR — only an "already requested/approved" reply.
func TestPollOnceDedupes(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	created := metav1.NewTime(now.Add(-time.Hour))

	for _, tc := range []struct {
		name     string
		existing func() *unstructured.Unstructured
		want     string
	}{
		{
			name: "pending request already covers the host",
			existing: func() *unstructured.Unstructured {
				return pendingCR("ns", "egress-req-open", "api.example.com", "24h", created)
			},
			want: "already pending",
		},
		{
			name: "wildcard request covers a new subdomain",
			existing: func() *unstructured.Unstructured {
				o := pendingCR("ns", "egress-req-open", "*.example.com", "24h", created)
				_ = unstructured.SetNestedSlice(o.Object, []any{"*.example.com"}, "spec", "hosts", "agentJustifiable")
				return o
			},
			want: "already pending",
		},
		{
			name: "approved grant already covers the host",
			existing: func() *unstructured.Unstructured {
				return approvedCR("ns", "egress-req-done", "api.example.com", "24h", created, "alice")
			},
			want: "already approved",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newFakeStore()
			store.seed(tc.existing())
			gh := &fakeGitHub{comments: []IssueComment{requestComment("api.example.com", "1h", "please let me through")}}
			// The seeded records are scoped to the "builder" ServiceAccount,
			// matching this intake's configured scope.
			ci := NewCommentIntake(store, gh, "ns", nil,
				WithRequestServiceAccount("builder"), testClock(now))

			if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
				t.Fatalf("PollOnce: %v", err)
			}
			if store.count() != 1 {
				t.Fatalf("store has %d CRs, want the single pre-existing one (no duplicate)", store.count())
			}
			if len(gh.replies) != 1 || !strings.Contains(gh.replies[0].body, tc.want) {
				t.Fatalf("replies = %+v, want one mentioning %q", gh.replies, tc.want)
			}
		})
	}
}

// TestPollOnceWildcardRepeatDoesNotDuplicate checks that repeating a wildcard
// request (whose own pattern is never "covered" by host matching) still
// reuses the one CR via the deterministic name.
func TestPollOnceWildcardRepeatDoesNotDuplicate(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	base := time.Now().Truncate(time.Second)
	cm := requestComment("*.example.com", "24h", "mirror traffic for the build")
	cm.CreatedAt = base.Add(time.Second) // after the boot-seeded cursor
	gh := &fakeGitHub{comments: []IssueComment{cm}}
	ci := NewCommentIntake(store, gh, "ns", nil, testClock(base))

	for i := range 2 {
		if i == 1 {
			// The same request posted again as a fresh comment.
			gh.comments = []IssueComment{{ID: 202, Body: cm.Body, Author: cm.Author,
				HTMLURL: cm.HTMLURL, IssueNumber: cm.IssueNumber, CreatedAt: base.Add(2 * time.Second)}}
		}
		if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
	}
	if store.count() != 1 {
		t.Fatalf("store has %d CRs, want 1 (repeated wildcard request must reuse the record)", store.count())
	}
	if len(gh.replies) != 2 {
		t.Fatalf("replies = %d, want one per comment", len(gh.replies))
	}
}

// TestPollOnceAllowsAfterLapse makes sure dedup does not wedge a scope
// forever: a lapsed record on the deterministic name — the normal terminal
// state of this flow (approved, then lapsed; approved CRs are never reaped) —
// must be replaced by a fresh pending CR instead of being answered "already
// approved" forever.
func TestPollOnceAllowsAfterLapse(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := newFakeStore()
	name := requestCRName("api.example.com", "ns", "")
	store.seed(approvedCR("ns", name, "api.example.com", "1h", metav1.NewTime(now.Add(-2*time.Hour)), "alice"))
	gh := &fakeGitHub{comments: []IssueComment{requestComment("api.example.com", "1h", "still need it after the lapse")}}
	ci := NewCommentIntake(store, gh, "ns", nil, testClock(now))

	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if store.count() != 1 {
		t.Fatalf("store has %d CRs, want exactly 1: the lapsed approved record must be replaced, not wedge the tuple", store.count())
	}
	objs, err := store.List(context.Background(), "ns", RequestLabel)
	if err != nil || len(objs) != 1 || !IsPending(objs[0]) {
		t.Fatalf("list = %+v (err %v), want the fresh pending replacement CR", objs, err)
	}
	if len(gh.replies) != 1 || !strings.Contains(gh.replies[0].body, "pending") {
		t.Fatalf("replies = %+v, want a fresh pending confirmation, not an 'already approved' answer", gh.replies)
	}
}

// TestPollOnceDeniedRecordStaysDenied guards the issue #48 invariant on the
// comment path: a terminal denied CR is never delete-and-recreated (which
// would re-open the tuple with no operator action), however lapsed it is,
// and the reply states the denial instead of "already pending" (a denied CR
// carries no approvedBy, so IsPending would otherwise render it as pending).
func TestPollOnceDeniedRecordStaysDenied(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name   string
		lapsed bool
	}{
		{"lapsed denial is not treated as a lapse", true},
		{"live denial covers the host", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newFakeStore()
			name := requestCRName("api.example.com", "ns", "builder")
			// deniedCR is scoped to the "builder" ServiceAccount, matching this
			// intake's configured scope. Lapsed variant: created 2h ago with a
			// 1h TTL (past expiry); live variant: still within its 24h TTL.
			ttl, created := 24*time.Hour, metav1.NewTime(now.Add(-time.Minute))
			if tc.lapsed {
				ttl, created = time.Hour, metav1.NewTime(now.Add(-2*time.Hour))
			}
			store.seed(deniedCR("ns", name, "api.example.com", ttl.String(), created))
			gh := &fakeGitHub{comments: []IssueComment{requestComment("api.example.com", "1h", "retrying a denied request")}}
			ci := NewCommentIntake(store, gh, "ns", nil,
				WithRequestServiceAccount("builder"), testClock(now))

			if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
				t.Fatalf("PollOnce: %v", err)
			}
			if store.count() != 1 {
				t.Fatalf("store has %d CRs, want the single denied one (a denial must never be recreated)", store.count())
			}
			obj, err := store.Get(context.Background(), "ns", name)
			if err != nil {
				t.Fatal(err)
			}
			if !IsDenied(obj) {
				t.Fatal("the terminal denial record must survive untouched (issue #48 invariant)")
			}
			if len(gh.replies) != 1 {
				t.Fatalf("replies = %+v, want exactly one", gh.replies)
			}
			body := gh.replies[0].body
			if !strings.Contains(body, "denied") {
				t.Errorf("reply = %q, want the deny-specific copy", body)
			}
			if strings.Contains(body, "already pending") || strings.Contains(body, "recorded as pending") {
				t.Errorf("reply = %q, must not present a denied request as pending", body)
			}
			if strings.HasPrefix(body, Command) {
				t.Error("the reply must never start with the command verb (it would be re-intaken)")
			}
		})
	}
}

// TestPollOnceDeniedCoveringDifferentNameBlocksReopen covers the same
// issue #48 invariant for a denial recorded under a name this path did not
// choose — e.g. an escalation-path (egress-esc-*) or operator-written
// denied CR covering the same {host, namespace, serviceAccount}: once its
// TTL passes it must still cover the tuple, so /egress-request is answered
// with the deny-specific copy instead of committing a fresh pending
// egress-req-* CR that would re-open the denied tuple with no operator action.
func TestPollOnceDeniedCoveringDifferentNameBlocksReopen(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := newFakeStore()
	// A lapsed denial on the escalation-path name for the same tuple: the
	// deterministic request name below differs, so commitRequestCR's
	// AlreadyExists branch cannot rescue it — findCovering must not lapse it.
	deniedName := "egress-esc-deniedcovering" // distinct from requestCRName's name
	store.seed(deniedCR("ns", deniedName, "api.example.com", "1h", metav1.NewTime(now.Add(-2*time.Hour))))
	gh := &fakeGitHub{comments: []IssueComment{requestComment("api.example.com", "1h", "retrying a denied request under another name")}}
	ci := NewCommentIntake(store, gh, "ns", nil,
		WithRequestServiceAccount("builder"), testClock(now))

	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if store.count() != 1 {
		t.Fatalf("store has %d CRs, want the single denied one: a lapsed denial on another name must not re-open the tuple", store.count())
	}
	obj, err := store.Get(context.Background(), "ns", deniedName)
	if err != nil {
		t.Fatal(err)
	}
	if !IsDenied(obj) {
		t.Fatal("the terminal denial record must survive untouched (issue #48 invariant)")
	}
	if len(gh.replies) != 1 {
		t.Fatalf("replies = %+v, want exactly one", gh.replies)
	}
	body := gh.replies[0].body
	if !strings.Contains(body, "denied") {
		t.Errorf("reply = %q, want the deny-specific copy", body)
	}
	if strings.Contains(body, "already pending") || strings.Contains(body, "recorded as pending") {
		t.Errorf("reply = %q, must not present a denied request as pending", body)
	}
	if strings.HasPrefix(body, Command) {
		t.Error("the reply must never start with the command verb (it would be re-intaken)")
	}
}

// Denials outrank other covering records in the reply (issue #48 review):
// findCovering lists the whole namespace and names sort deterministically —
// "egress-esc-*" sorts ahead of the comment path's "egress-req-*" — so a
// pending/approved sibling would otherwise be returned first and suppress
// the deny-specific reply. A covering denial must win the reply even when a
// live pending record for the same tuple sorts ahead of it.
func TestPollOnceCoveringDenialOutranksPendingSibling(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := newFakeStore()
	deniedName := requestCRName("api.example.com", "ns", "builder") // egress-req-* sorts after egress-esc-*
	pendingName := "egress-esc-pendingcovering"                     // sorts ahead of the denial
	store.seed(pendingCR("ns", pendingName, "api.example.com", "24h", metav1.NewTime(now.Add(-time.Minute))))
	store.seed(deniedCR("ns", deniedName, "api.example.com", "24h", metav1.NewTime(now.Add(-time.Minute))))
	gh := &fakeGitHub{comments: []IssueComment{requestComment("api.example.com", "1h", "retrying a request under a pending sibling")}}
	ci := NewCommentIntake(store, gh, "ns", nil,
		WithRequestServiceAccount("builder"), testClock(now))

	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	// Nothing committed and nothing mutated: the reply is the only outcome.
	if store.count() != 2 {
		t.Fatalf("store has %d CRs, want the original 2 untouched", store.count())
	}
	if len(gh.replies) != 1 {
		t.Fatalf("replies = %+v, want exactly one", gh.replies)
	}
	body := gh.replies[0].body
	if !strings.Contains(body, "denied") {
		t.Errorf("reply = %q, want the deny-specific copy (a denial covers the tuple)", body)
	}
	if strings.Contains(body, "already pending") || strings.Contains(body, "recorded as pending") {
		t.Errorf("reply = %q, must not let a pending sibling suppress the denial reply", body)
	}
}

// TestPollOnceLapsedCollisionKeepsConcurrentChange guards the replacement
// delete: if the lapsed CR changes concurrently (here: an approval commits
// between the intake's read and its delete), the resourceVersion
// precondition refuses the delete and the changed record is reused — the
// approval is never destroyed.
func TestPollOnceLapsedCollisionKeepsConcurrentChange(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := newFakeStore()
	name := requestCRName("api.example.com", "ns", "")
	store.seed(pendingCR("ns", name, "api.example.com", "1h", metav1.NewTime(now.Add(-2*time.Hour))))
	store.beforeDeleteIfUnchanged = func(namespace, crName string) {
		obj, err := store.Get(context.Background(), namespace, crName)
		if err != nil {
			t.Fatalf("concurrent approval: %v", err)
		}
		if err := unstructured.SetNestedField(obj.Object, "alice", "spec", "approvedBy"); err != nil {
			t.Fatalf("concurrent approval: %v", err)
		}
		if _, err := store.Update(context.Background(), obj); err != nil {
			t.Fatalf("concurrent approval: %v", err)
		}
	}
	gh := &fakeGitHub{comments: []IssueComment{requestComment("api.example.com", "1h", "still need it after the lapse")}}
	ci := NewCommentIntake(store, gh, "ns", nil, testClock(now))

	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if store.count() != 1 {
		t.Fatalf("store has %d CRs, want the concurrent approval to stand (1 CR, no replacement)", store.count())
	}
	objs, _ := store.List(context.Background(), "ns", "")
	if len(objs) != 1 || IsPending(objs[0]) {
		t.Fatalf("the concurrent approval must survive, got %+v", objs)
	}
	if len(gh.replies) != 1 || !strings.Contains(gh.replies[0].body, "already approved") {
		t.Fatalf("replies = %+v, want an 'already approved' answer for the changed record", gh.replies)
	}
}

// TestPollOnceReplyFailureIsFailOpen is verification (d): a failing comment
// post after a successful CR write leaves the CR in place, records the
// failure, and never retries into a duplicate CR.
func TestPollOnceReplyFailureIsFailOpen(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	gh := &fakeGitHub{
		comments: []IssueComment{requestComment("api.example.com", "1h", "need it for the migration")},
		failPut:  errors.New("github: 500 Internal Server Error"),
	}
	ci := NewCommentIntake(store, gh, "ns", nil, testClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)))

	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if store.count() != 1 {
		t.Fatalf("store has %d CRs, want the committed CR to stand after the reply failed", store.count())
	}

	// A repeated comment (agent retries) must not create a second CR: dedup
	// lives on the CR, not on the reply.
	gh.comments = []IssueComment{{
		ID: 102, Body: Command + " api.example.com 1h need it for the migration", Author: "agent-runner",
		HTMLURL: "https://github.com/o/r/issues/7#issuecomment-102", IssueNumber: 7,
		CreatedAt: time.Now().Add(time.Hour),
	}}
	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("second PollOnce: %v", err)
	}
	if store.count() != 1 {
		t.Fatalf("store has %d CRs after the retry, want 1 (no duplicate CR)", store.count())
	}
}

// TestPollOnceCommitFailureRecordsError checks the other side of
// commit-then-notify: a CR write failure is reported to the agent and no CR
// exists, and the poll error is surfaced (not silently swallowed).
func TestPollOnceCommitFailureRecordsError(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	store.failCreate = errors.New("api server unavailable")
	gh := &fakeGitHub{comments: []IssueComment{requestComment("api.example.com", "1h", "need it for the migration")}}
	ci := NewCommentIntake(store, gh, "ns", nil, testClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)))

	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if store.count() != 0 {
		t.Fatalf("store has %d CRs, want 0", store.count())
	}
	if len(gh.replies) != 1 || !strings.Contains(gh.replies[0].body, "could not be recorded") {
		t.Fatalf("replies = %+v, want one recording the commit failure", gh.replies)
	}
}

// TestPollOnceCursorsArePerRepo guards the multi-repo fix: the poll cursor
// (since window + ID high-water mark) is per-repo. With a shared cursor, repo
// B's first poll in a tick inherits repo A's advanced `since` (dropping every
// B comment created in the interval) and A's larger comment IDs would skip
// B's returned comments via the high-water mark — silently losing every
// request on every repo but the first.
func TestPollOnceCursorsArePerRepo(t *testing.T) {
	t.Parallel()
	boot := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	// The clock advances between boot and the first tick: A's poll moves a
	// shared cursor to now-1s, which is after both comments' creation times.
	clock := boot
	store := newFakeStore()
	gh := &fakeGitHub{byRepo: map[string][]IssueComment{
		"o/a": {{ID: 300, Body: Command + " a.example.com 1h first repo's request",
			Author: "agent-runner", HTMLURL: "https://github.com/o/a/issues/1#issuecomment-300",
			IssueNumber: 1, CreatedAt: boot.Add(10 * time.Second)}},
		"o/b": {{ID: 100, Body: Command + " b.example.com 1h second repo's request",
			Author: "agent-runner", HTMLURL: "https://github.com/o/b/issues/2#issuecomment-100",
			IssueNumber: 2, CreatedAt: boot.Add(20 * time.Second)}},
	}}
	ci := NewCommentIntake(store, gh, "ns", nil, WithCommentClock(func() time.Time { return clock }))
	clock = boot.Add(31 * time.Second)

	for _, repo := range []string{"o/a", "o/b"} {
		if err := ci.PollOnce(context.Background(), repo); err != nil {
			t.Fatalf("PollOnce %s: %v", repo, err)
		}
	}
	// B's cursor must start from the boot time, not from A's advanced one.
	if got := gh.sinceByRepo["o/b"]; !got.Equal(boot) {
		t.Errorf("o/b since = %v, want the boot-seeded cursor %v (shared cursor from o/a)", got, boot)
	}
	// Both comments are handled: two CRs (different hosts) and two replies.
	if store.count() != 2 {
		t.Fatalf("store has %d CRs, want 2 (one per repo's request)", store.count())
	}
	if len(gh.replies) != 2 {
		t.Fatalf("replies = %+v, want one per repo", gh.replies)
	}
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if _, err := store.Get(context.Background(), "ns", requestCRName(host, "ns", "")); err != nil {
			t.Errorf("no CR committed for %s: %v", host, err)
		}
	}
}

// TestPollOnceDedupLookupFailureAsksForRetry guards the transient-failure
// copy: a k8s API blip during the dedup lookup is an intake failure, not a
// policy decision, so the reply must tell the agent to retry (the request is
// dropped from the poll stream — lastID advances — so a rejection that
// invites no action would lose it permanently).
func TestPollOnceDedupLookupFailureAsksForRetry(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	store.failList = errors.New("api server unavailable")
	gh := &fakeGitHub{comments: []IssueComment{requestComment("api.example.com", "1h", "need it for the migration")}}
	ci := NewCommentIntake(store, gh, "ns", nil, testClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)))

	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if store.count() != 0 {
		t.Fatalf("store has %d CRs, want 0 (fail closed on the lookup error)", store.count())
	}
	if len(gh.replies) != 1 {
		t.Fatalf("replies = %+v, want one reply", gh.replies)
	}
	body := gh.replies[0].body
	if !strings.Contains(body, "could not be recorded") || !strings.Contains(body, "post the request again") {
		t.Fatalf("reply = %q, want the retry-suggesting intake-failure copy, not a plain rejection", body)
	}
}

// TestPollOnceOverlappingWindowsDoesNotReprocess keeps the poll cursor honest:
// overlapping `since` windows plus the ID high-water mark mean one comment is
// handled once.
func TestPollOnceOverlappingWindowsDoesNotReprocess(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := newFakeStore()
	cm := requestComment("api.example.com", "1h", "need it for the migration")
	gh := &fakeGitHub{comments: []IssueComment{cm}}
	ci := NewCommentIntake(store, gh, "ns", nil, testClock(now))

	for range 3 {
		if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
	}
	if store.count() != 1 {
		t.Fatalf("store has %d CRs, want 1 (an overlapping window must not re-process)", store.count())
	}
	if len(gh.replies) != 1 {
		t.Fatalf("replies = %d, want 1", len(gh.replies))
	}
	// The cursor backs off one second: GitHub's `since` is exclusive and
	// second-granular, so a comment created in the poll-start second would
	// otherwise never be returned by any later poll. The overlap is
	// deduplicated by the ID high-water mark (asserted above).
	if want := now.Add(-time.Second); !gh.since.Equal(want) {
		t.Errorf("since = %v, want the poll start backed off one second (%v)", gh.since, want)
	}
}

// TestPollOnceSeedsCursorAtBoot guards the cold-start replay fix: the cursor
// is seeded to the boot time, so the first List goes out with a non-zero
// `since` and pre-boot comments are never reprocessed — no stale replies on
// old threads, and a lapsed (even approved) CR is never silently replaced on
// a restart without a new human request.
func TestPollOnceSeedsCursorAtBoot(t *testing.T) {
	t.Parallel()
	boot := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	store := newFakeStore()
	name := requestCRName("api.example.com", "ns", "")
	// A historical request whose CR lapsed long before boot: a replay would
	// delete this record and commit a fresh pending CR with no new request.
	store.seed(approvedCR("ns", name, "api.example.com", "1h", metav1.NewTime(boot.Add(-72*time.Hour)), "alice"))
	gh := &fakeGitHub{comments: []IssueComment{
		{ID: 50, Body: Command + " api.example.com 1h old request from before the restart",
			Author: "agent-runner", HTMLURL: "https://github.com/o/r/issues/7#issuecomment-50",
			IssueNumber: 7, CreatedAt: boot.Add(-time.Hour)},
		requestComment("other.example.com", "1h", "new request after the restart"),
	}}
	ci := NewCommentIntake(store, gh, "ns", nil, testClock(boot))

	if err := ci.PollOnce(context.Background(), "o/r"); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if gh.since.IsZero() {
		t.Fatal("first poll must pass the boot-seeded `since`, not the zero cursor (full-history replay)")
	}
	if !gh.since.Equal(boot) {
		t.Errorf("since = %v, want the boot time %v", gh.since, boot)
	}
	// Only the post-boot comment is handled: exactly one reply, and the
	// lapsed historical record is untouched (no provenance destroyed, no
	// replacement CR committed without a new request for its tuple).
	if len(gh.replies) != 1 || !strings.Contains(gh.replies[0].body, "pending") {
		t.Fatalf("replies = %+v, want exactly one pending confirmation for the post-boot comment", gh.replies)
	}
	obj, err := store.Get(context.Background(), "ns", name)
	if err != nil {
		t.Fatal(err)
	}
	if IsPending(obj) {
		t.Fatal("the lapsed approved record must survive the restart untouched: pre-boot comments are not replayed")
	}
}

// TestPollOnceNotWired guards the fail-closed wiring check.
func TestPollOnceNotWired(t *testing.T) {
	t.Parallel()
	ci := NewCommentIntake(newFakeStore(), &fakeGitHub{}, "", nil)
	if err := ci.PollOnce(context.Background(), "o/r"); err == nil {
		t.Fatal("PollOnce without a namespace must fail closed")
	}
}

func onlyCRName(t *testing.T, s *fakeStore) string {
	t.Helper()
	objs, err := s.List(context.Background(), "", RequestLabel)
	if err != nil || len(objs) != 1 {
		t.Fatalf("list request CRs: %v (n=%d)", err, len(objs))
	}
	return objs[0].GetName()
}
