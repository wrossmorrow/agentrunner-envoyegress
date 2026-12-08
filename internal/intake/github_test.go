package intake

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ghServer is a fake GitHub REST API: it records the requests it served and
// replies with one canned page per requested page number.
type ghServer struct {
	*httptest.Server
	requests  []string
	authorizs []string
	pages     [][]ghComment
}

func newGHServer(t *testing.T, pages ...[]ghComment) *ghServer {
	t.Helper()
	s := &ghServer{pages: pages}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI())
		s.authorizs = append(s.authorizs, r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/issues/comments":
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			var items []ghComment
			if page-1 < len(s.pages) {
				items = s.pages[page-1]
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(items)
		// The real create-issue-comment route: /repos/o/r/issues/{n}/comments
		// (NOT /repos/o/r/issues/comments/{n}, which is not a create route).
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/repos/o/r/issues/") && strings.HasSuffix(r.URL.Path, "/comments"):
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ghComment{ID: 999, Body: body["body"]})
		default: // unknown repo: exercise the error path
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "Not Found"})
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func ghc(id int64, body, login, issueURL, htmlURL string) ghComment {
	c := ghComment{ID: id, Body: body, IssueURL: issueURL, HTMLURL: htmlURL, CreatedAt: "2026-12-08T12:00:00Z"}
	c.User.Login = login
	return c
}

func TestListIssueCommentsParsesAndPaginates(t *testing.T) {
	t.Parallel()
	full := make([]ghComment, 0, commentsPerPage)
	for i := range commentsPerPage {
		full = append(full, ghc(int64(i+1), Command+" api.example.com 1h page one request",
			"agent-runner", "https://api.github.com/repos/o/r/issues/7", "https://github.com/o/r/issues/7#issuecomment-1"))
	}
	page2 := []ghComment{ghc(4242, "plain conversation", "human",
		"https://api.github.com/repos/o/r/issues/9", "https://github.com/o/r/pull/9#issuecomment-2")}
	srv := newGHServer(t, full, page2)

	c, err := NewGitHubClient("s3cret-token", srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)
	got, err := c.ListIssueComments(context.Background(), "o/r", since)
	if err != nil {
		t.Fatalf("ListIssueComments: %v", err)
	}
	if len(got) != commentsPerPage+1 {
		t.Fatalf("got %d comments, want %d (both pages)", len(got), commentsPerPage+1)
	}
	last := got[len(got)-1]
	if last.ID != 4242 || last.IssueNumber != 9 || last.Author != "human" {
		t.Fatalf("second page comment = %+v", last)
	}
	first := got[0]
	if first.IssueNumber != 7 || first.Author != "agent-runner" || first.CreatedAt.Year() != 2026 {
		t.Fatalf("first comment = %+v", first)
	}
	// The `since` cursor must reach the API, and the token must never end up
	// in a returned error message.
	if !strings.Contains(srv.requests[0], "since=2026-12-08T11%3A00%3A00Z") {
		t.Errorf("requests[0] = %q, want the since cursor", srv.requests[0])
	}
	if srv.authorizs[0] != "Bearer s3cret-token" {
		t.Errorf("Authorization header = %q", srv.authorizs[0])
	}
}

func TestListIssueCommentsIssueNumberFallback(t *testing.T) {
	t.Parallel()
	srv := newGHServer(t, []ghComment{
		// No issue_url: fall back to html_url's /issues/<n>/ segment.
		ghc(1, "x", "agent-runner", "", "https://github.com/o/r/issues/12#issuecomment-5"),
	})
	c, err := NewGitHubClient("", srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.ListIssueComments(context.Background(), "o/r", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].IssueNumber != 12 {
		t.Fatalf("got %+v, want issue number 12 parsed from html_url", got)
	}
	if srv.authorizs[0] != "" {
		t.Errorf("no token configured, but Authorization = %q", srv.authorizs[0])
	}
}

func TestListIssueCommentsSkipsUndecidableComments(t *testing.T) {
	t.Parallel()
	srv := newGHServer(t, []ghComment{ghc(1, "no urls at all", "x", "", "")})
	c, _ := NewGitHubClient("", srv.URL, nil)
	got, err := c.ListIssueComments(context.Background(), "o/r", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("got %+v, want the comment skipped rather than guessed at", got)
	}
}

func TestListIssueCommentsValidatesRepo(t *testing.T) {
	t.Parallel()
	c, err := NewGitHubClient("", "https://example.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, repo := range []string{"", "o", "o/r/extra", "../etc/passwd", "o r"} {
		if _, err := c.ListIssueComments(context.Background(), repo, time.Time{}); err == nil {
			t.Fatalf("repo %q must be rejected", repo)
		}
	}
}

func TestReplyToIssuePostsBody(t *testing.T) {
	t.Parallel()
	var gotPath, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotBody = body["body"]
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(ghComment{ID: 999, Body: gotBody, CreatedAt: "2026-12-08T12:00:00Z"})
	}))
	t.Cleanup(srv.Close)

	c, err := NewGitHubClient("tok", srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ReplyToIssue(context.Background(), "o/r", 7, "Egress request recorded as pending ns/x."); err != nil {
		t.Fatalf("ReplyToIssue: %v", err)
	}
	if gotPath != "/repos/o/r/issues/7/comments" {
		t.Errorf("path = %q", gotPath)
	}
	if gotBody != "Egress request recorded as pending ns/x." {
		t.Errorf("body = %q", gotBody)
	}
	for _, bad := range []struct {
		issue int
		body  string
	}{
		{issue: 0, body: "hi"},
		{issue: -1, body: "hi"},
		{issue: 7, body: "   "},
	} {
		if err := c.ReplyToIssue(context.Background(), "o/r", bad.issue, bad.body); err == nil {
			t.Fatalf("ReplyToIssue(%d, %q) must fail", bad.issue, bad.body)
		}
	}
	if err := c.ReplyToIssue(context.Background(), "not-a-repo", 7, "hi"); err == nil {
		t.Fatal("ReplyToIssue must reject a malformed repo")
	}
}

func TestGitHubClientErrorsSurfaceStatusWithoutTheToken(t *testing.T) {
	t.Parallel()
	srv := newGHServer(t) // every path 404s
	c, _ := NewGitHubClient("s3cret-token", srv.URL, nil)
	_, err := c.ListIssueComments(context.Background(), "o/unknown-repo", time.Time{})
	if err == nil {
		t.Fatal("want an error for a 404 response")
	}
	if !strings.Contains(err.Error(), "404") {
		t.Errorf("error = %q, want it to carry the status", err)
	}
	if strings.Contains(err.Error(), "s3cret-token") {
		t.Errorf("error leaks the token: %q", err)
	}

	// An unreachable API is reported too (and still without the token).
	srv.Close()
	if _, err := c.ListIssueComments(context.Background(), "o/r", time.Time{}); err == nil {
		t.Fatal("want an error when the API is unreachable")
	} else if strings.Contains(err.Error(), "s3cret-token") {
		t.Errorf("error leaks the token: %q", err)
	}
}

func TestNewGitHubClientDefaults(t *testing.T) {
	t.Parallel()
	c, err := NewGitHubClient("", "  ", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.baseURL != DefaultGitHubAPIURL {
		t.Errorf("baseURL = %q, want %q", c.baseURL, DefaultGitHubAPIURL)
	}
	if c.http.Timeout <= 0 {
		t.Error("the default HTTP client must have a timeout")
	}
}
