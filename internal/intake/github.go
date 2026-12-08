package intake

// Minimal GitHub REST client for the /egress-request comment intake.
//
// It is deliberately stdlib-only: no third-party GitHub SDK, so the intake
// adds no dependency (and no go.mod/go.sum churn) to the module. Only the two
// calls the intake needs exist — list issue/PR conversation comments and post
// a reply. The GitHub token is never logged or included in error text.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultGitHubAPIURL is the GitHub REST API base. Override it for GitHub
// Enterprise or for tests.
const DefaultGitHubAPIURL = "https://api.github.com"

// maxCommentPages bounds pagination so a pathological repo cannot spin the
// poll loop forever; comments are re-listed on the next poll anyway.
const maxCommentPages = 10

// commentsPerPage is the page size requested from the API.
const commentsPerPage = 100

var repoPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

// GitHubClient talks to the GitHub REST API over net/http.
type GitHubClient struct {
	token   string
	baseURL string
	http    *http.Client
}

// NewGitHubClient builds the client. token may be empty (public repos,
// read-only); baseURL empty means DefaultGitHubAPIURL. A trailing slash on
// baseURL is tolerated. hc nil installs a client with a 30s timeout.
func NewGitHubClient(token, baseURL string, hc *http.Client) (*GitHubClient, error) {
	base := strings.TrimSuffix(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultGitHubAPIURL
	}
	if _, err := url.Parse(base); err != nil {
		return nil, fmt.Errorf("intake: invalid GitHub API URL: %w", err)
	}
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &GitHubClient{token: strings.TrimSpace(token), baseURL: base, http: hc}, nil
}

// ListIssueComments lists issue and pull-request conversation comments
// created after since (the API's `since` filter is exclusive and RFC3339
// truncated to seconds), oldest first, following pagination.
func (g *GitHubClient) ListIssueComments(ctx context.Context, repo string, since time.Time) ([]IssueComment, error) {
	if err := validRepo(repo); err != nil {
		return nil, err
	}
	var out []IssueComment
	for page := 1; page <= maxCommentPages; page++ {
		q := url.Values{}
		q.Set("sort", "created")
		q.Set("direction", "asc")
		q.Set("per_page", strconv.Itoa(commentsPerPage))
		q.Set("page", strconv.Itoa(page))
		if !since.IsZero() {
			q.Set("since", since.UTC().Format(time.RFC3339))
		}
		var raw []ghComment
		if err := g.get(ctx, "/repos/"+repo+"/issues/comments?"+q.Encode(), &raw); err != nil {
			return nil, err
		}
		for _, c := range raw {
			ic, err := c.toIssueComment()
			if err != nil {
				continue // undecidable comment: skip it, never guess an issue
			}
			out = append(out, ic)
		}
		if len(raw) < commentsPerPage {
			break
		}
	}
	return out, nil
}

// ReplyToIssue posts a comment on the issue/PR conversation.
func (g *GitHubClient) ReplyToIssue(ctx context.Context, repo string, issue int, body string) error {
	if err := validRepo(repo); err != nil {
		return err
	}
	if issue <= 0 {
		return errors.New("intake: issue/PR number must be positive")
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("intake: reply body must not be empty")
	}
	var out ghComment
	// Create-issue-comment route: /repos/{owner}/{repo}/issues/{issue_number}/comments
	// (issues and PRs share it — PRs are issues). The /issues/comments/{n}
	// shape is GET/PATCH/DELETE on an existing comment, not a create route.
	return g.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/issues/%d/comments", repo, issue),
		map[string]string{"body": body}, &out)
}

// ghComment is the subset of GitHub's issue-comment JSON the intake reads.
type ghComment struct {
	ID        int64  `json:"id"`
	Body      string `json:"body"`
	HTMLURL   string `json:"html_url"`
	IssueURL  string `json:"issue_url"`
	CreatedAt string `json:"created_at"`
	User      struct {
		Login string `json:"login"`
	} `json:"user"`
}

func (c ghComment) toIssueComment() (IssueComment, error) {
	created, err := time.Parse(time.RFC3339, c.CreatedAt)
	if err != nil {
		return IssueComment{}, err
	}
	issue, err := issueNumber(c)
	if err != nil {
		return IssueComment{}, err
	}
	return IssueComment{
		ID:          c.ID,
		Body:        c.Body,
		Author:      strings.TrimSpace(c.User.Login),
		HTMLURL:     c.HTMLURL,
		IssueNumber: issue,
		CreatedAt:   created,
	}, nil
}

// issueNumber recovers the issue/PR number from GitHub's issue_url
// ("https://api.github.com/repos/o/r/issues/123"), falling back to html_url
// (".../issues/123#issuecomment-...").
func issueNumber(c ghComment) (int, error) {
	for _, raw := range []string{c.IssueURL, c.HTMLURL} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		seg := strings.Split(strings.Trim(u.Path, "/"), "/")
		for i, s := range seg {
			if s == "issues" && i+1 < len(seg) {
				if n, err := strconv.Atoi(seg[i+1]); err == nil && n > 0 {
					return n, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("intake: cannot determine the issue/PR number from %q", c.HTMLURL)
}

func validRepo(repo string) error {
	if !repoPattern.MatchString(repo) {
		return fmt.Errorf("intake: repo must be <owner>/<name>, got %q", repo)
	}
	return nil
}

func (g *GitHubClient) get(ctx context.Context, path string, out any) error {
	return g.do(ctx, http.MethodGet, path, nil, out)
}

// do performs one API call, decoding a JSON response into out (when non-nil).
// Errors name the path but never the token.
func (g *GitHubClient) do(ctx context.Context, method, path string, payload any, out any) error {
	var body io.Reader
	if payload != nil {
		buf, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = strings.NewReader(string(buf))
	}
	req, err := http.NewRequestWithContext(ctx, method, g.baseURL+path, body)
	if err != nil {
		return fmt.Errorf("intake: build GitHub request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if g.token != "" {
		req.Header.Set("Authorization", "Bearer "+g.token)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.http.Do(req)
	if err != nil {
		return fmt.Errorf("intake: GitHub %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("intake: read GitHub response for %s: %w", path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("intake: GitHub %s %s returned %s: %s", method, path, resp.Status, truncateForLog(string(data)))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("intake: decode GitHub response for %s: %w", path, err)
	}
	return nil
}

// truncateForLog bounds an API error body in logs (never contains the token;
// GitHub echoes only the request).
func truncateForLog(s string) string {
	const limit = 200
	r := []rune(s)
	if len(r) <= limit {
		return string(r)
	}
	return string(r[:limit]) + "..."
}
