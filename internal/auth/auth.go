package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DefaultTimeout bounds how long a challenge waits for its answer. It stays
// well under sshd's 120s LoginGraceTime.
const DefaultTimeout = 60 * time.Second

var (
	ErrTimeout   = errors.New("timed out waiting for the answer")
	ErrCancelled = errors.New("challenge cancelled")
)

type Broker struct {
	logger  *slog.Logger
	baseURL string
	timeout time.Duration

	mu      sync.Mutex
	pending map[string]*Challenge
}

// New creates a broker. baseURL is where users reach the gateway's HTTP
// listener ("" when there is none, e.g. stdio mode); a non-positive timeout
// selects DefaultTimeout.
func New(logger *slog.Logger, baseURL string, timeout time.Duration) *Broker {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Broker{
		logger:  logger,
		baseURL: strings.TrimRight(baseURL, "/"),
		timeout: timeout,
		pending: map[string]*Challenge{},
	}
}

func (b *Broker) HasPages() bool { return b != nil && b.baseURL != "" }

func (b *Broker) Timeout() time.Duration { return b.timeout }

func (b *Broker) Pending() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.pending)
}

type Challenge struct {
	ID      string
	Target  string
	Message string
	Echo    bool

	url    string
	broker *Broker
	result chan string // buffered; receives the answer exactly once
	closed chan struct{}
}

func (c *Challenge) URL() string { return c.url }

// New registers a challenge. Always finish it with Wait or Cancel so it is
// removed.
func (b *Broker) New(target, message string, echo bool) *Challenge {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(err)
	}
	c := &Challenge{
		ID:      hex.EncodeToString(raw[:]),
		Target:  target,
		Message: message,
		Echo:    echo,
		broker:  b,
		result:  make(chan string, 1),
		closed:  make(chan struct{}),
	}
	if b.baseURL != "" {
		c.url = b.baseURL + "/auth/" + c.ID
	}
	b.mu.Lock()
	b.pending[c.ID] = c
	b.mu.Unlock()
	return c
}

func (b *Broker) take(id string) (*Challenge, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.pending[id]
	if ok {
		delete(b.pending, id)
	}
	return c, ok
}

// Submit delivers an answer. It reports false when the challenge is unknown,
// already answered, or expired: answers are single-use.
func (b *Broker) Submit(id, answer string) bool {
	c, ok := b.take(id)
	if !ok {
		return false
	}
	c.result <- answer
	return true
}

func (c *Challenge) Cancel() {
	if _, ok := c.broker.take(c.ID); ok {
		close(c.closed)
	}
}

// Wait blocks until the answer arrives, the challenge times out, is
// cancelled, or ctx ends. The challenge is gone afterwards in every case.
func (c *Challenge) Wait(ctx context.Context) (string, error) {
	timer := time.NewTimer(c.broker.timeout)
	defer timer.Stop()
	select {
	case a := <-c.result:
		return a, nil
	case <-c.closed:
		return "", ErrCancelled
	case <-timer.C:
		c.Cancel()
		select {
		case a := <-c.result:
			return a, nil
		default:
		}
		return "", ErrTimeout
	case <-ctx.Done():
		c.Cancel()
		return "", ctx.Err()
	}
}

func (b *Broker) Handler() http.Handler {
	return http.HandlerFunc(b.serve)
}

var page = template.Must(template.New("auth").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Interstellar authentication</title>
<style>body{font:16px system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem}
input{font:inherit;width:100%;box-sizing:border-box;padding:.5rem;margin:.5rem 0}
button{font:inherit;padding:.5rem 1.2rem}.t{color:#555}</style></head>
<body>
{{if .Done}}<h1>Thanks</h1><p>The answer was delivered. You can close this tab.</p>
{{else if .Gone}}<h1>Expired</h1><p>This request is no longer pending. Ask the agent to retry.</p>
{{else}}<h1>Authentication required</h1>
<p class="t">Target: <strong>{{.Target}}</strong></p>
<p>{{.Message}}</p>
<form method="post"><input name="answer" {{if .Echo}}type="text"{{else}}type="password"{{end}} autocomplete="off" autofocus required>
<button type="submit">Submit</button></form>{{end}}
</body></html>`))

type pageData struct {
	Target, Message  string
	Echo, Done, Gone bool
}

func (b *Broker) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	w.Header().Set("X-Frame-Options", "DENY")

	id := strings.TrimPrefix(r.URL.Path, "/auth/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet:
		b.mu.Lock()
		c, ok := b.pending[id]
		b.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = page.Execute(w, pageData{Gone: true})
			return
		}
		_ = page.Execute(w, pageData{Target: c.Target, Message: c.Message, Echo: c.Echo})
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		answer := r.PostForm.Get("answer")
		if answer == "" {
			http.Error(w, "empty answer", http.StatusBadRequest)
			return
		}
		if !b.Submit(id, answer) {
			w.WriteHeader(http.StatusGone)
			_ = page.Execute(w, pageData{Gone: true})
			return
		}
		b.logger.Info("interactive challenge answered")
		_ = page.Execute(w, pageData{Done: true})
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
