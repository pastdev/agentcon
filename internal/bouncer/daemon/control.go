package daemon

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/pastdev/agentcon/pkg/bouncer/claims"
	"github.com/pastdev/agentcon/pkg/bouncer/mgmt"
	"github.com/pastdev/agentcon/pkg/bouncer/problem"
	"github.com/pastdev/agentcon/pkg/bouncer/prompt"
)

// Control serves the /_bouncer/ API used by the CLI. Every call requires
// the admin token from the state directory.
func (d *Daemon) Control() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_bouncer/status", func(w http.ResponseWriter, _ *http.Request) {
		cfg := d.Config()
		var profiles []string
		for name := range cfg.Profiles {
			profiles = append(profiles, name)
		}
		done, startupErr := d.Startup()
		errText := ""
		if startupErr != nil {
			errText = startupErr.Error()
		}
		writeJSON(w, mgmt.Status{
			Config: cfg.Path, Profiles: profiles, DefaultProfile: cfg.DefaultProfile,
			Sessions: len(d.listSessions()), PendingPrompts: len(d.Prompts.List()), Watchers: d.watchers.count(),
			CA: d.CA.CertPath(), CABundle: d.CA.BundlePath(),
			Ready: done && startupErr == nil, Error: errText,
		})
	})
	mux.HandleFunc("POST /_bouncer/sessions", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ID, Profile, Label, TTL string
			Claims                  map[string][]string
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			controlError(w, http.StatusBadRequest, err.Error())
			return
		}
		// Claims are compared exactly, so input the decoder would change
		// is refused rather than decoded.
		err = checkStrictJSON(raw)
		if err != nil {
			controlError(w, http.StatusBadRequest, err.Error())
			return
		}
		err = json.Unmarshal(raw, &body)
		if err != nil {
			controlError(w, http.StatusBadRequest, err.Error())
			return
		}
		seed, err := claims.FromMap(body.Claims)
		if err != nil {
			controlError(w, http.StatusBadRequest, "claims: "+err.Error())
			return
		}
		var ttl time.Duration
		if body.TTL != "" {
			if ttl, err = time.ParseDuration(body.TTL); err != nil {
				controlError(w, http.StatusBadRequest, "ttl: "+err.Error())
				return
			}
		}
		rec, err := d.CreateSession(body.ID, body.Profile, body.Label, ttl, seed)
		if err != nil {
			controlError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, mgmt.NewSession{SessionRecord: rec.wire(), ProxyAddr: d.proxyAddr, SSHAddr: d.sshAddr, Placeholders: d.Placeholders(), SSHHosts: d.SSHHosts(), SignerURL: d.SignerURL(rec.Profile)})
	})
	mux.HandleFunc("GET /_bouncer/sessions", func(w http.ResponseWriter, _ *http.Request) {
		recs := d.listSessions()
		out := make([]mgmt.SessionRecord, 0, len(recs))
		for i := range recs {
			out = append(out, recs[i].wire())
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("DELETE /_bouncer/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !d.EndSession(r.PathValue("id")) {
			controlError(w, http.StatusNotFound, "no such session")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /_bouncer/prompts", func(w http.ResponseWriter, r *http.Request) {
		// A watcher's poll is its lease: while it polls, opted-in requests
		// prompt instead of failing fast.
		if id := r.URL.Query().Get("watcher"); id != "" {
			if !d.Config().Prompts.CLIEnabled() {
				controlError(w, http.StatusForbidden, errPromptsCLIDisabled)
				return
			}
			if !validWatcherID.MatchString(id) {
				controlError(w, http.StatusBadRequest, "watcher id must be 1 to 64 letters, digits, '-', or '_'")
				return
			}
			d.watchers.touch(id)
		}
		writeJSON(w, d.Prompts.List())
	})
	mux.HandleFunc("DELETE /_bouncer/watchers/{id}", func(w http.ResponseWriter, r *http.Request) {
		d.watchers.release(r.PathValue("id"))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /_bouncer/prompts/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !d.Config().Prompts.CLIEnabled() {
			controlError(w, http.StatusForbidden, errPromptsCLIDisabled)
			return
		}
		// Created, when set, must match the prompt's creation time, so an
		// answer never settles a newer prompt that reused the id.
		var body struct {
			Allow    bool      `json:"allow"`
			Remember bool      `json:"remember"`
			Value    string    `json:"value"`
			Created  time.Time `json:"created"`
		}
		err := json.NewDecoder(r.Body).Decode(&body)
		if err != nil {
			controlError(w, http.StatusBadRequest, err.Error())
			return
		}
		ref := prompt.Ref{ID: r.PathValue("id"), Created: body.Created}
		err = d.Prompts.AnswerRef(ref, prompt.Answer{Allow: body.Allow, Remember: body.Remember, Value: body.Value})
		writePromptResult(w, err)
	})
	mux.HandleFunc("DELETE /_bouncer/prompts/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !d.Config().Prompts.CLIEnabled() {
			controlError(w, http.StatusForbidden, errPromptsCLIDisabled)
			return
		}
		ref := prompt.Ref{ID: r.PathValue("id")}
		v := r.URL.Query().Get("created")
		if v != "" {
			created, err := time.Parse(time.RFC3339Nano, v)
			if err != nil {
				controlError(w, http.StatusBadRequest, "created: "+err.Error())
				return
			}
			ref.Created = created
		}
		writePromptResult(w, d.Prompts.DeclineRef(ref))
	})
	mux.HandleFunc("GET /_bouncer/ca", func(w http.ResponseWriter, _ *http.Request) {
		bundle, err := d.CA.BundlePEM()
		if err != nil {
			controlError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, mgmt.Trust{
			CertPEM:       string(d.CA.CertPEM()),
			BundlePEM:     string(bundle),
			SSHKnownHosts: d.CA.SSHKnownHostsLine(d.SSHHosts()),
		})
	})
	mux.HandleFunc("POST /_bouncer/reload", func(w http.ResponseWriter, _ *http.Request) {
		if err := d.Reload(); err != nil {
			controlError(w, http.StatusBadRequest, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /_bouncer/credentials/provided", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			controlError(w, http.StatusBadRequest, err.Error())
			return
		}
		for k, v := range body {
			if k == "" || v == "" {
				controlError(w, http.StatusBadRequest, "provided keys and values must be non-empty")
				return
			}
		}
		d.creds.SetProvided(body)
		d.retryStartup()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /_bouncer/credentials/sources/env", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			controlError(w, http.StatusBadRequest, err.Error())
			return
		}
		for k, v := range body {
			if k == "" || v == "" {
				controlError(w, http.StatusBadRequest, "env overlay keys and values must be non-empty")
				return
			}
		}
		d.creds.SetEnv(body)
		d.retryStartup()
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(d.admin)) != 1 {
			controlError(w, http.StatusUnauthorized, "admin token required")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		mux.ServeHTTP(w, r)
	})
}

// controlError sends a control API error as a problem whose title is the
// status phrase, as RFC 9457 advises for about:blank.
func controlError(w http.ResponseWriter, status int, detail string) {
	_ = problem.Write(w, problem.Problem{Title: http.StatusText(status), Status: status, Detail: detail})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

const errPromptsCLIDisabled = "answering prompts through the control API is disabled (prompts.cli: false)"

// writePromptResult maps the result of answering or declining a prompt.
func writePromptResult(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, prompt.ErrNotFound):
		controlError(w, http.StatusNotFound, err.Error())
	case err != nil:
		controlError(w, http.StatusBadRequest, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
