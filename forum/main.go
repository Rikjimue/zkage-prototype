// Demo relying party: an age-gated forum. The same binary runs twice in the
// demo (an 18+ forum and a 21+ wine club) to show that the two sites get
// unlinkable pseudonyms for the same person.
//
// The forum never sees a name, birthdate or document number. It stores a
// username, the site pseudonym and a creation time.
package main

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed templates/*.html static/*
var assets embed.FS

type site struct {
	Name, Tagline, Origin, WalletOrigin, VerifierURL, Theme string
	MinAge, MaxAccounts                                     int
}

type user struct {
	Pseudonym string    `json:"pseudonym"`
	Created   time.Time `json:"created"`
}

type post struct {
	User string    `json:"user"`
	Text string    `json:"text"`
	At   time.Time `json:"at"`
}

type state struct {
	Users    map[string]*user  `json:"users"`
	Sessions map[string]string `json:"sessions"`
	Posts    []post            `json:"posts"`
}

type app struct {
	site
	mu   sync.Mutex
	st   state
	file string
	// usernames reserved while their signup is being verified, so two
	// signups can't race for one name and burn a slot of the account cap.
	pending map[string]bool
	pages   *template.Template
	http    *http.Client
}

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9_]{3,20}$`)

func main() {
	port := flag.String("port", "4002", "listen port")
	host := flag.String("host", "", "interface to listen on (empty: all)")
	name := flag.String("name", "Night Owls Forum", "site name")
	tagline := flag.String("tagline", "Late-night talk for adults. 18+ only.", "site tagline")
	minAge := flag.Int("min-age", 18, "minimum age (16, 18 or 21)")
	maxAccounts := flag.Int("max-accounts", 3, "account cap per credential (display only; enforced by the verifier)")
	theme := flag.String("theme", "owl", "visual theme: owl or cellar")
	origin := flag.String("origin", "", "this site's public origin (default http://localhost:<port>)")
	wallet := flag.String("wallet", "http://localhost:4001", "wallet origin (serves agecheck.js)")
	verifier := flag.String("verifier", "http://localhost:4010", "verifier service URL")
	dataDir := flag.String("data", "data", "data directory")
	flag.Parse()
	if *origin == "" {
		*origin = "http://localhost:" + *port
	}

	a := &app{
		site: site{Name: *name, Tagline: *tagline, Origin: *origin, WalletOrigin: *wallet,
			VerifierURL: *verifier, MinAge: *minAge, MaxAccounts: *maxAccounts, Theme: *theme},
		file:    filepath.Join(*dataDir, "forum-"+*port+".json"),
		http:    &http.Client{Timeout: 10 * time.Second},
		st:      state{Users: map[string]*user{}, Sessions: map[string]string{}},
		pending: map[string]bool{},
	}
	a.load()
	a.pages = template.Must(template.New("").Funcs(template.FuncMap{
		"short": func(s string) string {
			if len(s) > 14 {
				return s[:14] + "…"
			}
			return s
		},
		"ago": func(t time.Time) string { return t.Format("Jan 2, 15:04") },
		"initial": func(s string) string {
			if s == "" {
				return "?"
			}
			return strings.ToUpper(s[:1])
		},
		// A stable colour class per username for its avatar.
		"avclass": func(s string) string {
			h := fnv.New32a()
			h.Write([]byte(s))
			return fmt.Sprintf("av-%d", h.Sum32()%6)
		},
	}).ParseFS(assets, "templates/*.html"))

	static, _ := fs.Sub(assets, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("GET /privacy", a.privacy)
	mux.HandleFunc("GET /api/age/challenge", a.challenge)
	mux.HandleFunc("POST /api/signup", a.signup)
	mux.HandleFunc("POST /api/posts", a.addPost)
	mux.HandleFunc("POST /api/logout", a.logout)

	log.Printf("[forum] %s listening on %s (min age %d)", a.Name, a.Origin, a.MinAge)
	log.Fatal(http.ListenAndServe(*host+":"+*port, securityHeaders(mux)))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// ---- pages ----

type pageData struct {
	site
	User     string
	Posts    []post
	Members  int
	Rows     []memberRow
	Verifier *verifierView
}

type memberRow struct {
	Username, Pseudonym string
	Created             time.Time
}

type verifierView struct {
	Pseudonyms map[string]struct {
		Accounts  int    `json:"accounts"`
		FirstSeen string `json:"first_seen"`
		Rejected  int    `json:"rejected"`
	} `json:"pseudonyms"`
	Flags []struct {
		Pseudonym string `json:"pseudonym"`
		At        string `json:"at"`
	} `json:"flags"`
}

func (a *app) home(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	d := pageData{site: a.site, User: a.currentUser(r), Members: len(a.st.Users)}
	for i := len(a.st.Posts) - 1; i >= 0 && len(d.Posts) < 50; i-- {
		d.Posts = append(d.Posts, a.st.Posts[i])
	}
	a.mu.Unlock()
	a.render(w, "home.html", d)
}

func (a *app) privacy(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	d := pageData{site: a.site, User: a.currentUser(r), Members: len(a.st.Users)}
	for name, u := range a.st.Users {
		d.Rows = append(d.Rows, memberRow{name, u.Pseudonym, u.Created})
	}
	a.mu.Unlock()
	sort.Slice(d.Rows, func(i, j int) bool { return d.Rows[i].Created.After(d.Rows[j].Created) })
	var v verifierView
	if err := a.getJSON(a.VerifierURL+"/sites?site_id="+a.Origin, &v); err == nil {
		d.Verifier = &v
	}
	a.render(w, "privacy.html", d)
}

func (a *app) render(w http.ResponseWriter, name string, d pageData) {
	var buf bytes.Buffer
	if err := a.pages.ExecuteTemplate(&buf, name, d); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, "template error", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	buf.WriteTo(w)
}

// ---- API ----

func (a *app) challenge(w http.ResponseWriter, r *http.Request) {
	var out map[string]any
	// The site id is this server's configured origin, never a browser value.
	if err := a.postJSON(a.VerifierURL+"/challenges", map[string]any{"site_id": a.Origin}, &out); err != nil {
		writeJSON(w, 502, map[string]string{"error": "verifier unavailable"})
		return
	}
	out["min_age"] = a.MinAge
	writeJSON(w, 200, out)
}

func (a *app) signup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username     string          `json:"username"`
		Challenge    string          `json:"challenge"`
		Presentation json.RawMessage `json:"presentation"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "reason": "bad_request"})
		return
	}
	if !usernameRe.MatchString(req.Username) {
		writeJSON(w, 400, map[string]any{"ok": false, "reason": "bad_username"})
		return
	}
	key := strings.ToLower(req.Username)
	a.mu.Lock()
	_, taken := a.st.Users[key]
	if !taken && !a.pending[key] {
		a.pending[key] = true
	} else {
		taken = true
	}
	a.mu.Unlock()
	if taken {
		writeJSON(w, 409, map[string]any{"ok": false, "reason": "username_taken"})
		return
	}
	defer func() {
		a.mu.Lock()
		delete(a.pending, key)
		a.mu.Unlock()
	}()

	var v struct {
		OK           bool   `json:"ok"`
		Reason       string `json:"reason"`
		Pseudonym    string `json:"pseudonym"`
		AccountsUsed int    `json:"accounts_used"`
		AccountsMax  int    `json:"accounts_max"`
	}
	err := a.postJSON(a.VerifierURL+"/verify", map[string]any{
		"site_id":      a.Origin,
		"challenge":    req.Challenge,
		"presentation": req.Presentation,
		"min_age":      a.MinAge,
		"action":       "signup",
	}, &v)
	if err != nil {
		writeJSON(w, 502, map[string]any{"ok": false, "reason": "verifier_unavailable"})
		return
	}
	if !v.OK {
		writeJSON(w, 403, map[string]any{"ok": false, "reason": v.Reason,
			"accounts_used": v.AccountsUsed, "accounts_max": v.AccountsMax})
		return
	}

	a.mu.Lock()
	a.st.Users[key] = &user{Pseudonym: v.Pseudonym, Created: time.Now().UTC()}
	token := randomToken()
	a.st.Sessions[token] = key
	a.save()
	a.mu.Unlock()

	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Path: "/", HttpOnly: true,
		Secure:   strings.HasPrefix(a.Origin, "https://"),
		SameSite: http.SameSiteLaxMode, MaxAge: 30 * 24 * 3600})
	log.Printf("[forum %s] new member %q (pseudonym %s…, %d/%d accounts)", a.Origin, key, v.Pseudonym[:10], v.AccountsUsed, v.AccountsMax)
	writeJSON(w, 200, map[string]any{"ok": true, "username": key,
		"accounts_used": v.AccountsUsed, "accounts_max": v.AccountsMax})
}

func (a *app) addPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req)
	req.Text = strings.TrimSpace(req.Text)
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.currentUser(r)
	if u == "" {
		writeJSON(w, 401, map[string]any{"ok": false, "reason": "not_signed_in"})
		return
	}
	if req.Text == "" || len(req.Text) > 500 {
		writeJSON(w, 400, map[string]any{"ok": false, "reason": "bad_post"})
		return
	}
	a.st.Posts = append(a.st.Posts, post{User: u, Text: req.Text, At: time.Now().UTC()})
	a.save()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("session"); err == nil {
		a.mu.Lock()
		delete(a.st.Sessions, c.Value)
		a.save()
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---- helpers ----

// currentUser must be called with a.mu held.
func (a *app) currentUser(r *http.Request) string {
	c, err := r.Cookie("session")
	if err != nil {
		return ""
	}
	return a.st.Sessions[c.Value]
}

func (a *app) postJSON(url string, body any, out any) error {
	b, _ := json.Marshal(body)
	resp, err := a.http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("verifier status %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (a *app) getJSON(url string, out any) error {
	resp, err := a.http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

// save must be called with a.mu held.
func (a *app) save() {
	b, _ := json.MarshalIndent(a.st, "", "  ")
	os.MkdirAll(filepath.Dir(a.file), 0o700)
	tmp := a.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		os.Rename(tmp, a.file)
	}
}

func (a *app) load() {
	b, err := os.ReadFile(a.file)
	if err != nil {
		return
	}
	json.Unmarshal(b, &a.st)
	if a.st.Users == nil {
		a.st.Users = map[string]*user{}
	}
	if a.st.Sessions == nil {
		a.st.Sessions = map[string]string{}
	}
}

func randomToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
