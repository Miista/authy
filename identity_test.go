package authy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type who struct {
	OK   bool `json:"ok"`
	User struct {
		Subject     string
		Username    string
		DisplayName string
		Name        string
		Email       string
		Groups      []string
	} `json:"user"`
}

func whoami(t *testing.T, c *http.Client, app string) (who, int) {
	t.Helper()
	res, body := get(t, c, app+"/whoami", nil)
	var w who
	_ = json.Unmarshal([]byte(body), &w)
	return w, res.StatusCode
}

// oidcApp starts an app gated by the fake IdP, asking for the "groups" scope the
// way an app that needs roles would.
func oidcApp(t *testing.T, idp *fakeIdP, scopes ...string) (string, *Gate) {
	t.Helper()
	cfg := Config{OIDC: oidcCfg(idp)}
	if len(scopes) > 0 {
		WithScopes(scopes...)(&cfg)
	}
	app, g := startApp(t, cfg)
	return app.URL, g
}

func signInOIDC(t *testing.T, app string) *http.Client {
	t.Helper()
	c := browser()
	_, _ = get(t, c, app+"/", nav)
	return c
}

func TestOIDCUserFromTheIDTokenWithoutAskingUserInfo(t *testing.T) {
	idp := newFakeIdP(t)
	idp.idClaims = map[string]any{"preferred_username": "alice", "name": "Alice", "groups": []string{"admins", "users"}}
	idp.Start()
	app, _ := oidcApp(t, idp, "openid", "profile", "email", "groups")
	w, code := whoami(t, signInOIDC(t, app), app)
	if code != 200 || !w.OK || w.User.Subject != "user-1" || w.User.Name != "alice" || w.User.DisplayName != "Alice" || w.User.Email != "a@example.com" {
		t.Fatalf("%d %+v", code, w)
	}
	if strings.Join(w.User.Groups, ",") != "admins,users" {
		t.Errorf("groups = %v", w.User.Groups)
	}
	if idp.userinfoHits != 0 {
		t.Error("UserInfo was called although the id_token had every claim the scopes cover")
	}
}

// Authelia grants the profile scope but serves the name and username only from
// UserInfo. An app on the default scopes, which asks for no groups, still gets
// them, and still gets no groups.
func TestOIDCProfileOnlyInUserInfoIsFetched(t *testing.T) {
	idp := newFakeIdP(t)
	idp.userinfo = map[string]any{"preferred_username": "alice", "name": "Alice", "email": "other@example.com", "groups": []string{"admins"}}
	idp.Start()
	app, _ := oidcApp(t, idp) // the default scopes: openid profile email
	w, code := whoami(t, signInOIDC(t, app), app)
	if code != 200 || !w.OK || w.User.Subject != "user-1" || w.User.Username != "alice" || w.User.DisplayName != "Alice" || w.User.Name != "alice" {
		t.Fatalf("%d %+v", code, w)
	}
	if w.User.Email != "a@example.com" {
		t.Errorf("email = %q: the id_token's own value wins", w.User.Email)
	}
	if len(w.User.Groups) != 0 || idp.userinfoHits != 1 {
		t.Errorf("groups %v, UserInfo hits %d: an app that did not ask for groups gets none, from one UserInfo call", w.User.Groups, idp.userinfoHits)
	}
}

// The profile is for showing who is signed in: if UserInfo cannot be read, or
// the provider has none, the user signs in as the ID token has them. UserInfo
// that answers for someone else is never fine.
func TestOIDCProfileThatCannotBeReadFromUserInfo(t *testing.T) {
	for name, tt := range map[string]struct {
		setup  func(*fakeIdP)
		signIn bool
		hits   int
	}{
		"UserInfo fails":               {func(f *fakeIdP) { f.userinfo = nil }, true, 1},
		"the provider has no UserInfo": {func(f *fakeIdP) { f.noUserinfo = true }, true, 0},
		"UserInfo is for someone else": {func(f *fakeIdP) {
			f.userinfo = map[string]any{"preferred_username": "mallory"}
			f.userinfoSub = "someone-else"
		}, false, 1},
	} {
		t.Run(name, func(t *testing.T) {
			idp := newFakeIdP(t)
			tt.setup(idp)
			idp.Start()
			app, _ := oidcApp(t, idp)
			w, code := whoami(t, signInOIDC(t, app), app)
			if signedIn := code == 200 && w.OK; signedIn != tt.signIn {
				t.Fatalf("signed in %v, want %v: %d %+v", signedIn, tt.signIn, code, w)
			}
			if tt.signIn && (w.User.Subject != "user-1" || w.User.Username != "" || w.User.Email != "a@example.com") {
				t.Errorf("%+v", w.User)
			}
			if idp.userinfoHits != tt.hits {
				t.Errorf("UserInfo hits = %d, want %d", idp.userinfoHits, tt.hits)
			}
		})
	}
}

func TestOIDCGroupsOnlyInUserInfoAreFetched(t *testing.T) {
	// Authelia serves groups from UserInfo unless a claims policy says otherwise.
	idp := newFakeIdP(t)
	idp.userinfo = map[string]any{"preferred_username": "alice", "name": "Alice", "groups": []string{"media-editors", "users"}}
	idp.Start()
	app, _ := oidcApp(t, idp, "openid", "profile", "email", "groups")
	w, code := whoami(t, signInOIDC(t, app), app)
	if code != 200 || !w.OK || w.User.Name != "alice" || strings.Join(w.User.Groups, ",") != "media-editors,users" {
		t.Errorf("%d %+v", code, w)
	}
	// The handle and the person's name arrive separately; Name keeps the handle.
	if w.User.Username != "alice" || w.User.DisplayName != "Alice" {
		t.Errorf("Username = %q, DisplayName = %q", w.User.Username, w.User.DisplayName)
	}
	if idp.userinfoHits != 1 {
		t.Errorf("UserInfo hits = %d, want 1", idp.userinfoHits)
	}
}

func TestOIDCUserWithNoGroupsStillSignsIn(t *testing.T) {
	idp := newFakeIdP(t)
	idp.userinfo = map[string]any{"preferred_username": "guest"} // the claim is simply absent
	idp.Start()
	app, _ := oidcApp(t, idp, "openid", "profile", "email", "groups")
	w, code := whoami(t, signInOIDC(t, app), app)
	if code != 200 || !w.OK || w.User.Name != "guest" || len(w.User.Groups) != 0 {
		t.Errorf("%d %+v", code, w)
	}
}

func TestOIDCLoginFailsWhenGroupsWereAskedForButCannotBeRead(t *testing.T) {
	for name, setup := range map[string]func(*fakeIdP){
		"UserInfo is unavailable": func(f *fakeIdP) { f.userinfo = nil },
		"UserInfo is for someone else": func(f *fakeIdP) {
			f.userinfo = map[string]any{"groups": []string{"admins"}}
			f.userinfoSub = "someone-else"
		},
	} {
		t.Run(name, func(t *testing.T) {
			idp := newFakeIdP(t)
			setup(idp)
			idp.Start()
			app, _ := oidcApp(t, idp, "openid", "profile", "email", "groups")
			c := signInOIDC(t, app)
			if w, code := whoami(t, c, app); code == 200 || w.OK {
				t.Errorf("a login whose groups cannot be read must not sign anyone in: %d %+v", code, w)
			}
		})
	}
}

func TestOIDCWithoutTheGroupsScopeNeverAsksUserInfoForThem(t *testing.T) {
	idp := newFakeIdP(t)
	idp.idClaims = map[string]any{"preferred_username": "alice", "name": "Alice"} // the profile is all there
	idp.userinfo = map[string]any{"groups": []string{"admins"}}
	idp.Start()
	app, _ := oidcApp(t, idp) // the default scopes
	w, code := whoami(t, signInOIDC(t, app), app)
	if code != 200 || !w.OK || w.User.Subject != "user-1" || len(w.User.Groups) != 0 || idp.userinfoHits != 0 {
		t.Errorf("%d %+v userinfo hits %d: an app that did not ask for groups gets none", code, w, idp.userinfoHits)
	}
	if strings.Join(idp.scopes, " ") != "openid profile email" {
		t.Errorf("default scopes = %v", idp.scopes)
	}
}

func TestWithScopesIsWhatIsRequested(t *testing.T) {
	idp := newFakeIdP(t)
	idp.userinfo = map[string]any{}
	idp.Start()
	app, _ := oidcApp(t, idp, "profile", "groups") // no "openid": the gate adds it
	signInOIDC(t, app)
	got := strings.Join(idp.scopes, " ")
	if got != "openid profile groups" {
		t.Errorf("scope = %q, want openid added in front of exactly what the app asked for", got)
	}
}

func TestWithScopesHasNoEffectWithoutOIDC(t *testing.T) {
	cfg := Config{}
	WithScopes("groups")(&cfg) // must not panic
	if cfg.OIDC != nil {
		t.Error("WithScopes must not create an OIDC config")
	}
}

func TestTheIdentityIsSignedAndCannotBeEdited(t *testing.T) {
	idp := newFakeIdP(t)
	idp.idClaims = map[string]any{"groups": []string{"users"}}
	idp.Start()
	app, g := oidcApp(t, idp, "openid", "profile", "email", "groups")
	c := signInOIDC(t, app)
	u, _ := url.Parse(app)
	var raw string
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == g.sessionCookie {
			raw = ck.Value
		}
	}
	payload, sig, _ := strings.Cut(raw, ".")
	b, _ := base64.RawURLEncoding.DecodeString(payload)
	forged := strings.Replace(string(b), `"users"`, `"admins"`, 1)
	if forged == string(b) {
		t.Fatalf("setup: no group to forge in %s", b)
	}
	evil := browser()
	evil.Jar.SetCookies(u, []*http.Cookie{{Name: g.sessionCookie, Value: base64.RawURLEncoding.EncodeToString([]byte(forged)) + "." + sig, Path: "/"}})
	if w, code := whoami(t, evil, app); code != 401 || w.OK {
		t.Errorf("a cookie with edited groups was accepted: %d %+v", code, w)
	}
}

func TestIdentitySurvivesTheSlidingRefresh(t *testing.T) {
	idp := newFakeIdP(t)
	idp.Start()
	app, g := startApp(t, Config{SessionTTL: time.Hour, OIDC: oidcCfg(idp)})
	su := newSessionUser("user-1", "alice", "Alice A", "a@example.com", []string{"admins"})
	old := g.seal(purposeSession, sessionClaims{Exp: time.Now().Add(10 * time.Minute).Unix(), U: su}) // under half left
	u, _ := url.Parse(app.URL)
	c := browser()
	c.Jar.SetCookies(u, []*http.Cookie{{Name: g.sessionCookie, Value: old, Path: "/"}})
	w, code := whoami(t, c, app.URL)
	if code != 200 || w.User.Subject != "user-1" || len(w.User.Groups) != 1 {
		t.Fatalf("%d %+v", code, w)
	}
	var sc sessionClaims
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == g.sessionCookie {
			g.open(purposeSession, ck.Value, &sc)
		}
	}
	if sc.U == nil || sc.U.Sub != "user-1" || len(sc.U.Groups) != 1 || time.Until(time.Unix(sc.Exp, 0)) < 50*time.Minute {
		t.Errorf("the refreshed cookie must carry the same identity and a fresh expiry: %+v", sc)
	}
}

func TestASessionFromBeforeIdentitiesIsStillValidButHasNoUser(t *testing.T) {
	app, g, _ := startOIDCApp(t)
	old := g.seal(purposeSession, sessionClaims{Exp: time.Now().Add(time.Hour).Unix()})
	u, _ := url.Parse(app.URL)
	c := browser()
	c.Jar.SetCookies(u, []*http.Cookie{{Name: g.sessionCookie, Value: old, Path: "/"}})
	w, code := whoami(t, c, app.URL)
	if code != 200 || w.OK {
		t.Errorf("an app that does not use identities keeps working, and one that does sees nobody: %d %+v", code, w)
	}
}

func TestNobodyOnAPublicPath(t *testing.T) {
	idp := newFakeIdP(t)
	idp.Start()
	app, _ := startApp(t, Config{PublicPaths: []string{"/whoami"}, OIDC: oidcCfg(idp)})
	c := signedIn(t, app)
	if w, code := whoami(t, c, app.URL); code != 200 || w.OK {
		t.Errorf("a public path skips the gate, so it must not claim to know the user: %d %+v", code, w)
	}
}

func TestNobodyWithTheGateOff(t *testing.T) {
	var g *Gate
	var got bool
	g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, got = UserFrom(r) })).ServeHTTP(
		nopWriter{}, mustReq(t, "/"))
	if got {
		t.Error("a nil gate must report no user")
	}
}

func TestEntriesAreCleanedBeforeTheyGoIntoACookie(t *testing.T) {
	many := make([]string, 0, 50)
	for i := 0; i < 50; i++ {
		many = append(many, "group-"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+strings.Repeat("y", i))
	}
	long := strings.Repeat("z", maxGroupLen+1)
	u := newSessionUser("user-1", "  ali\nce\t ", "", "a@example.com", append([]string{"admins", "admins", "", long, "ad\x00mins2"}, many...))
	if u.Name != "alice" {
		t.Errorf("name = %q", u.Name)
	}
	if len(u.Groups) > maxGroups {
		t.Errorf("%d groups kept, cap is %d", len(u.Groups), maxGroups)
	}
	seen := map[string]int{}
	for _, g := range u.Groups {
		seen[g]++
		if g == long || g == "" || len(g) > maxGroupLen || strings.ContainsAny(g, "\x00\n") {
			t.Errorf("bad group kept: %q", g)
		}
	}
	if seen["admins"] != 1 || seen["admins2"] != 1 {
		t.Errorf("duplicates should collapse and control characters be stripped: %v", seen)
	}
	b, _ := json.Marshal(sessionClaims{Exp: time.Now().Unix(), U: u})
	if len(b)*4/3+64 > 3800 {
		t.Errorf("the session cookie would be about %d bytes: too close to the 4 KB limit", len(b)*4/3+64)
	}
}

func TestAnIdentityWithoutASubjectIsRefused(t *testing.T) {
	if newSessionUser("", "x", "", "a@b", nil) != nil || newSessionUser("  \n", "x", "", "", nil) != nil {
		t.Error("two people with no stable ID could be mistaken for one")
	}
	if u := newSessionUser("s", "", "", "", nil); u.Name != "s" || u.Display != "s" || u.Username != "" {
		t.Errorf("the names should fall back to the subject, and the username stay empty: %+v", u)
	}
}

// Name is deprecated but must keep returning what it always did: the username,
// else the name, else the email, else the subject. DisplayName prefers the name.
func TestTheThreeNamesFallBackAsDocumented(t *testing.T) {
	for _, c := range []struct {
		username, display, email string
		name, displayName        string
	}{
		{"soren", "Søren", "s@x", "soren", "Søren"},
		{"soren", "", "s@x", "soren", "soren"},
		{"", "Søren", "s@x", "Søren", "Søren"},
		{"", "", "s@x", "s@x", "s@x"},
		{"", "", "", "sub-1", "sub-1"},
	} {
		u := newSessionUser("sub-1", c.username, c.display, c.email, nil).user()
		if u.Name != c.name || u.DisplayName != c.displayName || u.Username != c.username {
			t.Errorf("%+v: got Name=%q DisplayName=%q Username=%q", c, u.Name, u.DisplayName, u.Username)
		}
	}
}

func TestASessionCookieFromBeforeTheNewNamesStillHasADisplayName(t *testing.T) {
	u := (&sessionUser{Sub: "s", Name: "alice"}).user()
	if u.DisplayName != "alice" || u.Name != "alice" || u.Username != "" {
		t.Errorf("%+v", u)
	}
}

func TestInGroupIsExact(t *testing.T) {
	u := User{Groups: []string{"admins", "media-editors"}}
	for g, want := range map[string]bool{"admins": true, "media-editors": true, "Admins": false, "admin": false, "": false, "media": false} {
		if u.InGroup(g) != want {
			t.Errorf("InGroup(%q) = %v, want %v", g, !want, want)
		}
	}
}

type nopWriter struct{}

func (nopWriter) Header() http.Header         { return http.Header{} }
func (nopWriter) Write(b []byte) (int, error) { return len(b), nil }
func (nopWriter) WriteHeader(int)             {}

func mustReq(t *testing.T, path string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
