package sshagent

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Key is a stored key's public half and policy. Listing keys must not read
// secrets.
type Key struct {
	Name   string
	Public ssh.PublicKey
	Policy Policy
	// Archived keys are kept but never offered or used for signing.
	Archived bool
}

// Store provides keys. Signer is only called after the policy allows a
// request, so it may read the secret.
type Store interface {
	Keys() ([]Key, error)
	Signer(name string) (ssh.Signer, error)
}

// Prompter asks the user to approve a request, e.g. with Touch ID. reason
// completes "<app> is trying to …".
type Prompter interface {
	Confirm(reason string) error
}

// Agent serves keys from a Store, applying each key's Policy.
type Agent struct {
	Store    Store
	Prompter Prompter
	// HostName names a host key, best name first: prompts show the first,
	// the log records them all. Defaults to the key's fingerprint.
	HostName func(ssh.PublicKey) []string
	// Now defaults to time.Now.
	Now    func() time.Time
	Logger *slog.Logger

	promptMu sync.Mutex // one prompt on screen at a time

	mu       sync.Mutex
	approved map[string]time.Time // key fingerprint + purpose -> last approval
	unlocked map[string]unlock    // key fingerprint -> unlock window
}

// unlock is a window in which a key signs without prompting.
type unlock struct {
	from, until time.Time
	// hosts, if set, limits the unlock to SSH logins to these host key
	// fingerprints.
	hosts map[string]bool
}

// ReuseWindow is how long a prompt-5m approval lasts.
const ReuseWindow = 5 * time.Minute

// MaxUnlock is the longest a key can be unlocked for.
const MaxUnlock = 8 * time.Hour

// Agent protocol extensions for the icloud-ssh-agent CLI. Contents are
// LockRequest.
const (
	ExtUnlock = "unlock@lds.li"
	ExtLock   = "lock@lds.li"
)

// LockRequest is the contents of ExtUnlock and ExtLock. Seconds is the unlock
// duration; ExtLock ignores it, and an empty Name there locks every key.
// HostKeys, from MarshalHostKeys, limits an unlock to SSH logins to those
// hosts.
type LockRequest struct {
	Name     string
	Seconds  uint32
	HostKeys []byte `ssh:"rest"`
}

// MarshalHostKeys encodes host keys for LockRequest.HostKeys: each key's wire
// encoding as an SSH string.
func MarshalHostKeys(keys []ssh.PublicKey) []byte {
	var b []byte
	for _, k := range keys {
		b = append(b, ssh.Marshal(struct{ Key []byte }{k.Marshal()})...)
	}
	return b
}

func parseHostKeys(b []byte) ([]ssh.PublicKey, error) {
	var keys []ssh.PublicKey
	for len(b) > 0 {
		var msg struct {
			Key  []byte
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(b, &msg); err != nil {
			return nil, fmt.Errorf("host keys: %w", err)
		}
		k, err := ssh.ParsePublicKey(msg.Key)
		if err != nil {
			return nil, fmt.Errorf("host key: %w", err)
		}
		keys = append(keys, k)
		b = msg.Rest
	}
	return keys, nil
}

// maxBindings matches OpenSSH's limit on session-bind hops per connection.
const maxBindings = 16

var (
	ErrDenied      = errors.New("denied by policy")
	errUnsupported = errors.New("not supported: keys live in iCloud Keychain")
)

// ServeConn serves one agent client connection until it closes.
func (a *Agent) ServeConn(c io.ReadWriter) error { return a.ServeConnFrom(c, "") }

// ServeConnFrom is ServeConn with a description of the client process for
// prompts and logs.
func (a *Agent) ServeConnFrom(c io.ReadWriter, requester string) error {
	err := agent.ServeAgent(&conn{a: a, requester: requester}, c)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (a *Agent) logger() *slog.Logger {
	if a.Logger != nil {
		return a.Logger
	}
	return slog.Default()
}

func (a *Agent) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// hostNames returns the name to show for a host key, and any other names it
// has.
func (a *Agent) hostNames(k ssh.PublicKey) (name string, aliases []string) {
	if k == nil {
		return "an SSH server", nil
	}
	if a.HostName != nil {
		if ns := a.HostName(k); len(ns) > 0 {
			return ns[0], ns[1:]
		}
	}
	return ssh.FingerprintSHA256(k), nil
}

func (a *Agent) hostName(k ssh.PublicKey) string {
	name, _ := a.hostNames(k)
	return name
}

// authorize applies the key's policy to a request, prompting if needed.
func (a *Agent) authorize(k Key, r Request) error {
	action := k.Policy.Decide(r)
	purpose, _ := PurposeOf(r)
	log := a.logger().With("key", k.Name, "purpose", r.Kind.String(), "namespace", r.Namespace, "forwarded", r.Forwarded, "requester", r.Requester)
	if r.Kind == KindUserAuth {
		name, aliases := a.hostNames(r.HostKey)
		log = log.With("host", name, "user", r.User)
		if len(aliases) > 0 {
			// Other names known_hosts has for this key; if they aren't all
			// the same machine, the host key is shared.
			log = log.With("aliases", strings.Join(aliases, ","))
		}
	}

	switch action {
	case ActionAllow:
		log.Info("signed without prompt")
		return nil
	case ActionPrompt, ActionPrompt5m:
	default:
		log.Warn("denied by policy")
		return ErrDenied
	}

	// An unlocked key signs anything its policy doesn't deny, but never for
	// a forwarded agent: those always prompt.
	if !r.Forwarded {
		if until, ok := a.unlockCovers(k.Public, r); ok {
			log.Info("signed while unlocked", "until", until.Format(time.RFC3339))
			return nil
		}
	}

	cacheKey := ssh.FingerprintSHA256(k.Public) + "|" + string(purpose)
	if action == ActionPrompt5m && a.fresh(cacheKey) {
		log.Info("signed within approval window")
		return nil
	}

	a.promptMu.Lock()
	defer a.promptMu.Unlock()
	// Another connection may have been approved while we waited.
	if action == ActionPrompt5m && a.fresh(cacheKey) {
		log.Info("signed within approval window")
		return nil
	}
	if a.Prompter == nil {
		log.Warn("denied: no prompter")
		return ErrDenied
	}
	if err := a.Prompter.Confirm(a.reason(k, r)); err != nil {
		log.Warn("prompt refused", "err", err)
		return err
	}
	if action == ActionPrompt5m {
		a.mu.Lock()
		if a.approved == nil {
			a.approved = map[string]time.Time{}
		}
		a.approved[cacheKey] = a.now()
		a.mu.Unlock()
	}
	log.Info("signed after prompt")
	return nil
}

func (a *Agent) fresh(cacheKey string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.approved[cacheKey]
	return ok && a.now().Sub(t) < ReuseWindow && !a.now().Before(t)
}

// unlockCovers reports whether k is unlocked now for r, and until when. A
// clock that moved backwards ends the window. A host-limited unlock covers
// only SSH logins whose host key is known (bound to the session, or signed
// into a hostbound request, which only that host accepts).
func (a *Agent) unlockCovers(k ssh.PublicKey, r Request) (time.Time, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.unlocked[ssh.FingerprintSHA256(k)]
	now := a.now()
	if !ok || !now.Before(u.until) || now.Before(u.from) {
		return time.Time{}, false
	}
	if u.hosts == nil {
		return u.until, true
	}
	if r.Kind != KindUserAuth || r.HostKey == nil {
		return time.Time{}, false
	}
	return u.until, u.hosts[ssh.FingerprintSHA256(r.HostKey)]
}

// unlock lets k sign without prompting for d, after the user approves. With
// hosts, only SSH logins to those hosts are covered.
func (a *Agent) unlock(k Key, d time.Duration, hosts []ssh.PublicKey, requester string) error {
	log := a.logger().With("key", k.Name, "duration", d.String(), "requester", requester)
	var allowed map[string]bool
	var names []string
	if len(hosts) > 0 {
		allowed = map[string]bool{}
		for _, h := range hosts {
			allowed[ssh.FingerprintSHA256(h)] = true
			if n := a.hostName(h); !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
		log = log.With("hosts", strings.Join(names, ","))
	}
	a.promptMu.Lock()
	defer a.promptMu.Unlock()
	if a.Prompter == nil {
		log.Warn("unlock denied: no prompter")
		return ErrDenied
	}
	reason := fmt.Sprintf("unlock “%s” to sign without asking for %s", k.Name, d)
	if len(names) > 0 {
		reason = fmt.Sprintf("unlock “%s” to log in to %s without asking for %s", k.Name, strings.Join(names, ", "), d)
	}
	if requester != "" {
		reason += " (requested by " + requester + ")"
	}
	if err := a.Prompter.Confirm(reason); err != nil {
		log.Warn("unlock refused", "err", err)
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.unlocked == nil {
		a.unlocked = map[string]unlock{}
	}
	now := a.now()
	a.unlocked[ssh.FingerprintSHA256(k.Public)] = unlock{from: now, until: now.Add(d), hosts: allowed}
	log.Info("unlocked", "until", now.Add(d).Format(time.RFC3339))
	return nil
}

// lock ends the unlock window of k, or of every key if k is nil.
func (a *Agent) lock(k *Key) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// prompt-5m approvals end too: after lock, the next request prompts.
	if k == nil {
		a.unlocked = nil
		a.approved = nil
		a.logger().Info("locked all keys")
		return
	}
	fp := ssh.FingerprintSHA256(k.Public)
	delete(a.unlocked, fp)
	for key := range a.approved {
		if strings.HasPrefix(key, fp+"|") {
			delete(a.approved, key)
		}
	}
	a.logger().Info("locked", "key", k.Name)
}

func (a *Agent) reason(k Key, r Request) string {
	var s string
	switch r.Kind {
	case KindUserAuth:
		s = fmt.Sprintf("log in to %s as %s using “%s”", a.hostName(r.HostKey), r.User, k.Name)
	case KindSSHSig:
		if r.Namespace == "git" {
			s = fmt.Sprintf("sign a git commit or tag using “%s”", k.Name)
		} else {
			s = fmt.Sprintf("create a “%s” signature using “%s”", r.Namespace, k.Name)
		}
	default:
		s = fmt.Sprintf("sign data using “%s”", k.Name)
	}
	if r.Forwarded {
		s += " from a forwarded agent"
	}
	if r.Requester != "" {
		s += " (requested by " + r.Requester + ")"
	}
	return s
}

// conn is per-connection agent state: session-bind is connection-scoped.
type conn struct {
	a         *Agent
	requester string
	bindings  []binding
}

var _ agent.ExtendedAgent = (*conn)(nil)

func (c *conn) List() ([]*agent.Key, error) {
	keys, err := c.a.Store.Keys()
	if err != nil {
		return nil, err
	}
	out := make([]*agent.Key, 0, len(keys))
	for _, k := range keys {
		if k.Archived {
			continue
		}
		out = append(out, &agent.Key{Format: k.Public.Type(), Blob: k.Public.Marshal(), Comment: k.Name})
	}
	return out, nil
}

func (c *conn) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return c.SignWithFlags(key, data, 0)
}

func (c *conn) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	k, err := c.find(key)
	if err != nil {
		return nil, err
	}
	r, err := c.request(data)
	if err != nil {
		c.a.logger().Warn("denied", "key", k.Name, "err", err)
		return nil, err
	}
	if err := c.a.authorize(k, r); err != nil {
		return nil, err
	}
	signer, err := c.a.Store.Signer(k.Name)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), k.Public.Marshal()) {
		return nil, fmt.Errorf("key %q: stored secret does not match its public key", k.Name)
	}
	if alg := rsaAlgorithm(flags); alg != "" && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		if as, ok := signer.(ssh.AlgorithmSigner); ok {
			return as.SignWithAlgorithm(rand.Reader, data, alg)
		}
	}
	return signer.Sign(rand.Reader, data)
}

// request parses sign data and attaches this connection's session binding.
func (c *conn) request(data []byte) (Request, error) {
	r := ParseSignData(data)
	r.Requester = c.requester
	for _, b := range c.bindings {
		if b.forwarding {
			r.Forwarded = true
		}
	}
	if r.Kind != KindUserAuth || len(c.bindings) == 0 {
		return r, nil
	}
	// The client bound this connection to a session; a userauth for any other
	// session is someone replaying a signature request for a different host.
	last := c.bindings[len(c.bindings)-1]
	if !bytes.Equal(last.sessionID, r.SessionID) {
		return r, fmt.Errorf("%w: userauth for a session this connection is not bound to", ErrDenied)
	}
	if r.HostKey != nil && !bytes.Equal(r.HostKey.Marshal(), last.hostKey.Marshal()) {
		return r, fmt.Errorf("%w: userauth host key does not match session binding", ErrDenied)
	}
	r.HostKey = last.hostKey
	return r, nil
}

func (c *conn) find(key ssh.PublicKey) (Key, error) {
	keys, err := c.a.Store.Keys()
	if err != nil {
		return Key{}, err
	}
	want := key.Marshal()
	var found []Key
	for _, k := range keys {
		if !k.Archived && bytes.Equal(k.Public.Marshal(), want) {
			found = append(found, k)
		}
	}
	switch len(found) {
	case 0:
		return Key{}, errors.New("key not found")
	case 1:
		return found[0], nil
	}
	// The same key under several names (e.g. imported on two Macs) has
	// several policies; picking one would let the loosest win. Refuse.
	// Archiving all but one resolves it.
	names := make([]string, len(found))
	for i, k := range found {
		names[i] = k.Name
	}
	c.a.logger().Warn("denied: key stored under several names", "names", names)
	return Key{}, fmt.Errorf("%w: key is stored under several names (%s); delete or archive all but one", ErrDenied, strings.Join(names, ", "))
}

func (c *conn) Extension(extensionType string, contents []byte) ([]byte, error) {
	switch extensionType {
	case ExtUnlock, ExtLock:
		if err := c.lockExtension(extensionType, contents); err != nil {
			c.a.logger().Warn("denied", "extension", extensionType, "requester", c.requester, "err", err)
			return nil, err
		}
		return []byte{agentSuccess}, nil
	case "session-bind@openssh.com":
	default:
		return nil, agent.ErrExtensionUnsupported
	}
	b, err := parseSessionBind(contents)
	if err != nil {
		return nil, err
	}
	// As in OpenSSH: once bound for authentication (not forwarding), the
	// connection is spent; further binds are refused.
	if n := len(c.bindings); n > 0 && !c.bindings[n-1].forwarding {
		return nil, errors.New("session-bind: connection already bound for authentication")
	}
	if len(c.bindings) >= maxBindings {
		return nil, errors.New("session-bind: too many hops")
	}
	c.bindings = append(c.bindings, b)
	return nil, nil
}

// SSH_AGENT_SUCCESS, the reply to a handled extension.
const agentSuccess = 6

func (c *conn) lockExtension(typ string, contents []byte) error {
	// The CLI talks to the agent directly. A connection bound to an SSH
	// session is ssh, or a remote host using a forwarded agent: neither may
	// unlock keys.
	if len(c.bindings) > 0 {
		return fmt.Errorf("%w: lock and unlock are refused on a session-bound connection", ErrDenied)
	}
	var req LockRequest
	if err := ssh.Unmarshal(contents, &req); err != nil {
		return fmt.Errorf("%s: %w", typ, err)
	}
	if typ == ExtLock && req.Name == "" {
		c.a.lock(nil)
		return nil
	}
	keys, err := c.a.Store.Keys()
	if err != nil {
		return err
	}
	var k *Key
	for i := range keys {
		if keys[i].Name == req.Name {
			k = &keys[i]
		}
	}
	if k == nil {
		return fmt.Errorf("no key named %q", req.Name)
	}
	if typ == ExtLock {
		c.a.lock(k)
		return nil
	}
	d := time.Duration(req.Seconds) * time.Second
	if d <= 0 || d > MaxUnlock {
		return fmt.Errorf("unlock for %s: want between 1s and %s", d, MaxUnlock)
	}
	if k.Archived {
		return fmt.Errorf("key %q is archived", k.Name)
	}
	// Refuse a key stored under several names, as signing would.
	if _, err := c.find(k.Public); err != nil {
		return err
	}
	hosts, err := parseHostKeys(req.HostKeys)
	if err != nil {
		return err
	}
	return c.a.unlock(*k, d, hosts, c.requester)
}

func rsaAlgorithm(flags agent.SignatureFlags) string {
	switch {
	case flags&agent.SignatureFlagRsaSha512 != 0:
		return ssh.KeyAlgoRSASHA512
	case flags&agent.SignatureFlagRsaSha256 != 0:
		return ssh.KeyAlgoRSASHA256
	}
	return ""
}

func (c *conn) Add(agent.AddedKey) error       { return errUnsupported }
func (c *conn) Remove(ssh.PublicKey) error     { return errUnsupported }
func (c *conn) RemoveAll() error               { return errUnsupported }
func (c *conn) Lock([]byte) error              { return errUnsupported }
func (c *conn) Unlock([]byte) error            { return errUnsupported }
func (c *conn) Signers() ([]ssh.Signer, error) { return nil, errUnsupported }
