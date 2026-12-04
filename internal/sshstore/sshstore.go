// Package sshstore keeps SSH keys in iCloud Keychain for icloud-ssh-agent.
//
// Each key is one synced item: the secret is the OpenSSH private key, and the
// public attributes hold the public key and policy, so listing keys never
// reads a secret.
package sshstore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"lds.li/icloud-keys/internal/kc"
	"lds.li/icloud-keys/internal/sshagent"
)

const (
	Service  = "li.lds.icloud-ssh-agent"
	BundleID = "li.lds.icloud-ssh-agent"
)

// attrs is stored in kSecAttrGeneric. It holds no secrets.
type attrs struct {
	PublicKey string `json:"publicKey"` // authorized_keys format, no comment
	Policy    string `json:"policy"`
	Created   int64  `json:"created,omitempty"`
	// Archived keys stay in the keychain but the agent ignores them.
	Archived bool `json:"archived,omitempty"`
}

// Backend is the subset of kc.Store this package uses; tests substitute it.
type Backend interface {
	Create(name string, secret []byte, label string, attrs []byte) error
	List() ([]kc.Item, error)
	Item(name string) (kc.Item, error)
	SetAttrs(name, label string, attrs []byte) error
	Secret(name string) ([]byte, error)
	Delete(name string) error
}

// Store is the agent's key store.
type Store struct {
	b Backend
	// Confirm asks for Touch ID. Defaults to kc.Confirm without unlock reuse.
	Confirm func(reason string) error
	Logger  *slog.Logger
}

var _ sshagent.Store = (*Store)(nil)

// Open opens the synced keychain store.
func Open() (*Store, error) {
	b, err := kc.Open(kc.Options{Service: Service, BundleID: BundleID, App: "icloud-ssh-agent", Noun: "key"})
	if err != nil {
		return nil, err
	}
	return New(b), nil
}

// New returns a Store on b.
func New(b Backend) *Store { return &Store{b: b} }

func (s *Store) confirm(reason string) error {
	if s.Confirm != nil {
		return s.Confirm(reason)
	}
	return kc.Confirm(reason, false)
}

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$`)

// ValidateName checks a key name.
func ValidateName(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid key name %q (letters, digits, '.', '_', '@' or '-', max 64)", name)
	}
	return nil
}

func label(name string) string { return fmt.Sprintf("icloud-ssh-agent (%s)", name) }

// Key types Generate creates. Ed25519 is left out: a 256-bit curve on its
// own. Existing Ed25519 keys can still be imported.
const (
	// TypeMLDSA44Ed25519 is ssh-mldsa44-ed25519, post-quantum and secure if
	// either half holds. It needs OpenSSH 10.6 or later.
	TypeMLDSA44Ed25519 = "mldsa44-ed25519"
	// TypeECDSAP384 is ecdsa-sha2-nistp384, for peers without ML-DSA.
	TypeECDSAP384 = "ecdsa-p384"
)

// KeyTypes lists the types Generate accepts.
var KeyTypes = []string{TypeMLDSA44Ed25519, TypeECDSAP384}

// DefaultKeyType is the type generate creates when none is given.
const DefaultKeyType = TypeMLDSA44Ed25519

// Generate creates a new key of typ, one of KeyTypes.
func (s *Store) Generate(name, typ string, policy sshagent.Policy) (sshagent.Key, error) {
	var priv any
	switch typ {
	case TypeMLDSA44Ed25519:
		k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
		if err != nil {
			return sshagent.Key{}, err
		}
		priv = k
	case TypeECDSAP384:
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return sshagent.Key{}, err
		}
		priv = k
	default:
		return sshagent.Key{}, fmt.Errorf("unknown key type %q (want one of %s)", typ, strings.Join(KeyTypes, ", "))
	}
	return s.add(name, priv, policy)
}

// Import stores an existing OpenSSH (or PEM) private key. passphrase is
// called only if the key is encrypted. The key file is left alone.
func (s *Store) Import(name string, pemBytes []byte, passphrase func() ([]byte, error), policy sshagent.Policy) (sshagent.Key, error) {
	raw, err := ssh.ParseRawPrivateKey(pemBytes)
	if _, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
		if passphrase == nil {
			return sshagent.Key{}, errors.New("key is encrypted and no passphrase is available")
		}
		pw, perr := passphrase()
		if perr != nil {
			return sshagent.Key{}, perr
		}
		if _, ok := aeadCipher(pemBytes); ok {
			// x/crypto can't decrypt these; do it here, then parse.
			plain, derr := decryptAEADKey(pemBytes, pw)
			if derr != nil {
				return sshagent.Key{}, fmt.Errorf("parse private key: %w", derr)
			}
			raw, err = ssh.ParseRawPrivateKey(plain)
		} else {
			raw, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, pw)
		}
	}
	if err != nil {
		return sshagent.Key{}, fmt.Errorf("parse private key: %w", err)
	}
	// ParseRawPrivateKey returns *ed25519.PrivateKey for OpenSSH ed25519 keys.
	if p, ok := raw.(*ed25519.PrivateKey); ok {
		raw = *p
	}
	return s.add(name, raw, policy)
}

func (s *Store) add(name string, priv any, policy sshagent.Policy) (sshagent.Key, error) {
	if err := ValidateName(name); err != nil {
		return sshagent.Key{}, err
	}
	if len(policy) == 0 {
		return sshagent.Key{}, errors.New("empty policy")
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return sshagent.Key{}, fmt.Errorf("unsupported key: %w", err)
	}
	existing, err := s.Keys()
	if err != nil {
		return sshagent.Key{}, err
	}
	for _, k := range existing {
		if bytes.Equal(k.Public.Marshal(), signer.PublicKey().Marshal()) {
			if k.Archived {
				return sshagent.Key{}, fmt.Errorf("this key is already stored as %q (archived; unarchive it instead)", k.Name)
			}
			return sshagent.Key{}, fmt.Errorf("this key is already stored as %q", k.Name)
		}
	}
	block, err := ssh.MarshalPrivateKey(priv, name)
	if err != nil {
		return sshagent.Key{}, fmt.Errorf("encode private key: %w", err)
	}
	a, err := json.Marshal(attrs{
		PublicKey: authorizedKey(signer.PublicKey()),
		Policy:    policy.String(),
		Created:   time.Now().Unix(),
	})
	if err != nil {
		return sshagent.Key{}, err
	}
	if err := s.b.Create(name, pemEncode(block), label(name), a); err != nil {
		return sshagent.Key{}, err
	}
	return sshagent.Key{Name: name, Public: signer.PublicKey(), Policy: policy}, nil
}

// Keys lists keys without reading secrets. Items with unreadable attributes
// are skipped (and logged) so one bad item can't take the agent down.
func (s *Store) Keys() ([]sshagent.Key, error) {
	items, err := s.b.List()
	if err != nil {
		return nil, err
	}
	keys := make([]sshagent.Key, 0, len(items))
	for _, it := range items {
		k, err := parseItem(it)
		if err != nil {
			s.logger().Warn("skipping key", "name", it.Name, "err", err)
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Name < keys[j].Name })
	return keys, nil
}

// Key returns one key's public half and policy.
func (s *Store) Key(name string) (sshagent.Key, error) {
	it, err := s.b.Item(name)
	if err != nil {
		return sshagent.Key{}, err
	}
	return parseItem(it)
}

func parseItem(it kc.Item) (sshagent.Key, error) {
	var a attrs
	if err := json.Unmarshal(it.Attrs, &a); err != nil {
		return sshagent.Key{}, fmt.Errorf("attributes: %w", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a.PublicKey))
	if err != nil {
		return sshagent.Key{}, fmt.Errorf("public key: %w", err)
	}
	pol, err := sshagent.ParsePolicy(a.Policy)
	if err != nil {
		return sshagent.Key{}, err
	}
	return sshagent.Key{Name: it.Name, Public: pub, Policy: pol, Archived: a.Archived}, nil
}

// Signer reads the secret. The agent calls it only after policy approval.
func (s *Store) Signer(name string) (ssh.Signer, error) {
	secret, err := s.b.Secret(name)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(secret)
}

// SetPolicy changes a key's policy after Touch ID. The change syncs to every
// device, so it always prompts.
func (s *Store) SetPolicy(name string, policy sshagent.Policy) error {
	if len(policy) == 0 {
		return errors.New("empty policy")
	}
	return s.updateAttrs(name, fmt.Sprintf("change the policy of the “%s” SSH key to %s", name, policy), func(a *attrs) {
		a.Policy = policy.String()
	})
}

// Archive makes the agent ignore a key on every device, keeping it in the
// keychain. It only takes access away, so it doesn't prompt. changed is false
// if the key was already archived.
func (s *Store) Archive(name string) (changed bool, err error) {
	return s.setArchived(name, true, "")
}

// Unarchive puts an archived key back in use on every device after Touch ID.
// changed is false, without a prompt, if the key wasn't archived.
func (s *Store) Unarchive(name string) (changed bool, err error) {
	return s.setArchived(name, false, fmt.Sprintf("unarchive the “%s” SSH key", name))
}

func (s *Store) setArchived(name string, archived bool, reason string) (bool, error) {
	k, err := s.Key(name)
	if err != nil {
		return false, err
	}
	if k.Archived == archived {
		return false, nil
	}
	return true, s.updateAttrs(name, reason, func(a *attrs) { a.Archived = archived })
}

// updateAttrs changes a key's attributes, after Touch ID if reason is set.
func (s *Store) updateAttrs(name, reason string, change func(*attrs)) error {
	it, err := s.b.Item(name)
	if err != nil {
		return err
	}
	var a attrs
	if err := json.Unmarshal(it.Attrs, &a); err != nil {
		return fmt.Errorf("key %q attributes: %w", name, err)
	}
	if reason != "" {
		if err := s.confirm(reason); err != nil {
			return err
		}
	}
	change(&a)
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return s.b.SetAttrs(name, it.Label, raw)
}

// Export returns the OpenSSH private key after Touch ID, whatever the policy.
func (s *Store) Export(name string) ([]byte, error) {
	if _, err := s.b.Item(name); err != nil {
		return nil, err
	}
	if err := s.confirm(fmt.Sprintf("export the “%s” SSH private key", name)); err != nil {
		return nil, err
	}
	return s.b.Secret(name)
}

// Delete removes a key from iCloud Keychain on every device.
func (s *Store) Delete(name string) error { return s.b.Delete(name) }

func (s *Store) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

func authorizedKey(k ssh.PublicKey) string {
	b := ssh.MarshalAuthorizedKey(k)
	return string(b[:len(b)-1]) // drop newline
}
