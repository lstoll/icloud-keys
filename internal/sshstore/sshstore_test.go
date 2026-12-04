package sshstore

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"lds.li/icloud-keys/internal/kc"
	"lds.li/icloud-keys/internal/sshagent"
)

type memBackend struct{ items map[string]*memItem }

type memItem struct {
	secret []byte
	kc.Item
}

func newMem() *memBackend { return &memBackend{items: map[string]*memItem{}} }

func (m *memBackend) Create(name string, secret []byte, label string, attrs []byte) error {
	if _, ok := m.items[name]; ok {
		return kc.ErrExists
	}
	m.items[name] = &memItem{secret: secret, Item: kc.Item{Name: name, Label: label, Attrs: attrs}}
	return nil
}
func (m *memBackend) List() ([]kc.Item, error) {
	var out []kc.Item
	for _, it := range m.items {
		out = append(out, it.Item)
	}
	return out, nil
}
func (m *memBackend) Item(name string) (kc.Item, error) {
	it, ok := m.items[name]
	if !ok {
		return kc.Item{}, kc.ErrNotFound
	}
	return it.Item, nil
}
func (m *memBackend) SetAttrs(name, label string, attrs []byte) error {
	it, ok := m.items[name]
	if !ok {
		return kc.ErrNotFound
	}
	it.Label, it.Attrs = label, attrs
	return nil
}
func (m *memBackend) Secret(name string) ([]byte, error) {
	it, ok := m.items[name]
	if !ok {
		return nil, kc.ErrNotFound
	}
	return it.secret, nil
}
func (m *memBackend) Delete(name string) error {
	if _, ok := m.items[name]; !ok {
		return kc.ErrNotFound
	}
	delete(m.items, name)
	return nil
}

type confirmer struct {
	reasons []string
	err     error
}

func (c *confirmer) confirm(r string) error { c.reasons = append(c.reasons, r); return c.err }

func newStore() (*Store, *memBackend, *confirmer) {
	b := newMem()
	c := &confirmer{}
	s := New(b)
	s.Confirm = c.confirm
	return s, b, c
}

func TestGenerateSignAndList(t *testing.T) {
	for typ, algo := range map[string]string{
		TypeMLDSA44Ed25519: ssh.KeyAlgoMLDSA44Ed25519,
		TypeECDSAP384:      ssh.KeyAlgoECDSA384,
	} {
		t.Run(typ, func(t *testing.T) {
			s, b, c := newStore()
			k, err := s.Generate("work", typ, sshagent.DefaultPolicy())
			if err != nil {
				t.Fatal(err)
			}
			if k.Public.Type() != algo {
				t.Fatalf("type = %s", k.Public.Type())
			}
			keys, err := s.Keys()
			if err != nil || len(keys) != 1 || keys[0].Name != "work" || keys[0].Policy.String() != sshagent.DefaultPolicy().String() {
				t.Fatalf("Keys = %+v, %v", keys, err)
			}
			if string(keys[0].Public.Marshal()) != string(k.Public.Marshal()) {
				t.Fatal("listed public key differs from generated key")
			}
			signer, err := s.Signer("work")
			if err != nil {
				t.Fatal(err)
			}
			if string(signer.PublicKey().Marshal()) != string(k.Public.Marshal()) {
				t.Fatal("stored secret differs from generated key")
			}
			sig, err := signer.Sign(rand.Reader, []byte("data"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(sig.Format, algo) {
				t.Fatalf("signature format = %s", sig.Format)
			}
			if err := k.Public.Verify([]byte("data"), sig); err != nil {
				t.Fatal(err)
			}
			// The stored secret re-imports, so export/import round-trips.
			s2, _, _ := newStore()
			if _, err := s2.Import("again", b.items["work"].secret, nil, sshagent.DefaultPolicy()); err != nil {
				t.Fatalf("re-import: %v", err)
			}
			if len(c.reasons) != 0 {
				t.Fatal("generate/list/sign prompted")
			}
			if _, err := s.Generate("work", typ, sshagent.DefaultPolicy()); !errors.Is(err, kc.ErrExists) {
				t.Fatalf("duplicate: %v", err)
			}
		})
	}
	s, _, _ := newStore()
	if _, err := s.Generate("bad name", DefaultKeyType, sshagent.DefaultPolicy()); err == nil {
		t.Fatal("accepted bad name")
	}
	for _, typ := range []string{"ed25519", "dsa"} {
		if _, err := s.Generate("x", typ, sshagent.DefaultPolicy()); err == nil {
			t.Fatalf("accepted key type %q", typ)
		}
	}
}

func TestImport(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	comp, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		key        any
		passphrase string
	}{
		"ed25519":                   {ed, ""},
		"ecdsa":                     {ec, ""},
		"rsa":                       {rk, ""},
		"ed25519-encrypted":         {ed, "hunter2"},
		"mldsa44-ed25519":           {comp, ""},
		"mldsa44-ed25519-encrypted": {comp, "hunter2"},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := newStore()
			var block *pem.Block
			var err error
			if tc.passphrase != "" {
				block, err = ssh.MarshalPrivateKeyWithPassphrase(tc.key, "c", []byte(tc.passphrase))
			} else {
				block, err = ssh.MarshalPrivateKey(tc.key, "c")
			}
			if err != nil {
				t.Fatal(err)
			}
			asked := false
			k, err := s.Import("imported", pem.EncodeToMemory(block), func() ([]byte, error) {
				asked = true
				return []byte(tc.passphrase), nil
			}, sshagent.DefaultPolicy())
			if err != nil {
				t.Fatal(err)
			}
			if asked != (tc.passphrase != "") {
				t.Fatalf("asked for passphrase = %v", asked)
			}
			signer, err := s.Signer("imported")
			if err != nil {
				t.Fatal(err)
			}
			if string(signer.PublicKey().Marshal()) != string(k.Public.Marshal()) {
				t.Fatal("stored key differs from imported key")
			}
		})
	}
	t.Run("wrong passphrase", func(t *testing.T) {
		s, _, _ := newStore()
		block, _ := ssh.MarshalPrivateKeyWithPassphrase(ed, "c", []byte("right"))
		if _, err := s.Import("x", pem.EncodeToMemory(block), func() ([]byte, error) { return []byte("wrong"), nil }, sshagent.DefaultPolicy()); err == nil {
			t.Fatal("imported with wrong passphrase")
		}
	})
}

func TestSetPolicyAndExportPrompt(t *testing.T) {
	s, b, c := newStore()
	if _, err := s.Generate("work", DefaultKeyType, sshagent.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	label := b.items["work"].Label

	c.err = errors.New("cancelled")
	if err := s.SetPolicy("work", sshagent.Policy{sshagent.PurposeSSH: sshagent.ActionAllow}); err == nil {
		t.Fatal("SetPolicy succeeded without approval")
	}
	if _, err := s.Export("work"); err == nil {
		t.Fatal("Export succeeded without approval")
	}
	if k, _ := s.Key("work"); k.Policy.String() != sshagent.DefaultPolicy().String() {
		t.Fatal("policy changed despite refusal")
	}

	c.err = nil
	if err := s.SetPolicy("work", sshagent.Policy{sshagent.PurposeSSH: sshagent.ActionAllow}); err != nil {
		t.Fatal(err)
	}
	if k, _ := s.Key("work"); k.Policy.String() != "ssh=allow" {
		t.Fatalf("policy = %s", k.Policy)
	}
	if b.items["work"].Label != label {
		t.Fatal("SetPolicy dropped the label")
	}
	pemBytes, err := s.Export("work")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.ParsePrivateKey(pemBytes); err != nil {
		t.Fatalf("exported key unparseable: %v", err)
	}
	if len(c.reasons) != 4 {
		t.Fatalf("prompts = %d, want 4", len(c.reasons))
	}
	if _, err := s.Export("missing"); !errors.Is(err, kc.ErrNotFound) {
		t.Fatalf("export missing: %v", err)
	}
	if len(c.reasons) != 4 {
		t.Fatal("prompted for a missing key")
	}
}

func TestArchive(t *testing.T) {
	s, b, c := newStore()
	if _, err := s.Generate("old", DefaultKeyType, sshagent.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	label := b.items["old"].Label
	if changed, err := s.Archive("old"); err != nil || !changed {
		t.Fatalf("Archive = %v, %v", changed, err)
	}
	if changed, err := s.Archive("old"); err != nil || changed {
		t.Fatalf("Archive again = %v, %v", changed, err)
	}
	if _, err := s.Import("dup", b.items["old"].secret, nil, sshagent.DefaultPolicy()); err == nil || !strings.Contains(err.Error(), "archived") {
		t.Fatalf("importing an archived key again: %v", err)
	}
	if len(c.reasons) != 0 {
		t.Fatal("archive prompted")
	}
	keys, err := s.Keys()
	if err != nil || len(keys) != 1 || !keys[0].Archived {
		t.Fatalf("Keys after archive = %+v, %v", keys, err)
	}
	if keys[0].Policy.String() != sshagent.DefaultPolicy().String() || b.items["old"].Label != label {
		t.Fatal("archive changed the policy or label")
	}
	if _, err := s.Signer("old"); err != nil {
		t.Fatalf("archived key's secret is gone: %v", err)
	}

	c.err = errors.New("cancelled")
	if _, err := s.Unarchive("old"); err == nil {
		t.Fatal("unarchived without approval")
	}
	if k, _ := s.Key("old"); !k.Archived {
		t.Fatal("refused unarchive still unarchived")
	}
	c.err = nil
	if changed, err := s.Unarchive("old"); err != nil || !changed {
		t.Fatalf("Unarchive = %v, %v", changed, err)
	}
	if changed, err := s.Unarchive("old"); err != nil || changed {
		t.Fatalf("Unarchive again = %v, %v", changed, err)
	}
	if k, _ := s.Key("old"); k.Archived {
		t.Fatal("still archived")
	}
	if len(c.reasons) != 2 {
		t.Fatalf("prompts = %d, want 2", len(c.reasons))
	}
	if _, err := s.Archive("missing"); !errors.Is(err, kc.ErrNotFound) {
		t.Fatalf("archive missing: %v", err)
	}
}

func TestBadItemSkipped(t *testing.T) {
	s, b, _ := newStore()
	if _, err := s.Generate("good", DefaultKeyType, sshagent.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	b.items["bad"] = &memItem{Item: kc.Item{Name: "bad", Attrs: []byte("{nope")}}
	keys, err := s.Keys()
	if err != nil || len(keys) != 1 || keys[0].Name != "good" {
		t.Fatalf("Keys = %+v, %v", keys, err)
	}
}

func TestDuplicateKeyRejected(t *testing.T) {
	s, b, _ := newStore()
	if _, err := s.Generate("work", DefaultKeyType, sshagent.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Import("again", b.items["work"].secret, nil, sshagent.Policy{sshagent.PurposeSSH: sshagent.ActionAllow}); err == nil {
		t.Fatal("same key imported under a second name")
	}
	if len(b.items) != 1 {
		t.Fatalf("items = %d", len(b.items))
	}
}

// TestImportAEADCiphers imports keys encrypted by the real ssh-keygen with the
// OpenSSH AEAD ciphers x/crypto can't decrypt, and checks the imported key
// matches ssh-keygen's public key.
func TestImportAEADCiphers(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not found")
	}
	for _, c := range []string{ssh.CipherAES128GCM, ssh.CipherAES256GCM, ssh.CipherChaCha20Poly1305} {
		for _, typ := range []string{"ed25519", "ecdsa", "rsa"} {
			t.Run(c+"/"+typ, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "id")
				out, err := exec.Command(keygen, "-q", "-t", typ, "-N", "correct horse", "-Z", c, "-f", path).CombinedOutput()
				if err != nil {
					t.Fatalf("ssh-keygen: %v\n%s", err, out)
				}
				pemBytes, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if got, ok := aeadCipher(pemBytes); !ok || got != c {
					t.Fatalf("aeadCipher = %q, %v", got, ok)
				}
				pubLine, err := os.ReadFile(path + ".pub")
				if err != nil {
					t.Fatal(err)
				}
				want, _, _, _, err := ssh.ParseAuthorizedKey(pubLine)
				if err != nil {
					t.Fatal(err)
				}

				s, _, _ := newStore()
				if _, err := s.Import("bad", pemBytes, func() ([]byte, error) { return []byte("wrong"), nil }, sshagent.DefaultPolicy()); err == nil {
					t.Fatal("imported with wrong passphrase")
				}
				k, err := s.Import("k", pemBytes, func() ([]byte, error) { return []byte("correct horse"), nil }, sshagent.DefaultPolicy())
				if err != nil {
					t.Fatal(err)
				}
				if string(k.Public.Marshal()) != string(want.Marshal()) {
					t.Fatal("imported public key differs from ssh-keygen's")
				}
				signer, err := s.Signer("k")
				if err != nil {
					t.Fatal(err)
				}
				sig, err := signer.Sign(rand.Reader, []byte("data"))
				if err != nil {
					t.Fatal(err)
				}
				if err := want.Verify([]byte("data"), sig); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

// TestImportOpenSSHComposite imports an ssh-mldsa44-ed25519 key made by the
// real ssh-keygen. It needs OpenSSH 10.6 or later: 10.5 has only the
// pre-standard ssh-mldsa44-ed25519@openssh.com, which x/crypto doesn't read.
func TestImportOpenSSHComposite(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not found")
	}
	path := filepath.Join(t.TempDir(), "id")
	if out, err := exec.Command(keygen, "-q", "-t", ssh.KeyAlgoMLDSA44Ed25519, "-N", "", "-f", path).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen can't make %s keys: %v\n%s", ssh.KeyAlgoMLDSA44Ed25519, err, out)
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pubLine, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	want, _, _, _, err := ssh.ParseAuthorizedKey(pubLine)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := newStore()
	k, err := s.Import("k", pemBytes, nil, sshagent.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if string(k.Public.Marshal()) != string(want.Marshal()) {
		t.Fatal("imported public key differs from ssh-keygen's")
	}
}
