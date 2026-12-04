// Command icloud-ssh-agent is an SSH agent whose keys live in iCloud Keychain.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
	"lds.li/icloud-keys/internal/sshagent"
	"lds.li/icloud-keys/internal/sshstore"
)

const usage = `icloud-ssh-agent keeps SSH keys in iCloud Keychain and serves them as an
SSH agent, applying a per-key policy to every signature.

Usage:
  icloud-ssh-agent generate NAME [--type TYPE] [--policy POLICY]
  icloud-ssh-agent import NAME FILE [--policy POLICY]     (FILE - reads stdin)
  icloud-ssh-agent list
  icloud-ssh-agent public-key NAME
  icloud-ssh-agent set-policy NAME POLICY                 (asks for Touch ID)
  icloud-ssh-agent export NAME                            (asks for Touch ID)
  icloud-ssh-agent archive NAME                           (agent ignores it)
  icloud-ssh-agent unarchive NAME                         (asks for Touch ID)
  icloud-ssh-agent unlock NAME [--for DURATION] [--host HOST]...
                                                          (asks for Touch ID)
  icloud-ssh-agent lock [NAME]                            (all keys if no NAME)
  icloud-ssh-agent delete NAME
  icloud-ssh-agent install | uninstall | status
  icloud-ssh-agent reload                                 (restart if installed)
  icloud-ssh-agent logs [-f] [--last DURATION]            (default --last 1d)
  icloud-ssh-agent serve [--socket PATH]

POLICY is a comma-separated list of purpose=action:
  purposes: ssh (log in to a host), git (git commit/tag signing),
            sign (other ssh-keygen -Y signatures)
  actions:  allow, prompt (Touch ID each time), prompt-5m, deny
Unlisted purposes are denied. Requests from a forwarded agent always prompt.
unlock lets the running agent sign with a key without prompting for a while
(default 10m, max 8h); deny still denies and forwarded requests still prompt.
With --host (a name or IP from known_hosts, optionally host:port; repeatable),
only SSH logins to those hosts skip the prompt.
Default: ` + "git=allow,sign=prompt,ssh=prompt" + `

TYPE is mldsa44-ed25519 (post-quantum ML-DSA-44 combined with Ed25519; needs
OpenSSH 10.6 or later on both ends) or ecdsa-p384 (for older peers).
Default: ` + sshstore.DefaultKeyType + `
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "generate":
		err = cmdGenerate(args)
	case "import":
		err = cmdImport(args)
	case "list", "ls":
		err = cmdList(args)
	case "public-key", "pubkey":
		err = cmdPublicKey(args)
	case "set-policy":
		err = cmdSetPolicy(args)
	case "export":
		err = cmdExport(args)
	case "unlock":
		err = cmdUnlock(args)
	case "lock":
		err = cmdLock(args)
	case "archive":
		err = cmdArchive(args, true)
	case "unarchive":
		err = cmdArchive(args, false)
	case "delete", "rm":
		err = cmdDelete(args)
	case "serve":
		err = cmdServe(args)
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "reload":
		err = cmdReload(args)
	case "status":
		err = cmdStatus(args)
	case "logs", "log":
		err = cmdLogs(args)
	case "help", "-h", "--help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "icloud-ssh-agent: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if errors.Is(err, errUsage) {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "icloud-ssh-agent: %v\n", err)
		os.Exit(1)
	}
}

var errUsage = errors.New("usage")

// parse parses flags that may appear before, between or after positional
// arguments, and checks the positional count unless npos is negative.
func parse(fs *flag.FlagSet, args []string, npos int) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, fmt.Errorf("%s: %w", fs.Name(), err)
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if npos >= 0 && len(pos) != npos {
		return nil, errUsage
	}
	return pos, nil
}

func policyFlag(fs *flag.FlagSet) *string {
	return fs.String("policy", sshagent.DefaultPolicy().String(), "purpose=action list")
}

func cmdGenerate(args []string) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	pol := policyFlag(fs)
	typ := fs.String("type", sshstore.DefaultKeyType, "key type")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	policy, err := sshagent.ParsePolicy(*pol)
	if err != nil {
		return err
	}
	s, err := sshstore.Open()
	if err != nil {
		return err
	}
	k, err := s.Generate(pos[0], *typ, policy)
	if err != nil {
		return err
	}
	printKey(k)
	return nil
}

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	pol := policyFlag(fs)
	pos, err := parse(fs, args, 2)
	if err != nil {
		return err
	}
	policy, err := sshagent.ParsePolicy(*pol)
	if err != nil {
		return err
	}
	var data []byte
	if pos[1] == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(pos[1])
	}
	if err != nil {
		return err
	}
	s, err := sshstore.Open()
	if err != nil {
		return err
	}
	k, err := s.Import(pos[0], data, readPassphrase, policy)
	if err != nil {
		return err
	}
	printKey(k)
	return nil
}

// readPassphrase reads from the terminal, not stdin, so "import NAME -" works.
func readPassphrase() ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("key is encrypted and there is no terminal to ask for its passphrase: %w", err)
	}
	defer tty.Close()
	fmt.Fprint(tty, "Passphrase: ")
	pw, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return pw, err
}

func printKey(k sshagent.Key) {
	fmt.Printf("%s %s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.Public))), k.Name)
	fmt.Fprintf(os.Stderr, "policy: %s\n", k.Policy)
}

func cmdList(args []string) error {
	if _, err := parse(flag.NewFlagSet("list", flag.ContinueOnError), args, 0); err != nil {
		return err
	}
	s, err := sshstore.Open()
	if err != nil {
		return err
	}
	keys, err := s.Keys()
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Fprintln(os.Stderr, "no keys; run icloud-ssh-agent generate NAME")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tTYPE\tSTATE\tPOLICY\tFINGERPRINT")
	for _, k := range keys {
		state := "active"
		if k.Archived {
			state = "archived"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", k.Name, k.Public.Type(), state, k.Policy, ssh.FingerprintSHA256(k.Public))
	}
	return w.Flush()
}

func cmdPublicKey(args []string) error {
	pos, err := parse(flag.NewFlagSet("public-key", flag.ContinueOnError), args, 1)
	if err != nil {
		return err
	}
	s, err := sshstore.Open()
	if err != nil {
		return err
	}
	k, err := s.Key(pos[0])
	if err != nil {
		return err
	}
	fmt.Printf("%s %s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.Public))), k.Name)
	return nil
}

func cmdSetPolicy(args []string) error {
	pos, err := parse(flag.NewFlagSet("set-policy", flag.ContinueOnError), args, 2)
	if err != nil {
		return err
	}
	policy, err := sshagent.ParsePolicy(pos[1])
	if err != nil {
		return err
	}
	s, err := sshstore.Open()
	if err != nil {
		return err
	}
	if err := s.SetPolicy(pos[0], policy); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s: policy %s\n", pos[0], policy)
	return nil
}

func cmdArchive(args []string, archive bool) error {
	verb := map[bool]string{true: "archive", false: "unarchive"}[archive]
	pos, err := parse(flag.NewFlagSet(verb, flag.ContinueOnError), args, 1)
	if err != nil {
		return err
	}
	s, err := sshstore.Open()
	if err != nil {
		return err
	}
	var changed bool
	if archive {
		changed, err = s.Archive(pos[0])
	} else {
		changed, err = s.Unarchive(pos[0])
	}
	if err != nil {
		return err
	}
	if !changed {
		fmt.Fprintf(os.Stderr, "%s is already %sd\n", pos[0], verb)
		return nil
	}
	fmt.Fprintf(os.Stderr, "%sd %s on all devices\n", verb, pos[0])
	return nil
}

func cmdUnlock(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	d := fs.Duration("for", 10*time.Minute, "how long")
	sock := fs.String("socket", defaultSocket(), "agent socket")
	var hosts []string
	fs.Func("host", "limit to SSH logins to this host (repeatable)", func(h string) error {
		hosts = append(hosts, h)
		return nil
	})
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	var hostKeys []ssh.PublicKey
	for _, h := range hosts {
		keys, err := sshagent.KnownHostKeys(h, knownHostsFiles()...)
		if err != nil {
			return err
		}
		hostKeys = append(hostKeys, keys...)
	}
	if *d < time.Second || *d > sshagent.MaxUnlock {
		return fmt.Errorf("--for %s: want between 1s and %s", *d, sshagent.MaxUnlock)
	}
	// The agent can't say why it refused, so check what we can here.
	s, err := sshstore.Open()
	if err != nil {
		return err
	}
	k, err := s.Key(pos[0])
	if err != nil {
		return err
	}
	if k.Archived {
		return fmt.Errorf("%s is archived; unarchive it first", k.Name)
	}
	if !k.Policy.Prompts() {
		return fmt.Errorf("%s never prompts (policy %s); unlocking it would change nothing", k.Name, k.Policy)
	}
	if a := k.Policy[sshagent.PurposeSSH]; len(hosts) > 0 && a != sshagent.ActionPrompt && a != sshagent.ActionPrompt5m {
		return fmt.Errorf("%s doesn't prompt for SSH logins (policy %s); unlocking it for hosts would change nothing", k.Name, k.Policy)
	}
	req := sshagent.LockRequest{Name: k.Name, Seconds: uint32(d.Seconds()), HostKeys: sshagent.MarshalHostKeys(hostKeys)}
	if err := agentExtension(*sock, sshagent.ExtUnlock, req); err != nil {
		return fmt.Errorf("unlock %s: %w", k.Name, err)
	}
	until := time.Now().Add(*d) // the agent starts the window after Touch ID
	what := "signs"
	if len(hosts) > 0 {
		what = "logs in to " + strings.Join(hosts, ", ")
	}
	fmt.Fprintf(os.Stderr, "%s %s without prompting until %s (icloud-ssh-agent lock %s to end it)\n", k.Name, what, until.Format("15:04"), k.Name)
	return nil
}

func cmdLock(args []string) error {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	sock := fs.String("socket", defaultSocket(), "agent socket")
	pos, err := parse(fs, args, -1)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errUsage
	}
	var req sshagent.LockRequest
	if len(pos) == 1 {
		req.Name = pos[0]
	}
	if err := agentExtension(*sock, sshagent.ExtLock, req); err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	if req.Name == "" {
		fmt.Fprintln(os.Stderr, "locked all keys")
	} else {
		fmt.Fprintf(os.Stderr, "locked %s\n", req.Name)
	}
	return nil
}

// agentExtension sends one of the agent's lock extensions to the running
// agent.
func agentExtension(sock, typ string, req sshagent.LockRequest) error {
	c, err := net.Dial("unix", sock)
	if err != nil {
		return fmt.Errorf("agent not reachable (is it running? see icloud-ssh-agent status): %w", err)
	}
	defer c.Close()
	if _, err := agent.NewClient(c).Extension(typ, ssh.Marshal(req)); err != nil {
		if errors.Is(err, agent.ErrExtensionUnsupported) {
			return errors.New("the running agent is too old; run icloud-ssh-agent reload")
		}
		return errors.New("the agent refused (Touch ID cancelled, or see icloud-ssh-agent logs)")
	}
	return nil
}

func cmdExport(args []string) error {
	pos, err := parse(flag.NewFlagSet("export", flag.ContinueOnError), args, 1)
	if err != nil {
		return err
	}
	s, err := sshstore.Open()
	if err != nil {
		return err
	}
	pem, err := s.Export(pos[0])
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(pem)
	return err
}

func cmdDelete(args []string) error {
	pos, err := parse(flag.NewFlagSet("delete", flag.ContinueOnError), args, 1)
	if err != nil {
		return err
	}
	s, err := sshstore.Open()
	if err != nil {
		return err
	}
	if err := s.Delete(pos[0]); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "deleted %s from iCloud Keychain on all devices\n", pos[0])
	return nil
}

func defaultSocket() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".ssh", "icloud-ssh-agent.sock")
}

// tildePath shortens a path under $HOME for display in config snippets.
func tildePath(p string) string {
	if home, err := os.UserHomeDir(); err == nil {
		if rest, ok := strings.CutPrefix(p, home+"/"); ok {
			return "~/" + rest
		}
	}
	return p
}
