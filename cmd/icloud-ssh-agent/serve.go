package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"
	"lds.li/icloud-keys/internal/kc"
	"lds.li/icloud-keys/internal/oslog"
	"lds.li/icloud-keys/internal/sshagent"
	"lds.li/icloud-keys/internal/sshstore"
)

type touchID struct{}

func (touchID) Confirm(reason string) error { return kc.Confirm(reason, false) }

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	sock := fs.String("socket", defaultSocket(), "listen on this unix socket")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}

	logger, closeLog, err := openLog()
	if err != nil {
		return err
	}
	defer closeLog()
	// x/crypto/ssh/agent logs failures with the log package; keep them together.
	slog.SetDefault(logger)

	store, err := sshstore.Open()
	if err != nil {
		return err
	}
	store.Logger = logger
	a := &sshagent.Agent{
		Store:    store,
		Prompter: touchID{},
		HostName: sshagent.KnownHostsNamer(knownHostsFiles()...),
		Logger:   logger,
	}

	l, err := listen(*sock)
	if err != nil {
		return err
	}
	logger.Info("listening", "socket", *sock)

	var once sync.Once
	shutdown := func(msg string, args ...any) {
		once.Do(func() {
			logger.Info(msg, args...)
			l.Close()
		})
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		s := <-sigs
		shutdown("shutting down", "signal", s.String())
	}()
	// Follow brew: after an upgrade, exit so launchd starts the new version;
	// after an uninstall, unload so launchd stops trying to start it.
	if exe, err := os.Executable(); err == nil {
		stop := make(chan struct{})
		defer close(stop)
		w := appWatch{
			Path:      exe,
			Every:     10 * time.Second,
			GoneAfter: time.Minute,
			Replaced: func() {
				shutdown("app replaced; exiting so launchd starts the new version", "path", exe)
			},
			Removed: func() {
				if os.Getenv("XPC_SERVICE_NAME") == launchLabel {
					logger.Info("app removed; unloading the agent", "path", exe)
					// bootout stops this process too; shutdown covers it if not.
					if out, err := exec.Command("/bin/launchctl", "bootout",
						fmt.Sprintf("gui/%d/%s", os.Getuid(), launchLabel)).CombinedOutput(); err != nil {
						logger.Warn("launchctl bootout", "err", err, "output", string(out))
					}
				}
				shutdown("app removed; exiting", "path", exe)
			},
		}
		if err := w.Start(stop); err != nil {
			logger.Warn("not watching for upgrades", "err", err)
		}
	}

	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				os.Remove(*sock)
				return nil
			}
			logger.Error("accept", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			if err := a.ServeConnFrom(c, describePeer(c)); err != nil {
				logger.Debug("connection ended", "err", err)
			}
		}()
	}
}

// knownHostsFiles are the files ssh checks host keys against by default.
func knownHostsFiles() []string {
	home, _ := os.UserHomeDir()
	return []string{filepath.Join(home, ".ssh", "known_hosts"), "/etc/ssh/ssh_known_hosts"}
}

// listen creates the socket, replacing a stale one but refusing to steal a
// live agent's socket. Only this user can connect.
func listen(path string) (net.Listener, error) {
	if path == "" {
		return nil, errors.New("no socket path")
	}
	// sockaddr_un.sun_path is 104 bytes on macOS, including the NUL.
	if len(path) > 103 {
		return nil, fmt.Errorf("socket path is %d bytes, over the 103-byte limit for unix sockets: %s", len(path), path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket; refusing to replace it", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("an agent is already listening on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale socket: %w", err)
		}
	}
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	l.(*net.UnixListener).SetUnlinkOnClose(true)
	return l, nil
}

// Unified log subsystem and category; `icloud-ssh-agent logs` reads them.
const (
	logSubsystem = sshstore.Service
	logCategory  = "agent"
)

// openLog logs to stderr in a terminal, and otherwise (under launchd) to the
// unified log, so silent signatures leave a trace. If the unified log isn't
// available it falls back to ~/Library/Logs/icloud-ssh-agent.log.
func openLog() (*slog.Logger, func(), error) {
	if term.IsTerminal(int(os.Stderr.Fd())) {
		return slog.New(slog.NewTextHandler(os.Stderr, nil)), func() {}, nil
	}
	h, oerr := oslog.Open(logSubsystem, logCategory, nil)
	if oerr == nil {
		return slog.New(h), func() {}, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil, err
	}
	dir := filepath.Join(home, "Library", "Logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "icloud-ssh-agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	l := slog.New(slog.NewTextHandler(f, nil))
	l.Warn("unified log unavailable; logging to this file", "err", oerr)
	return l, func() { f.Close() }, nil
}
