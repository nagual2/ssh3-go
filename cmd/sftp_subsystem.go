// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cmd

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/francoismichel/ssh3"
	"github.com/francoismichel/ssh3/util"
	"github.com/francoismichel/ssh3/util/unix_util"
	"github.com/pkg/sftp"
	"github.com/rs/zerolog/log"
)

// File-transfer subsystem: serves pkg/sftp over an ssh3 channel, jailed to
// the session user's home directory.
//
// Two isolation modes (-sftp-jail):
//
//   - "chroot" (default, the sshd model): this network-facing process never
//     touches user paths at all — it re-execs itself as a short-lived child
//     that chroots into the user's home and drops to the user's uid/gid
//     before the first path is opened. Path confinement is the kernel's:
//     after chroot, absolute symlinks and ".." cannot reach outside.
//   - "lexical": the historical in-process jail. Paths are mapped with a
//     lexical prefix check only; whatever the server process can open, an
//     authenticated user can reach through a symlink. Only sensible when the
//     server holds no privileges worth abusing (it runs as an unprivileged
//     single user, or the operator has accepted the risk explicitly).

const (
	sftpJailChroot  = "chroot"
	sftpJailLexical = "lexical"
)

// sftpJailMode is set from -sftp-jail / SSH3_SFTP_JAIL in ServerMain.
var sftpJailMode = sftpJailChroot

// sftpChildrenBudgets bounds the concurrent sftp sessions per authenticated
// user across their conversations (S2-02: the chroot mode re-execs a
// root-then-drop child per sftp channel, so one account must not be able to
// fill the process table; P3-04: the cheaper in-process mode is bounded by
// the same budget instead of silently skipping it). The limit comes from
// -max-sftp-sessions-per-user; 0 disables the budget.
var sftpChildrenBudgets = newUserBudgets(16)

// SFTP v3 open flags (private in pkg/sftp; SSH_FXF_* from the wire spec).
const (
	sftpFlagRead    = 0x00000001
	sftpFlagWrite   = 0x00000002
	sftpFlagAppend  = 0x00000004
	sftpFlagCreate  = 0x00000008
	sftpFlagTrunc   = 0x00000010
	sftpFlagExpires = 0x00000020 // SSH_FXF_EXCL; unused here
)

type sftpHandlers struct {
	user *unix_util.User
	root string
}

func newSFTPHandlers(root string, uid, gid uint64) (*sftpHandlers, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &sftpHandlers{user: &unix_util.User{Uid: uid, Gid: gid}, root: absRoot}, nil
}

// serveSFTPSubsystem runs for the whole lifetime of an "sftp" channel; it
// must be spawned as its own goroutine and must not touch runningSessions,
// since closing the channel ends only this transfer, not the conversation.
func serveSFTPSubsystem(user *unix_util.User, channel ssh3.Channel) {
	// pkg/sftp parses peer-controlled requests: a panic in the in-process
	// handler must take down the channel, never the whole server (S2-05; in
	// the chroot mode the child dies with its own process instead)
	defer util.PanicGuard("cmd/sftp_subsystem.go:serveSFTPSubsystem")()
	defer channel.Close()
	// the per-user sftp cap holds in both jail modes (P3-04): the in-process
	// path is cheaper than a child process, but it is still unbounded
	// concurrent work per user when it skips the budget
	if !sftpChildrenBudgets.budgetFor(user.Username).tryAcquire() {
		log.Warn().Msgf("user %s hit the concurrent sftp session limit, refusing the sftp channel %d", user.Username, channel.ChannelID())
		return
	}
	defer sftpChildrenBudgets.budgetFor(user.Username).release()
	// a chroot child only buys kernel confinement, which only matters when
	// the server holds privileges to contain: an unprivileged server serves
	// in-process (with the panic guard above) instead of forking a pointless
	// process per channel
	if sftpJailMode == sftpJailLexical || os.Geteuid() != 0 {
		serveSFTPInProcess(user, channel)
		return
	}
	serveSFTPChrootChild(user, channel)
}

// serveSFTPChrootChild spawns the internal sftp child and pumps bytes
// between the channel and its stdio. Nothing here opens user paths: path
// confinement happens entirely inside the child (cmd/internal_sftp.go).
func serveSFTPChrootChild(user *unix_util.User, channel ssh3.Channel) {
	exe, err := os.Executable()
	if err != nil {
		log.Error().Msgf("sftp subsystem: could not resolve the server executable: %s", err)
		return
	}
	args := []string{"-sftp-server-internal"}
	if os.Geteuid() == 0 {
		args = append(args, "-sftp-chroot", user.Dir,
			"-sftp-uid", strconv.FormatUint(user.Uid, 10),
			"-sftp-gid", strconv.FormatUint(user.Gid, 10))
	} else {
		// a non-root server has no privileges worth jailing; the child keeps
		// the lexical namespace and serves with the server's own identity
		args = append(args, "-sftp-root", user.Dir)
	}
	cmd := exec.Command(exe, args...)
	cmd.Env = []string{} // sanitized like sshd's sftp-server child; the child execs nothing
	cmd.Stderr = os.Stderr

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		log.Error().Msgf("sftp subsystem: stdin pipe: %s", err)
		return
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		stdinR.Close()
		stdinW.Close()
		log.Error().Msgf("sftp subsystem: stdout pipe: %s", err)
		return
	}
	cmd.Stdin, cmd.Stdout = stdinR, stdoutW
	if err := cmd.Start(); err != nil {
		stdinR.Close()
		stdinW.Close()
		stdoutR.Close()
		stdoutW.Close()
		log.Error().Msgf("sftp subsystem: could not start the internal sftp child: %s", err)
		return
	}
	// the child holds its ends from now on
	stdinR.Close()
	stdoutW.Close()

	rwc := ssh3.NewChannelReadWriteCloser(channel)
	pumpDone := make(chan struct{})
	go func() {
		defer util.PanicGuard("cmd/sftp_subsystem.go:channel-to-child")()
		defer close(pumpDone)
		io.Copy(stdinW, rwc)
		// the child's sftp server ends on stdin EOF
		stdinW.Close()
	}()
	go func() {
		defer util.PanicGuard("cmd/sftp_subsystem.go:child-to-channel")()
		io.Copy(rwc, stdoutR)
	}()

	cmd.Wait()
	stdoutR.Close()
	// unblock the pumps if the peer keeps the channel open past the child's
	// death; the deferred channel.Close() does the final teardown
	channel.Close()
	select {
	case <-pumpDone:
	case <-time.After(2 * time.Second):
	}
}

// serveSFTPInProcess is the lexical -sftp-jail mode: the historical
// in-process handler set, with whatever privileges the server process has.
func serveSFTPInProcess(user *unix_util.User, channel ssh3.Channel) {
	handlers, err := newSFTPHandlers(user.Dir, user.Uid, user.Gid)
	if err != nil {
		log.Error().Msgf("sftp subsystem: %s", err)
		return
	}
	rwc := ssh3.NewChannelReadWriteCloser(channel)
	server := sftp.NewRequestServer(rwc, sftp.Handlers{
		FileGet:  handlers,
		FilePut:  handlers,
		FileCmd:  handlers,
		FileList: handlers,
	})
	defer func() {
		if err := server.Close(); err != nil {
			log.Debug().Msgf("sftp subsystem: server close: %s", err)
		}
	}()
	if err := server.Serve(); err != nil && !errors.Is(err, io.EOF) {
		log.Info().Msgf("sftp subsystem ended on channel %d: %s", channel.ChannelID(), err)
	}
}

// withinRoot reports whether abs lives under root. The root itself counts
// as within, and a "/" root (the chroot child's view) contains every
// absolute path.
func withinRoot(abs, root string) bool {
	if root == string(filepath.Separator) {
		return true
	}
	return abs == root || strings.HasPrefix(abs, root+string(filepath.Separator))
}

// resolveJailed maps a client-visible path into the jail, rejecting escapes.
// Two namespaces share the wire: jail-relative paths ("docs/f", "/docs/f")
// resolve under the user's home directory, while server-absolute paths
// ("/home/user/docs/f") are honored as-is when they already live inside the
// jail — the spelling a user knows from an interactive shell. An absolute
// path outside the jail falls back to the jail-relative namespace: like a
// chroot, the jail has no "outside", so the spelling can only ever land
// inside the home directory.
//
// The tilde of the session user names the jail root, the way internal-sftp
// serves it: "~" is the home directory the jail is rooted at and "~/f" its
// jail-relative path. "~other" has no home it could reach from inside the
// jail and refuses.
//
// In the chroot mode this mapping is only the namespace translation: the
// kernel confines the child to the jail root, so even a mapped path cannot
// reach outside it.
func (h *sftpHandlers) resolveJailed(clientPath string) (string, error) {
	trimmed := strings.TrimSpace(clientPath)
	if trimmed == "" {
		trimmed = "/"
	}
	// the tilde is the jail root, never a path segment: left alone it
	// named a literal "~" directory inside the home, and the transfer
	// reported success while landing there. The sftp server hands its
	// handlers a clean absolute POSIX path — a relative "~/f" is joined
	// onto "/" — so the tilde arrives as the first segment of "/~/f".
	segment := strings.TrimLeft(trimmed, "/")
	if strings.HasPrefix(segment, "~") {
		name := segment[1:]
		if name != "" && name[0] != '/' {
			return "", fmt.Errorf("path %q: only the session user's ~ resolves inside the home directory jail", clientPath)
		}
		trimmed = "/" + strings.TrimPrefix(name, "/")
	}
	if filepath.IsAbs(filepath.FromSlash(trimmed)) {
		abs := filepath.Clean(filepath.FromSlash(trimmed))
		if withinRoot(abs, h.root) {
			return abs, nil
		}
	}
	clean := path.Clean("/" + trimmed)
	full := filepath.Join(h.root, filepath.FromSlash(clean))
	if !withinRoot(full, h.root) {
		return "", fmt.Errorf("path %q escapes the home directory", clientPath)
	}
	return full, nil
}

func (h *sftpHandlers) chownToUser(name string) {
	if err := os.Chown(name, int(h.user.Uid), int(h.user.Gid)); err != nil {
		log.Debug().Msgf("sftp subsystem: chown %s: %s", name, err)
	}
}

// chownToUserRoot fixes ownership of freshly created directories under the
// jail (MkdirAll may create more than one level).
func (h *sftpHandlers) chownToUserRoot(name string) {
	for current := name; current != h.root && withinRoot(current, h.root); current = filepath.Dir(current) {
		h.chownToUser(current)
	}
}

func (h *sftpHandlers) Fileread(request *sftp.Request) (io.ReaderAt, error) {
	name, err := h.resolveJailed(request.Filepath)
	if err != nil {
		return nil, err
	}
	return os.Open(name)
}

func (h *sftpHandlers) Filewrite(request *sftp.Request) (io.WriterAt, error) {
	name, err := h.resolveJailed(request.Filepath)
	if err != nil {
		return nil, err
	}
	flags := os.O_WRONLY
	if request.Flags&sftpFlagCreate != 0 {
		flags |= os.O_CREATE
	}
	if request.Flags&sftpFlagTrunc != 0 {
		flags |= os.O_TRUNC
	}
	file, err := os.OpenFile(name, flags, 0o644)
	if err != nil {
		return nil, err
	}
	if flags&os.O_CREATE != 0 {
		h.chownToUser(name)
	}
	return file, nil
}

func (h *sftpHandlers) Filecmd(request *sftp.Request) error {
	switch request.Method {
	case "Mkdir":
		return h.mkdir(request)
	case "Rename":
		return h.rename(request)
	case "Remove":
		return h.remove(request)
	case "Rmdir":
		return h.rmdir(request)
	case "Link":
		return h.link(request, false)
	case "Symlink":
		return h.link(request, true)
	case "Setstat":
		return h.setstat(request)
	default:
		// Setstat's siblings (fsetstat and friends) arrive as raw attribute
		// blobs; only the timestamp form is needed — by our own recursive
		// transfer client, which stamps the source mtime onto the remote
		return sftp.ErrSSHFxOpUnsupported
	}
}

// setstat applies a SETSTAT request: only the timestamps are honored — the
// recursive-transfer client stamps the remote with the source mtime so the
// next --continue can skip by size+mtime (R7). Mode/uid/gid/size requests
// stay unsupported: nothing in this repo issues them.
func (h *sftpHandlers) setstat(request *sftp.Request) error {
	attrs := request.Attributes()
	if attrs == nil || (attrs.Mtime == 0 && attrs.Atime == 0) {
		return sftp.ErrSSHFxOpUnsupported
	}
	name, err := h.resolveJailed(request.Filepath)
	if err != nil {
		return err
	}
	modTime := attrs.ModTime()
	return os.Chtimes(name, modTime, modTime)
}

func (h *sftpHandlers) mkdir(request *sftp.Request) error {
	name, err := h.resolveJailed(request.Filepath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(name, 0o755); err != nil {
		return err
	}
	h.chownToUserRoot(name)
	return nil
}

func (h *sftpHandlers) rename(request *sftp.Request) error {
	oldName, err := h.resolveJailed(request.Filepath)
	if err != nil {
		return err
	}
	newName, err := h.resolveJailed(request.Target)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(newName); err == nil {
		return os.ErrExist
	}
	return os.Rename(oldName, newName)
}

func (h *sftpHandlers) remove(request *sftp.Request) error {
	name, err := h.resolveJailed(request.Filepath)
	if err != nil {
		return err
	}
	return os.Remove(name)
}

func (h *sftpHandlers) rmdir(request *sftp.Request) error {
	name, err := h.resolveJailed(request.Filepath)
	if err != nil {
		return err
	}
	return os.Remove(name)
}

func (h *sftpHandlers) link(request *sftp.Request, symbolic bool) error {
	target, err := h.resolveJailed(request.Filepath)
	if err != nil {
		return err
	}
	linkPath, err := h.resolveJailed(request.Target)
	if err != nil {
		return err
	}
	if symbolic {
		return os.Symlink(target, linkPath)
	}
	return os.Link(target, linkPath)
}

func (h *sftpHandlers) Filelist(request *sftp.Request) (sftp.ListerAt, error) {
	switch request.Method {
	case "List":
		name, err := h.resolveJailed(request.Filepath)
		if err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(name)
		if err != nil {
			return nil, err
		}
		infos := make([]fs.FileInfo, 0, len(entries)+1)
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				continue
			}
			infos = append(infos, fileInfoNamed{FileInfo: info, name: entry.Name()})
		}
		return &listerAt{infos: infos}, nil
	case "Stat":
		name, err := h.resolveJailed(request.Filepath)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(name)
		if err != nil {
			return nil, err
		}
		return &listerAt{infos: []fs.FileInfo{info}}, nil
	case "Readlink":
		name, err := h.resolveJailed(request.Filepath)
		if err != nil {
			return nil, err
		}
		target, err := os.Readlink(name)
		if err != nil {
			return nil, err
		}
		return &listerAt{infos: []fs.FileInfo{fileInfoNamed{FileInfo: trivialInfo{mode: fs.ModeSymlink}, name: target}}}, nil
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

// listerAt serves directory entries one window at a time, as pkg/sftp expects.
type listerAt struct {
	infos []fs.FileInfo
}

func (l *listerAt) ListAt(buf []fs.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l.infos)) {
		return 0, io.EOF
	}
	n := copy(buf, l.infos[offset:])
	if offset+int64(n) < int64(len(l.infos)) {
		return n, nil
	}
	return n, io.EOF
}

// fileInfoNamed renames a FileInfo so List reports the entry name, not the
// one from os.Stat of the parent.
type fileInfoNamed struct {
	fs.FileInfo
	name string
}

func (f fileInfoNamed) Name() string { return f.name }

// trivialInfo backs Readlink responses, which only need a mode and a name.
type trivialInfo struct {
	mode fs.FileMode
}

func (t trivialInfo) Name() string       { return "" }
func (t trivialInfo) Size() int64        { return 0 }
func (t trivialInfo) Mode() fs.FileMode  { return t.mode }
func (t trivialInfo) ModTime() time.Time { return time.Time{} }
func (t trivialInfo) IsDir() bool        { return false }
func (t trivialInfo) Sys() any           { return nil }
