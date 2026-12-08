package bridge

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"
	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
)

// Rejected starts the message of a push the remote refused because it moved
// on: the caller pulls and makes its change again.
const Rejected = "push rejected"

// Diverged starts the message of a pull that cannot fast-forward. It does not
// happen in normal use, because a write that does not reach the remote is
// undone; the app offers to reset the clone to the remote.
const Diverged = "the clone and the remote have diverged"

const (
	remoteName = "origin"
	sshPort    = 22
)

var (
	errNotSSH        = errors.New("the remote must be an SSH URL or a local path")
	errNoSSHKey      = errors.New("no SSH key for the remote")
	errNoKnownHosts  = errors.New("no known_hosts entry for the remote's server")
	errRejected      = errors.New(Rejected)
	errDiverged      = errors.New(Diverged)
	errPushFailed    = errors.New("push")
	errCommitFailed  = errors.New("commit")
	errOpenFailed    = errors.New("open the clone")
	errBranchMissing = errors.New("find the remote's branch")
)

// Remote is where the store is cloned from and pushed to.
type Remote struct {
	url            string
	privateKey     []byte
	knownHostsPath string
}

// NewRemote describes a remote. Over SSH, privateKey is an unencrypted
// OpenSSH or PEM private key and knownHostsPath a known_hosts file that must
// list the server's key; a local path or a file:// URL needs neither.
func NewRemote(url string, privateKey []byte, knownHostsPath string) *Remote {
	return &Remote{url: url, privateKey: privateKey, knownHostsPath: knownHostsPath}
}

// auth is the SSH key and the known hosts for an SSH remote, and nil, which
// go-git reads as no authentication, for a local one.
//
//nolint:ireturn,nilnil // go-git takes its auth as an interface, and nil means none.
func (r *Remote) auth() (transport.AuthMethod, error) {
	endpoint, err := transport.NewEndpoint(r.url)
	if err != nil {
		return nil, fmt.Errorf("read the remote's URL: %w", err)
	}

	switch endpoint.Protocol {
	case "file":
		return nil, nil
	case "ssh":
		return r.sshAuth(endpoint)
	default:
		return nil, errNotSSH
	}
}

func (r *Remote) sshAuth(endpoint *transport.Endpoint) (*gitssh.PublicKeys, error) {
	if len(r.privateKey) == 0 {
		return nil, errNoSSHKey
	}

	if r.knownHostsPath == "" {
		return nil, errNoKnownHosts
	}

	user := endpoint.User
	if user == "" {
		user = "git"
	}

	keys, err := gitssh.NewPublicKeys(user, r.privateKey, "")
	if err != nil {
		return nil, fmt.Errorf("read the SSH key: %w", err)
	}

	hosts, err := gitssh.NewKnownHostsDb(r.knownHostsPath)
	if err != nil {
		return nil, fmt.Errorf("read known_hosts: %w", err)
	}

	port := endpoint.Port
	if port == 0 {
		port = sshPort
	}

	keys.HostKeyCallback = hosts.HostKeyCallback()
	keys.HostKeyAlgorithms = hosts.HostKeyAlgorithms(net.JoinHostPort(endpoint.Host, strconv.Itoa(port)))

	return keys, nil
}

// Clone makes a full clone of the remote's default branch into dir, which
// must not exist or be empty. Never shallow: a shallow clone cannot push.
func Clone(dir string, remote *Remote) error {
	auth, err := remote.auth()
	if err != nil {
		return err
	}

	_, err = git.PlainClone(dir, false, &git.CloneOptions{URL: remote.url, Auth: auth, RemoteName: remoteName})
	if err != nil {
		return fmt.Errorf("clone: %w", err)
	}

	return nil
}

// Pull fetches and fast-forwards the current branch. Being up to date is not
// an error; a clone that cannot fast-forward fails with Diverged.
//
// Only this app writes the clone's files, and a write that did not reach the
// remote is undone, so a change to a tracked file is what a write left behind
// when its process died. Pull drops such changes first: go-git refuses to
// fast-forward over them with ErrUnstagedChanges, which would leave the clone
// stuck. Should one still come back, it fails with Diverged, so that the app
// offers to reset the clone.
func Pull(dir string, remote *Remote) error {
	auth, err := remote.auth()
	if err != nil {
		return err
	}

	_, worktree, err := open(dir)
	if err != nil {
		return err
	}

	err = discardChanges(worktree)
	if err != nil {
		return err
	}

	err = worktree.Pull(&git.PullOptions{RemoteName: remoteName, Auth: auth})

	switch {
	case err == nil, errors.Is(err, git.NoErrAlreadyUpToDate):
		return nil
	case errors.Is(err, git.ErrNonFastForwardUpdate), errors.Is(err, git.ErrUnstagedChanges):
		return fmt.Errorf("%w: %w", errDiverged, err)
	default:
		return fmt.Errorf("pull: %w", err)
	}
}

// ResetToRemote fetches and moves the current branch, the index and the files
// to the remote's branch, dropping anything local.
func ResetToRemote(dir string, remote *Remote) error {
	auth, err := remote.auth()
	if err != nil {
		return err
	}

	repository, _, err := open(dir)
	if err != nil {
		return err
	}

	err = repository.Fetch(&git.FetchOptions{RemoteName: remoteName, Auth: auth})
	if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		return fmt.Errorf("fetch: %w", err)
	}

	head, err := repository.Head()
	if err != nil {
		return fmt.Errorf("%w: %w", errOpenFailed, err)
	}

	tracking, err := repository.Reference(plumbing.NewRemoteReferenceName(remoteName, head.Name().Short()), true)
	if err != nil {
		return fmt.Errorf("%w: %w", errBranchMissing, err)
	}

	return reset(repository, tracking.Hash())
}

// Publish commits the file at path (relative to dir) with message and pushes
// it. A write counts only once it is on the remote: when the commit or the
// push fails, the branch, the index and the files go back to where they were,
// so the clone never holds a commit the remote does not have. A push the
// remote refused because it moved on fails with Rejected.
func Publish(dir string, remote *Remote, path string, message string, authorName string, authorEmail string) error {
	auth, err := remote.auth()
	if err != nil {
		return err
	}

	repository, worktree, err := open(dir)
	if err != nil {
		return err
	}

	head, err := repository.Head()
	if err != nil {
		return fmt.Errorf("%w: %w", errOpenFailed, err)
	}

	err = commit(worktree, path, message, authorName, authorEmail)
	if err != nil {
		return errors.Join(err, reset(repository, head.Hash()))
	}

	err = repository.Push(&git.PushOptions{RemoteName: remoteName, Auth: auth})
	if err == nil || errors.Is(err, git.NoErrAlreadyUpToDate) {
		return nil
	}

	if isRejected(err) {
		err = fmt.Errorf("%w: %w", errRejected, err)
	} else {
		err = fmt.Errorf("%w: %w", errPushFailed, err)
	}

	return errors.Join(err, reset(repository, head.Hash()))
}

func open(dir string) (*git.Repository, *git.Worktree, error) {
	repository, err := git.PlainOpen(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errOpenFailed, err)
	}

	worktree, err := repository.Worktree()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errOpenFailed, err)
	}

	return repository, worktree, nil
}

func commit(worktree *git.Worktree, path, message, name, email string) error {
	_, err := worktree.Add(path)
	if err != nil {
		return fmt.Errorf("%w: add %s: %w", errCommitFailed, path, err)
	}

	signature := &object.Signature{Name: name, Email: email, When: time.Now()}

	_, err = worktree.Commit(message, &git.CommitOptions{Author: signature, Committer: signature})
	if err != nil {
		return fmt.Errorf("%w: %w", errCommitFailed, err)
	}

	return nil
}

// discardChanges puts every changed tracked file, in the index and on disk,
// back to HEAD. Files git does not track stay.
func discardChanges(worktree *git.Worktree) error {
	status, err := worktree.Status()
	if err != nil {
		return fmt.Errorf("read the clone's status: %w", err)
	}

	var changed []string

	for path, file := range status {
		if file.Worktree != git.Untracked && (file.Worktree != git.Unmodified || file.Staging != git.Unmodified) {
			changed = append(changed, path)
		}
	}

	if len(changed) == 0 {
		return nil
	}

	err = worktree.Restore(&git.RestoreOptions{Staged: true, Worktree: true, Files: changed})
	if err != nil {
		return fmt.Errorf("put back the changed files: %w", err)
	}

	return nil
}

func reset(repository *git.Repository, hash plumbing.Hash) error {
	worktree, err := repository.Worktree()
	if err != nil {
		return fmt.Errorf("reset: %w", err)
	}

	err = worktree.Reset(&git.ResetOptions{Commit: hash, Mode: git.HardReset})
	if err != nil {
		return fmt.Errorf("reset: %w", err)
	}

	return nil
}

// isRejected tells a refused update from a failed connection. go-git has no
// error value for either case of a push: it reports "non-fast-forward update"
// when its own check fails, and "command error on <ref>" when the server
// refuses the reference.
func isRejected(err error) bool {
	message := err.Error()

	return strings.Contains(message, "non-fast-forward") || strings.Contains(message, "command error on")
}
