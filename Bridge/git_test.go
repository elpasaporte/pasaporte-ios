package bridge

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"golang.org/x/crypto/ssh"
)

const (
	entry      = "web/example.com/alice.gpg"
	passkey    = "passkeys/example.com/alice.gpg"
	firstText  = "first"
	firstMsg   = "Add alice"
	passkeyMsg = "Save secret: passkeys/example.com/alice" //nolint:gosec // a commit message, not a secret
	sshURL     = "git@example.com:owner/store.git"
)

// newRemote makes a bare repository holding one commit, as a store's remote
// would, and returns it as a local Remote.
func newRemote(t *testing.T) *Remote {
	t.Helper()

	seed := t.TempDir()
	repository, err := git.PlainInit(seed, false)
	must(t, err)
	write(t, seed, entry, firstText)
	worktree, err := repository.Worktree()
	must(t, err)
	must(t, commit(worktree, entry, firstMsg, "test", ""))

	bare := filepath.Join(t.TempDir(), "remote.git")
	_, err = git.PlainClone(bare, true, &git.CloneOptions{URL: seed})
	must(t, err)

	return NewRemote(bare, nil, "")
}

func clone(t *testing.T, remote *Remote) string {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "store")
	must(t, Clone(dir, remote))

	return dir
}

func publishPasskey(dir string, remote *Remote) error {
	return Publish(dir, remote, passkey, passkeyMsg, "test", "")
}

func lastMessage(t *testing.T, dir string) string {
	t.Helper()

	repository, err := git.PlainOpen(dir)
	must(t, err)
	head, err := repository.Head()
	must(t, err)
	last, err := object.GetCommit(repository.Storer, head.Hash())
	must(t, err)

	return last.Message
}

func TestCloneThenPublishReachesTheRemote(t *testing.T) {
	t.Parallel()

	remote := newRemote(t)
	phone := clone(t, remote)

	if read(t, phone, entry) != firstText {
		t.Fatal("the clone lacks the store's entry")
	}

	write(t, phone, passkey, "passkey line")
	must(t, publishPasskey(phone, remote))

	desktop := clone(t, remote)
	if read(t, desktop, passkey) != "passkey line" {
		t.Fatal("the write did not reach the remote")
	}

	if got := lastMessage(t, desktop); got != passkeyMsg {
		t.Fatalf("commit message %q", got)
	}
}

func TestARejectedPushIsUndoneAndWorksAfterAPull(t *testing.T) {
	t.Parallel()

	remote := newRemote(t)
	phone, desktop := clone(t, remote), clone(t, remote)
	write(t, desktop, entry, "from the desktop")
	must(t, Publish(desktop, remote, entry, "Edit", "test", ""))

	write(t, phone, passkey, "passkey line")

	err := publishPasskey(phone, remote)
	if err == nil || !strings.HasPrefix(err.Error(), Rejected) {
		t.Fatalf("publish onto a moved remote: %v", err)
	}

	_, err = os.Stat(filepath.Join(phone, passkey))
	if !os.IsNotExist(err) {
		t.Fatal("the refused write is still in the clone")
	}

	if got := lastMessage(t, phone); got != firstMsg {
		t.Fatalf("the clone kept the refused commit: %q", got)
	}

	must(t, Pull(phone, remote))

	if read(t, phone, entry) != "from the desktop" {
		t.Fatal("the pull did not fast-forward")
	}

	write(t, phone, passkey, "passkey line")
	must(t, publishPasskey(phone, remote))
}

func TestPullWhenUpToDateIsNotAnError(t *testing.T) {
	t.Parallel()

	remote := newRemote(t)
	must(t, Pull(clone(t, remote), remote))
}

func TestPullOverAWriteThatDiedMidwayFastForwards(t *testing.T) {
	t.Parallel()

	remote := newRemote(t)
	phone, desktop := clone(t, remote), clone(t, remote)
	write(t, desktop, entry, "from the desktop")
	must(t, Publish(desktop, remote, entry, "Edit", "test", ""))

	// The extension was killed after it wrote the file and before it
	// committed: a tracked file is changed, and an untracked one is new.
	write(t, phone, entry, "half a write")
	write(t, phone, passkey, "passkey line")

	must(t, Pull(phone, remote))

	if read(t, phone, entry) != "from the desktop" {
		t.Fatal("the pull did not fast-forward over the changed file")
	}

	if read(t, phone, passkey) != "passkey line" {
		t.Fatal("the pull dropped a file git does not track")
	}
}

func TestResetToRemoteDropsLocalChanges(t *testing.T) {
	t.Parallel()

	remote := newRemote(t)
	phone := clone(t, remote)
	write(t, phone, entry, "local edit")
	must(t, ResetToRemote(phone, remote))

	if read(t, phone, entry) != firstText {
		t.Fatal("the reset kept a local change")
	}
}

func TestPublishLeavesTheCloneAsItWasWhenThePushFails(t *testing.T) {
	t.Parallel()

	remote := newRemote(t)
	phone := clone(t, remote)
	must(t, os.RemoveAll(remote.url))
	write(t, phone, entry, "edit")

	err := Publish(phone, remote, entry, "Edit", "test", "")
	if err == nil || strings.HasPrefix(err.Error(), Rejected) {
		t.Fatalf("publish to a missing remote: %v", err)
	}

	if read(t, phone, entry) != firstText || lastMessage(t, phone) != firstMsg {
		t.Fatal("the failed write stayed in the clone")
	}
}

func TestOnlySSHAndLocalRemotes(t *testing.T) {
	t.Parallel()

	_, err := NewRemote("https://example.com/store.git", nil, "").auth()
	wantError(t, err, "SSH URL")
}

func TestSSHNeedsAKey(t *testing.T) {
	t.Parallel()

	_, err := NewRemote(sshURL, nil, "").auth()
	wantError(t, err, "SSH key")
}

func TestSSHNeedsAKnownHost(t *testing.T) {
	t.Parallel()

	key, _ := sshKey(t)
	_, err := NewRemote(sshURL, key, "").auth()
	wantError(t, err, "known_hosts")
}

func TestSSHWithAKeyAndAKnownHost(t *testing.T) {
	t.Parallel()

	key, public := sshKey(t)
	hosts := filepath.Join(t.TempDir(), "known_hosts")
	must(t, os.WriteFile(hosts, []byte("example.com "+public), 0o600))

	auth, err := NewRemote(sshURL, key, hosts).auth()
	must(t, err)

	if auth.Name() != "ssh-public-keys" {
		t.Fatalf("auth %s", auth.Name())
	}
}

// sshKey makes a throwaway Ed25519 key: the private key in OpenSSH form and
// the public key as a known_hosts or authorized_keys line would hold it.
func sshKey(t *testing.T) ([]byte, string) {
	t.Helper()

	_, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	block, err := ssh.MarshalPrivateKey(private, "")
	must(t, err)
	signer, err := ssh.NewSignerFromKey(private)
	must(t, err)

	return pem.EncodeToMemory(block), string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
}
