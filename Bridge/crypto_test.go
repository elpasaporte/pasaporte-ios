package bridge

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
)

// newKey makes a throwaway key: Curve25519 by default, RSA with the RFC 4880 profile.
func newKey(t *testing.T, pgp *crypto.PGPHandle) *crypto.Key {
	t.Helper()

	key, err := pgp.KeyGeneration().AddUserId("pasaporte test", "").New().GenerateKey()
	must(t, err)

	return key
}

func exported(t *testing.T, key *crypto.Key, passphrase string) []byte {
	t.Helper()

	locked, err := crypto.PGP().LockKey(key, []byte(passphrase))
	must(t, err)
	armored, err := locked.Armor()
	must(t, err)

	return []byte(armored)
}

func unlocked(t *testing.T, key *crypto.Key) []byte {
	t.Helper()

	secret, err := UnlockKey(exported(t, key, "p"), []byte("p"))
	must(t, err)

	return secret
}

func publicKey(t *testing.T, key *crypto.Key) []byte {
	t.Helper()

	public, err := key.GetArmoredPublicKey()
	must(t, err)

	return []byte(public)
}

func encryptFor(t *testing.T, plaintext string, keys ...[]byte) []byte {
	t.Helper()

	recipients := EmptyRecipients()
	for _, key := range keys {
		must(t, recipients.Add(key))
	}

	message, err := recipients.Encrypt([]byte(plaintext))
	must(t, err)

	return message
}

func TestUnlockAndDecrypt(t *testing.T) {
	t.Parallel()

	for name, pgp := range map[string]*crypto.PGPHandle{
		"curve25519": crypto.PGP(),
		"rsa":        crypto.PGPWithProfile(profile.RFC4880()),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			key := newKey(t, pgp)
			secret, err := UnlockKey(exported(t, key, "correct horse"), []byte("correct horse"))
			must(t, err)

			plaintext, err := Decrypt(secret, encryptFor(t, "hunter2\nuser: alice\n", publicKey(t, key)))
			must(t, err)

			if string(plaintext) != "hunter2\nuser: alice\n" {
				t.Fatalf("decrypted %q", plaintext)
			}
		})
	}
}

func TestUnlockRefusesAWrongPassphraseAndAPublicKey(t *testing.T) {
	t.Parallel()

	key := newKey(t, crypto.PGP())

	_, err := UnlockKey(exported(t, key, "right"), []byte("wrong"))
	wantError(t, err, "unlock")

	_, err = UnlockKey(publicKey(t, key), nil)
	wantError(t, err, "public key")
}

func TestUnlockZeroesThePassphrase(t *testing.T) {
	t.Parallel()

	key := newKey(t, crypto.PGP())

	for _, given := range []string{"p", "wrong"} {
		passphrase := []byte(given)
		_, _ = UnlockKey(exported(t, key, "p"), passphrase)

		if !bytes.Equal(passphrase, make([]byte, len(given))) {
			t.Fatalf("the passphrase %q is still in memory after the unlock", given)
		}
	}
}

func TestUnlockZeroesAKeyWithoutPassphrase(t *testing.T) {
	t.Parallel()

	key := newKey(t, crypto.PGP())
	plain, err := key.Serialize()
	must(t, err)

	_, err = UnlockKey(plain, nil)
	must(t, err)

	if !bytes.Equal(plain, make([]byte, len(plain))) {
		t.Fatal("the exported key is still in memory after the unlock")
	}
}

func TestDecryptZeroesTheKey(t *testing.T) {
	t.Parallel()

	key := newKey(t, crypto.PGP())
	message := encryptFor(t, "hunter2", publicKey(t, key))

	for _, given := range [][]byte{message, []byte("not a message")} {
		secret := unlocked(t, key)
		_, _ = Decrypt(secret, given)

		if !bytes.Equal(secret, make([]byte, len(secret))) {
			t.Fatal("the secret key is still in memory after the decryption")
		}
	}
}

func TestEveryRecipientCanDecrypt(t *testing.T) {
	t.Parallel()

	alice, bob := newKey(t, crypto.PGP()), newKey(t, crypto.PGP())
	message := encryptFor(t, "shared", publicKey(t, alice), publicKey(t, bob))

	for _, key := range []*crypto.Key{alice, bob} {
		plaintext, err := Decrypt(unlocked(t, key), message)
		must(t, err)

		if string(plaintext) != "shared" {
			t.Fatalf("decrypted %q", plaintext)
		}
	}

	_, err := Decrypt(unlocked(t, newKey(t, crypto.PGP())), message)
	wantError(t, err, "decrypt")
}

func TestEncryptNeedsARecipient(t *testing.T) {
	t.Parallel()

	_, err := EmptyRecipients().Encrypt([]byte("x"))
	wantError(t, err, "no recipients")
}

func TestFingerprintIsUpperCase(t *testing.T) {
	t.Parallel()

	key := newKey(t, crypto.PGP())
	fingerprint, err := Fingerprint(publicKey(t, key))
	must(t, err)

	if fingerprint != strings.ToUpper(key.GetFingerprint()) || len(fingerprint) != 40 {
		t.Fatalf("fingerprint %q", fingerprint)
	}
}

// gnupg runs gpg on a throwaway keyring whose passphrase is "p".
type gnupg struct {
	t    *testing.T
	path string
	home string
}

func newGnuPG(t *testing.T) gnupg {
	t.Helper()

	path, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg is not installed")
	}

	// A short folder: gpg-agent's socket path must fit in a sockaddr, and
	// t.TempDir is too long on macOS.
	home, err := os.MkdirTemp("/tmp", "pasaporte-gpg-") //nolint:usetesting // see above
	must(t, err)
	t.Cleanup(func() {
		agent := exec.CommandContext(context.Background(), "gpgconf", "--homedir", home, "--kill", "all") //nolint:gosec // ok
		_ = agent.Run()
		_ = os.RemoveAll(home)
	})

	return gnupg{t: t, path: path, home: home}
}

func (g gnupg) run(input []byte, arguments ...string) []byte {
	g.t.Helper()

	options := make([]string, 0, 8+len(arguments))
	options = append(options, "--homedir", g.home, "--batch", "--quiet")
	options = append(options, "--pinentry-mode", "loopback", "--passphrase", "p")
	options = append(options, arguments...)
	command := exec.CommandContext(g.t.Context(), g.path, options...) //nolint:gosec // the test's own gpg
	command.Stdin = bytes.NewReader(input)

	var stderr bytes.Buffer
	command.Stderr = &stderr

	output, err := command.Output()
	if err != nil {
		g.t.Fatalf("gpg %v: %v: %s", arguments, err, stderr.String())
	}

	return output
}

// TestGnuPGInterop checks both directions against the gpg that gopass runs on
// the desktop: an entry gpg encrypted decrypts here, and an entry encrypted
// here decrypts with gpg.
func TestGnuPGInterop(t *testing.T) {
	t.Parallel()

	gpg := newGnuPG(t)
	gpg.run(nil, "--quick-generate-key", "pasaporte test", "default", "default", "never")
	colons := string(gpg.run(nil, "--with-colons", "--list-secret-keys"))
	fingerprint := strings.Split(strings.Split(colons, "\nfpr:")[1], ":")[8]
	public := gpg.run(nil, "--export", fingerprint)

	secret, err := UnlockKey(gpg.run(nil, "--armor", "--export-secret-keys", fingerprint), []byte("p"))
	must(t, err)

	got, err := Fingerprint(public)
	must(t, err)

	if got != fingerprint {
		t.Fatalf("fingerprint %q, gpg says %q", got, fingerprint)
	}

	plaintext, err := Decrypt(secret, gpg.run([]byte("from gpg\n"), "--encrypt", "--recipient", fingerprint))
	must(t, err)

	if string(plaintext) != "from gpg\n" {
		t.Fatalf("decrypted %q", plaintext)
	}

	if got := string(gpg.run(encryptFor(t, "from the phone\n", public), "--decrypt")); got != "from the phone\n" {
		t.Fatalf("gpg decrypted %q", got)
	}
}
