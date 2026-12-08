// Package bridge is the part of Pasaporte for iOS that iOS itself cannot do:
// OpenPGP and git. There is no gpg and no git on an iPhone, so both are done
// in-process, by GopenPGP and go-git, and this package is bound to Swift with
// gomobile as Bridge.xcframework. Its API keeps to the types gomobile binds:
// strings, byte slices, errors and pointers to structs.
package bridge

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

var (
	errPublicKey    = errors.New("this is a public key; export the secret key with gpg --export-secret-keys")
	errNoRecipients = errors.New("no recipients")
)

// UnlockKey reads an exported OpenPGP secret key, armored or binary, unlocks it
// with passphrase and returns it unlocked, in binary. A key that has no
// passphrase is returned as it is. The result is what the app keeps in the
// Keychain behind biometry.
//
// UnlockKey zeroes exported and passphrase before it returns: for a key that
// has no passphrase, exported is the plain secret key. From Swift each slice
// is gomobile's own copy of the Data (a Swift Data never bridges to an
// NSMutableData, the one kind gomobile does not copy), which it frees after
// the call; zeroing it keeps the secret out of freed memory. The key it
// returns cannot be zeroed here: gomobile copies it out only after this
// function returns.
func UnlockKey(exported []byte, passphrase []byte) ([]byte, error) {
	defer clear(exported)
	defer clear(passphrase)

	key, err := crypto.NewKey(exported)
	if err != nil {
		return nil, fmt.Errorf("read the key: %w", err)
	}

	if !key.IsPrivate() {
		return nil, errPublicKey
	}

	locked, err := key.IsLocked()
	if err != nil {
		return nil, fmt.Errorf("read the key: %w", err)
	}

	if locked {
		key, err = key.Unlock(passphrase)
		if err != nil {
			return nil, fmt.Errorf("unlock the key: %w", err)
		}
	}
	defer key.ClearPrivateParams()

	serialized, err := key.Serialize()
	if err != nil {
		return nil, fmt.Errorf("write the key: %w", err)
	}

	return serialized, nil
}

// Fingerprint is the key's primary fingerprint in upper-case hex, the form
// gopass writes into .gpg-id.
func Fingerprint(key []byte) (string, error) {
	parsed, err := crypto.NewKey(key)
	if err != nil {
		return "", fmt.Errorf("read the key: %w", err)
	}

	return strings.ToUpper(parsed.GetFingerprint()), nil
}

// Decrypt decrypts one entry, binary as gopass writes it or armored, with an
// unlocked secret key from UnlockKey. It zeroes key before it returns, for
// the reason UnlockKey zeroes its arguments.
func Decrypt(key []byte, message []byte) ([]byte, error) {
	defer clear(key)
	parsed, err := crypto.NewKey(key)
	if err != nil {
		return nil, fmt.Errorf("read the key: %w", err)
	}
	defer parsed.ClearPrivateParams()

	ring, err := crypto.NewKeyRing(parsed)
	if err != nil {
		return nil, fmt.Errorf("read the key: %w", err)
	}

	handle, err := crypto.PGP().Decryption().DecryptionKeys(ring).New()
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	result, err := handle.Decrypt(message, crypto.Auto)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	return result.Bytes(), nil
}

// Recipients collects the public keys an entry is encrypted for: every key
// that the entry's .gpg-id names, read from the store's .public-keys folder.
type Recipients struct {
	ring *crypto.KeyRing
}

// EmptyRecipients starts an empty list. It is not named NewRecipients: gobind
// would make that an Objective-C `init`, whose nullability clashes with
// NSObject's in current SDKs.
func EmptyRecipients() *Recipients {
	return &Recipients{ring: nil}
}

// Add reads one public key, armored or binary, and adds it.
func (r *Recipients) Add(publicKey []byte) error {
	key, err := crypto.NewKey(publicKey)
	if err != nil {
		return fmt.Errorf("read a recipient's key: %w", err)
	}

	if key.IsPrivate() {
		key, err = key.ToPublic()
		if err != nil {
			return fmt.Errorf("read a recipient's key: %w", err)
		}
	}

	if r.ring == nil {
		r.ring, err = crypto.NewKeyRing(key)
	} else {
		err = r.ring.AddKey(key)
	}

	if err != nil {
		return fmt.Errorf("add a recipient's key: %w", err)
	}

	return nil
}

// Count is the number of keys added.
func (r *Recipients) Count() int {
	if r.ring == nil {
		return 0
	}

	return r.ring.CountEntities()
}

// Encrypt encrypts plaintext for every key added, in binary, which is what
// gopass writes to an entry's .gpg file.
func (r *Recipients) Encrypt(plaintext []byte) ([]byte, error) {
	if r.Count() == 0 {
		return nil, errNoRecipients
	}

	handle, err := crypto.PGP().Encryption().Recipients(r.ring).New()
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}

	message, err := handle.Encrypt(plaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}

	return message.Bytes(), nil
}
