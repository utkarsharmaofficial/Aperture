// Package credentials stores the credentials of upstream servers with envelope
// encryption and releases them only to the gateway's upstream client.
//
// Each credential has its own AES-256 data key, which a key service (AWS KMS in
// production) wraps. The server name is bound to both layers as authenticated
// data, so a row copied to another server's entry does not decrypt.
package credentials

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/utkarsharmaofficial/aperture/internal/store"
)

const cacheTTL = 5 * time.Minute

// Secret is a decrypted credential, sent as one HTTP header.
type Secret struct{ Header, Value string }

// Apply sets the credential on an upstream request.
func (s Secret) Apply(h http.Header) {
	if s.Header != "" {
		h.Set(s.Header, s.Value)
	}
}

// Token returns the sensitive part, without an authentication scheme.
func (s Secret) Token() string {
	if _, token, ok := strings.Cut(s.Value, " "); ok && strings.EqualFold(s.Header, "Authorization") {
		return token
	}
	return s.Value
}

// String keeps the value out of logs and error messages.
func (s Secret) String() string { return s.Header + ": [hidden]" }

// GoString does the same for %#v.
func (s Secret) GoString() string { return s.String() }

// KeyService creates and unwraps data keys.
type KeyService interface {
	GenerateDataKey(ctx context.Context, server string) (plain, wrapped []byte, err error)
	Unwrap(ctx context.Context, server string, wrapped []byte) ([]byte, error)
}

// Broker stores and releases credentials.
type Broker struct {
	keys  KeyService
	store store.Store

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	secret  Secret
	expires time.Time
}

// NewBroker returns a Broker.
func NewBroker(keys KeyService, s store.Store) *Broker {
	return &Broker{keys: keys, store: s, cache: map[string]cached{}}
}

// Put encrypts and stores the credential of a server.
func (b *Broker) Put(ctx context.Context, server string, s Secret) error {
	if !httpguts.ValidHeaderFieldName(s.Header) || !httpguts.ValidHeaderFieldValue(s.Value) || s.Value == "" {
		return errors.New("credential is not a valid HTTP header")
	}
	key, wrapped, err := b.keys.GenerateDataKey(ctx, server)
	if err != nil {
		return fmt.Errorf("generate data key: %w", err)
	}
	sealed, err := seal(key, []byte(s.Value), aad(server, s.Header))
	if err != nil {
		return err
	}
	if err := b.store.PutCredential(ctx, store.Credential{Server: server, Header: s.Header, WrappedKey: wrapped, Ciphertext: sealed}); err != nil {
		return err
	}
	b.forget(server)
	return nil
}

// Get returns the credential of a server. Decrypted values are cached for a few
// minutes, so a rotated credential reaches other replicas within that time.
func (b *Broker) Get(ctx context.Context, server string) (Secret, error) {
	b.mu.Lock()
	c, ok := b.cache[server]
	b.mu.Unlock()
	if ok && time.Now().Before(c.expires) {
		return c.secret, nil
	}
	row, err := b.store.Credential(ctx, server)
	if err != nil {
		return Secret{}, fmt.Errorf("credential for %s: %w", server, err)
	}
	key, err := b.keys.Unwrap(ctx, server, row.WrappedKey)
	if err != nil {
		return Secret{}, fmt.Errorf("unwrap key for %s: %w", server, err)
	}
	plain, err := open(key, row.Ciphertext, aad(server, row.Header))
	if err != nil {
		return Secret{}, fmt.Errorf("decrypt credential for %s: %w", server, err)
	}
	s := Secret{Header: row.Header, Value: string(plain)}
	b.mu.Lock()
	b.cache[server] = cached{s, time.Now().Add(cacheTTL)}
	b.mu.Unlock()
	return s, nil
}

// Delete removes the credential of a server.
func (b *Broker) Delete(ctx context.Context, server string) error {
	defer b.forget(server)
	return b.store.DeleteCredential(ctx, server)
}

func (b *Broker) forget(server string) {
	b.mu.Lock()
	delete(b.cache, server)
	b.mu.Unlock()
}

func aad(server, header string) []byte { return []byte(server + "\x00" + header) }

func seal(key, plain, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	return gcm.Seal(nonce, nonce, plain, aad), nil
}

func open(key, sealed, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("ciphertext is too short")
	}
	return gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Local wraps data keys with a master key held in memory. It is meant for
// development; use KMS in production.
type Local struct{ master []byte }

// NewLocal returns a Local key service. master must be 32 bytes long.
func NewLocal(master []byte) (*Local, error) {
	if len(master) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(master))
	}
	return &Local{master: master}, nil
}

// GenerateDataKey implements KeyService.
func (l *Local) GenerateDataKey(_ context.Context, server string) (plain, wrapped []byte, err error) {
	plain = make([]byte, 32)
	rand.Read(plain)
	wrapped, err = seal(l.master, plain, []byte(server))
	return plain, wrapped, err
}

// Unwrap implements KeyService.
func (l *Local) Unwrap(_ context.Context, server string, wrapped []byte) ([]byte, error) {
	return open(l.master, wrapped, []byte(server))
}
