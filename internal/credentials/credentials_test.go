package credentials

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/utkarsharmaofficial/aperture/internal/store"
)

// fakeKMS wraps keys with a Local service and enforces the encryption context the
// way KMS does.
type fakeKMS struct {
	t     *testing.T
	local *Local
}

func (f fakeKMS) GenerateDataKey(ctx context.Context, in *kms.GenerateDataKeyInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	plain, wrapped, err := f.local.GenerateDataKey(ctx, fmt.Sprint(*in.KeyId, in.EncryptionContext))
	return &kms.GenerateDataKeyOutput{Plaintext: plain, CiphertextBlob: wrapped}, err
}

func (f fakeKMS) Decrypt(ctx context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	if !maps.Equal(in.EncryptionContext, map[string]string{"aperture:server": in.EncryptionContext["aperture:server"]}) {
		f.t.Errorf("unexpected context %v", in.EncryptionContext)
	}
	plain, err := f.local.Unwrap(ctx, fmt.Sprint(*in.KeyId, in.EncryptionContext), in.CiphertextBlob)
	return &kms.DecryptOutput{Plaintext: plain}, err
}

func TestBroker(t *testing.T) {
	local, err := NewLocal(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, keys := range map[string]KeyService{"local": local, "kms": &KMS{API: fakeKMS{t, local}, KeyID: "key-1"}} {
		t.Run(name, func(t *testing.T) {
			ctx, db := t.Context(), store.NewMemory()
			secret := Secret{Header: "Authorization", Value: "Bearer top-secret"}
			if err := NewBroker(keys, db).Put(ctx, "crm", secret); err != nil {
				t.Fatal(err)
			}
			row, _ := db.Credential(ctx, "crm")
			if bytes.Contains(row.Ciphertext, []byte("top-secret")) {
				t.Error("stored in plain text")
			}
			got, err := NewBroker(keys, db).Get(ctx, "crm")
			if err != nil || got != secret || got.Token() != "top-secret" {
				t.Errorf("got %#v, %v", got, err)
			}

			// A row moved to another server, or with another header, must not open.
			moved := row
			moved.Server = "docs"
			_ = db.PutCredential(ctx, moved)
			if _, err := NewBroker(keys, db).Get(ctx, "docs"); err == nil {
				t.Error("a credential opened under another server's name")
			}
			renamed := row
			renamed.Header = "X-Leak"
			_ = db.PutCredential(ctx, renamed)
			if _, err := NewBroker(keys, db).Get(ctx, "crm"); err == nil {
				t.Error("a credential opened with a changed header")
			}
		})
	}
}

func TestBrokerForgetsDeletedAndReplaced(t *testing.T) {
	local, _ := NewLocal(make([]byte, 32))
	b := NewBroker(local, store.NewMemory())
	ctx := t.Context()
	for _, v := range []string{"one", "two"} {
		if err := b.Put(ctx, "crm", Secret{"X-Key", v}); err != nil {
			t.Fatal(err)
		}
		if got, _ := b.Get(ctx, "crm"); got.Value != v {
			t.Errorf("got %q, want %q", got.Value, v)
		}
	}
	_ = b.Delete(ctx, "crm")
	if _, err := b.Get(ctx, "crm"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
}

func TestSecretIsNotPrinted(t *testing.T) {
	s := Secret{"Authorization", "Bearer top-secret"}
	if out := fmt.Sprintf("%v %+v %#v %s", s, s, s, s); strings.Contains(out, "top-secret") {
		t.Error(out)
	}
}

func TestPutRejectsHeaderInjection(t *testing.T) {
	local, _ := NewLocal(make([]byte, 32))
	b := NewBroker(local, store.NewMemory())
	for _, s := range []Secret{{"X-Key", "a\r\nX-Evil: 1"}, {"X Key", "a"}, {"X-Key", ""}} {
		if b.Put(t.Context(), "crm", s) == nil {
			t.Errorf("accepted %q", s.Header)
		}
	}
}
