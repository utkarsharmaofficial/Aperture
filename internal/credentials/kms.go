package credentials

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// KMSAPI is the part of the AWS KMS client in use.
type KMSAPI interface {
	GenerateDataKey(context.Context, *kms.GenerateDataKeyInput, ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error)
	Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// KMS wraps data keys with an AWS KMS key.
type KMS struct {
	API   KMSAPI
	KeyID string
}

// encryptionContext is checked by KMS on decrypt and recorded in CloudTrail,
// which then shows which server's credential was used.
func encryptionContext(server string) map[string]string {
	return map[string]string{"aperture:server": server}
}

// GenerateDataKey implements KeyService.
func (k *KMS) GenerateDataKey(ctx context.Context, server string) (plain, wrapped []byte, err error) {
	out, err := k.API.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{
		KeyId: aws.String(k.KeyID), KeySpec: types.DataKeySpecAes256, EncryptionContext: encryptionContext(server),
	})
	if err != nil {
		return nil, nil, err
	}
	return out.Plaintext, out.CiphertextBlob, nil
}

// Unwrap implements KeyService. Naming the key makes KMS reject ciphertext made
// with any other key.
func (k *KMS) Unwrap(ctx context.Context, server string, wrapped []byte) ([]byte, error) {
	out, err := k.API.Decrypt(ctx, &kms.DecryptInput{
		KeyId: aws.String(k.KeyID), CiphertextBlob: wrapped, EncryptionContext: encryptionContext(server),
	})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}
