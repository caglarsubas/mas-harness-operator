package verify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/caglarsubas/mas-harness-operator/internal/verify"
)

func readObject(t *testing.T, parts ...string) (map[string]any, []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	return value, data
}

func writeObject(t *testing.T, value map[string]any, parts ...string) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parts...), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

func digestOf(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func signatureOf(t *testing.T, bundle map[string]any) string {
	t.Helper()
	message, ok := bundle["messageSignature"].(map[string]any)
	if !ok {
		t.Fatal("the bundle holds no message signature")
	}
	value, ok := message["signature"].(string)
	if !ok || value == "" {
		t.Fatal("the bundle holds no signature")
	}
	return value
}

// strangerSignature signs the payload with a new key that exists only in memory.
func strangerSignature(t *testing.T, payload []byte) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(signature)
}

// Only the signature changes in each case: the bundle keeps its v0.3 form, its hint and the right payload digest,
// so the refusal can come from the real Cosign alone.
func TestRealCosignRefusesAWrongSignature(t *testing.T) {
	setSignature := func(t *testing.T, folder, name, signature string) []byte {
		t.Helper()
		bundle, _ := readObject(t, folder, name)
		if signatureOf(t, bundle) == signature {
			t.Fatal("the signature did not change")
		}
		bundle["messageSignature"].(map[string]any)["signature"] = signature
		return writeObject(t, bundle, folder, name)
	}
	vectors := []struct {
		name   string
		change func(t *testing.T, folder string) string
	}{
		{"unchanged", func(*testing.T, string) string { return "" }},
		{"approval with the release manifest's signature", func(t *testing.T, folder string) string {
			other, _ := readObject(t, folder, "release-manifest.sigstore.json")
			setSignature(t, folder, "approval.sigstore.json", signatureOf(t, other))
			return ""
		}},
		{"approval signed by a stranger", func(t *testing.T, folder string) string {
			_, payload := readObject(t, folder, "approval.json")
			setSignature(t, folder, "approval.sigstore.json", strangerSignature(t, payload))
			return ""
		}},
		{"release manifest signed by a stranger", func(t *testing.T, folder string) string {
			_, payload := readObject(t, folder, "release-manifest.json")
			bundle := setSignature(t, folder, "release-manifest.sigstore.json", strangerSignature(t, payload))
			signed, _ := readObject(t, folder, "signed-release.json")
			signed["rootSignatureBundleDigest"] = digestOf(bundle)
			delete(signed, "releaseDigest")
			body, err := json.Marshal(signed)
			if err != nil {
				t.Fatal(err)
			}
			signed["releaseDigest"] = digestOf(body)
			writeObject(t, signed, folder, "signed-release.json")
			return digestOf(body)
		}},
	}
	for index, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			folder := copyTree(t)
			request, observation := inputs(t)
			if release := vector.change(t, folder); release != "" {
				request.ReleaseDigest, observation.ReleaseDigest = release, release
			}
			target := &sink{}
			receipt, err := (verify.Verifier{MinimumTrustSequence: 2}).VerifyBeforeApply(context.Background(), folder, "2026-09-02T12:00:00Z", request, observation, target)
			if index > 0 {
				if verify.Reason(err) != "SIGNATURE_INVALID" || target.calls != 0 || receipt.State != "" {
					t.Fatalf("reason=%s calls=%d state=%q", verify.Reason(err), target.calls, receipt.State)
				}
				return
			}
			if err != nil || receipt.State != "VERIFIED" || target.calls != 1 {
				t.Fatalf("reason=%v calls=%d state=%q", err, target.calls, receipt.State)
			}
			version, err := json.Marshal(map[string]any{
				"cosignSha256": "sha256:" + verify.CosignSHA256, "minimumTrustSequence": 2,
				"schemaVersion": "harness.planeon.ai/bundle-verifier/v1alpha2",
			})
			if err != nil || receipt.VerifierDigest != digestOf(version) {
				t.Fatalf("verifierDigest=%s want=%s", receipt.VerifierDigest, digestOf(version))
			}
		})
	}
}
