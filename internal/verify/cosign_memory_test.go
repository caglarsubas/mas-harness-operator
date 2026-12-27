package verify

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Cosign is about 93 MiB here; the verifier must hash it without holding it in memory.
func TestCosignIsHashedInSmallBlocks(t *testing.T) {
	names := signedNames(t)[0]
	payload, bundle, key := readFile(t, fixtureRoot(t), names[0]), readFile(t, fixtureRoot(t), names[1]), readFile(t, fixtureRoot(t), names[2])
	calls := recordStart(t, nil)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := verifySignature(context.Background(), payload, bundle, key)
	runtime.ReadMemStats(&after)
	if err != nil || *calls != 1 {
		t.Fatalf("reason=%v starts=%d", err, *calls)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used >= 8<<20 {
		t.Fatalf("one signature check allocated %d bytes, the limit is %d", used, 8<<20)
	}
}

func TestAnotherCosignIsRefused(t *testing.T) {
	folder := t.TempDir()
	program := filepath.Join(folder, "program")
	writeFile(t, []byte("a small program"), program)
	right := strings.TrimPrefix(sha([]byte("a small program")), "sha256:")
	wrong := strings.TrimPrefix(sha([]byte("another program")), "sha256:")
	if err := checkCosign(program, right); err != nil {
		t.Fatalf("the right digest: %v", err)
	}
	if err := checkCosign(program, wrong); Reason(err) != "COSIGN_BINARY_INVALID" {
		t.Fatalf("another digest: %v", err)
	}
	if err := checkCosign(filepath.Join(folder, "missing"), right); Reason(err) != "COSIGN_BINARY_INVALID" {
		t.Fatalf("a missing program: %v", err)
	}

	names := signedNames(t)[0]
	payload, bundle, key := readFile(t, fixtureRoot(t), names[0]), readFile(t, fixtureRoot(t), names[1]), readFile(t, fixtureRoot(t), names[2])
	calls := recordStart(t, nil)
	if err := verifySignatureWith(context.Background(), wrong, payload, bundle, key); Reason(err) != "COSIGN_BINARY_INVALID" || *calls != 0 {
		t.Fatalf("reason=%v starts=%d", err, *calls)
	}
	// The bundle's form is judged before the program is read.
	if err := verifySignatureWith(context.Background(), wrong, payload, []byte("{}"), key); Reason(err) != "SIGNATURE_BUNDLE_FORMAT_INVALID" || *calls != 0 {
		t.Fatalf("reason=%v starts=%d", err, *calls)
	}
}
