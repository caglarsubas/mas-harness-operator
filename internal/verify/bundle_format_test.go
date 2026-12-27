package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/caglarsubas/mas-harness-operator/internal/preflight"
)

const (
	fixtureTime   = "2026-09-02T12:00:00Z"
	releaseKeyID  = "key-55e49ef0b122cd5f"
	approvalKeyID = "key-0ef5469c2460e2a8"
)

// recordStart puts a recorder in place of the start of Cosign. Tests that use it do not run in parallel.
func recordStart(t *testing.T, answer func(call int, command *exec.Cmd) error) *int {
	t.Helper()
	calls, real := 0, startCosign
	t.Cleanup(func() { startCosign = real })
	startCosign = func(command *exec.Cmd) ([]byte, error) {
		calls++
		if answer == nil {
			return nil, nil
		}
		return nil, answer(calls, command)
	}
	return &calls
}

func readFile(t *testing.T, parts ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeFile(t *testing.T, data []byte, parts ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(parts...), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func signedCopy(t *testing.T) string {
	t.Helper()
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	folder = filepath.Join(folder, "bundle")
	if err := os.CopyFS(folder, os.DirFS(fixtureRoot(t))); err != nil {
		t.Fatal(err)
	}
	return folder
}

func verifyCopy(t *testing.T, folder string) (Receipt, error) {
	t.Helper()
	return verifyRelease(t, folder, "")
}

// verifyRelease asks for the release with this digest; an empty one stands for the fixture's own.
func verifyRelease(t *testing.T, folder, release string) (Receipt, error) {
	t.Helper()
	var request preflight.Request
	var observation preflight.Observation
	inputs := filepath.Dir(fixtureRoot(t))
	if err := json.Unmarshal(readFile(t, inputs, "request.json"), &request); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(readFile(t, inputs, "observation-supported.json"), &observation); err != nil {
		t.Fatal(err)
	}
	if release != "" {
		request.ReleaseDigest, observation.ReleaseDigest = release, release
	}
	return Verifier{MinimumTrustSequence: 2}.Verify(context.Background(), folder, fixtureTime, request, observation)
}

// signedNames lists payload, bundle and key of each signature, in the order Verify checks them.
func signedNames(t *testing.T) [][3]string {
	t.Helper()
	release, approval := "public-keys/"+releaseKeyID+".pub", "public-keys/"+approvalKeyID+".pub"
	names := [][3]string{
		{"release-manifest.json", "release-manifest.sigstore.json", release},
		{"approval.json", "approval.sigstore.json", approval},
	}
	var manifest struct {
		Components []struct {
			ArtifactDigest string `json:"artifactDigest"`
		} `json:"components"`
	}
	if err := json.Unmarshal(readFile(t, fixtureRoot(t), "release-manifest.json"), &manifest); err != nil {
		t.Fatal(err)
	}
	for _, component := range manifest.Components {
		name := "components/" + strings.TrimPrefix(component.ArtifactDigest, "sha256:")
		names = append(names, [3]string{name + ".json", name + ".sigstore.json", release})
	}
	if len(names) != 4 {
		t.Fatalf("fixture holds %d signatures, want 4", len(names))
	}
	return names
}

// startedWith returns the payload, bundle and key paths of one start, after a check of the whole closed command.
func startedWith(t *testing.T, command *exec.Cmd) [3]string {
	t.Helper()
	args := command.Args
	if len(args) != 9 {
		t.Fatalf("arguments=%q", args)
	}
	paths := [3]string{args[8], args[7], args[5]}
	want := []string{CosignPath, "verify-blob", "--offline", "--insecure-ignore-tlog", "--key", paths[2], "--bundle", paths[1], paths[0]}
	if command.Path != CosignPath || !reflect.DeepEqual(args, want) || command.Stdin != nil {
		t.Fatalf("path=%s arguments=%q stdin=%v", command.Path, args, command.Stdin)
	}
	return paths
}

func TestFixtureBundlesAreAccepted(t *testing.T) {
	calls := recordStart(t, nil)
	for _, names := range signedNames(t) {
		payload, bundle, key := readFile(t, fixtureRoot(t), names[0]), readFile(t, fixtureRoot(t), names[1]), readFile(t, fixtureRoot(t), names[2])
		if err := verifySignature(context.Background(), payload, bundle, key); err != nil {
			t.Fatalf("%s: %v", names[1], err)
		}
		spaced := append(append([]byte(" \t\r\n"), bundle...), " \t\r\n"...)
		if err := verifySignature(context.Background(), payload, spaced, key); err != nil {
			t.Fatalf("%s with white space around it: %v", names[1], err)
		}
		full := append(bytes.Clone(bundle), bytes.Repeat([]byte(" "), 4096-len(bundle))...)
		if err := verifySignature(context.Background(), payload, full, key); err != nil {
			t.Fatalf("%s with 4,096 bytes: %v", names[1], err)
		}
	}
	if *calls != 12 {
		t.Fatalf("starts=%d, want 12", *calls)
	}
}

func TestOtherBundleFormsNeverStartCosign(t *testing.T) {
	names := signedNames(t)[1]
	payload, key := readFile(t, fixtureRoot(t), names[0]), readFile(t, fixtureRoot(t), names[2])
	good := string(readFile(t, fixtureRoot(t), names[1]))
	var parsed struct {
		MessageSignature struct {
			MessageDigest struct {
				Digest string `json:"digest"`
			} `json:"messageDigest"`
			Signature string `json:"signature"`
		} `json:"messageSignature"`
	}
	if err := json.Unmarshal([]byte(good), &parsed); err != nil {
		t.Fatal(err)
	}
	digest, signature := parsed.MessageSignature.MessageDigest.Digest, parsed.MessageSignature.Signature

	swap := func(old, new string) string {
		t.Helper()
		if strings.Count(good, old) != 1 {
			t.Fatalf("%q stands %d times in the bundle, want once", old, strings.Count(good, old))
		}
		return strings.Replace(good, old, new, 1)
	}
	const mediaType = `"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"`
	const digestStart = `"messageDigest":{"algorithm":"SHA2_256",`
	signatureMember := `"signature":"` + signature + `"`
	withKey := func(publicKey string) string {
		return `{` + mediaType + `,"verificationMaterial":{"publicKey":` + publicKey + `},"messageSignature":{` + digestStart + `"digest":"` + digest + `"},` + signatureMember + `}}`
	}
	if err := checkSignatureBundle([]byte(withKey(`{"hint":""}`)), payload); err != nil {
		t.Fatalf("the form with an empty hint: %v", err)
	}
	publicKeyText, err := json.Marshal(string(key))
	if err != nil {
		t.Fatal(err)
	}
	otherSum := sha256.Sum256([]byte("another payload"))

	// The last character before one "=" carries two bits that must be zero.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	if !strings.HasSuffix(signature, "=") || strings.HasSuffix(signature, "==") {
		t.Fatal("the fixture's signature no longer ends with exactly one =")
	}
	last := len(signature) - 2
	unusedBits := signature[:last] + string(alphabet[strings.IndexByte(alphabet, signature[last])+1]) + "="
	loose, err := base64.StdEncoding.DecodeString(unusedBits)
	if err != nil || base64.StdEncoding.EncodeToString(loose) != signature {
		t.Fatal("the changed text no longer decodes to the same signature")
	}

	vectors := []struct{ name, bundle string }{
		{"old format with a public key as certificate", `{"base64Signature":"` + signature + `","cert":` + string(publicKeyText) + `,"rekorBundle":null}`},
		{"media type v0.1", swap("bundle.v0.3+json", "bundle+json;version=0.1")},
		{"media type v0.2", swap("bundle.v0.3+json", "bundle+json;version=0.2")},
		{"media type without version", swap("bundle.v0.3+json", "bundle+json")},
		{"extra member at the top", swap(mediaType, mediaType+`,"extra":"x"`)},
		{"extra member inside", swap(`"publicKey":{`, `"publicKey":{"extra":"x",`)},
		{"missing media type", swap(mediaType+`,`, ``)},
		{"missing algorithm", swap(`"algorithm":"SHA2_256",`, ``)},
		{"missing signature", swap(`,`+signatureMember, ``)},
		{"duplicate member at the top", swap(mediaType, mediaType+`,`+mediaType)},
		{"duplicate member inside", swap(signatureMember, signatureMember+`,`+signatureMember)},
		{"duplicate member on the third level", swap(digestStart, digestStart+`"algorithm":"SHA2_256",`)},
		{"certificate", swap(`"publicKey":{`, `"certificate":{"rawBytes":"AAAA"},"publicKey":{`)},
		{"certificate in place of the key", swap(`"publicKey":{"hint":`, `"certificate":{"rawBytes":`)},
		{"log entry", swap(`"verificationMaterial":{`, `"verificationMaterial":{"tlogEntries":[{"logIndex":"1"}],`)},
		{"empty log entries", swap(`"verificationMaterial":{`, `"verificationMaterial":{"tlogEntries":[],`)},
		{"attestation envelope", swap(`"messageSignature":{`, `"dsseEnvelope":{"payload":"AAAA","payloadType":"x","signatures":[]},"messageSignature":{`)},
		{"digest of another payload", swap(digest, base64.StdEncoding.EncodeToString(otherSum[:]))},
		{"empty digest", swap(digest, "")},
		{"another algorithm", swap("SHA2_256", "SHA2_512")},
		{"4,097 bytes", good + strings.Repeat(" ", 4097-len(good))},
		{"invalid UTF-8", swap(`"hint":"`, `"hint":"`+"\xff")},
		{"trailing data", good + "{}"},
		{"trailing comma", swap(signatureMember, signatureMember+`,`)},
		{"byte order mark", "\ufeff" + good},
		{"other white space", good + "\v"},
		{"line break in the signature", swap(signature, signature[:8]+`\n`+signature[8:])},
		{"unused bits set in the signature", swap(signature, unusedBits)},
		{"empty signature", swap(signature, "")},
		{"MediaType with a capital M", swap(`"mediaType"`, `"MediaType"`)},
		{"hint is a number", swap(`"hint":"`, `"hint":1,"h":"`)},
		{"hint is null", withKey(`{"hint":null}`)},
		{"missing hint", withKey(`{}`)},
		{"fourth level", swap(`"hint":"`, `"hint":{"a":"b"},"h":"`)},
		{"very deep nesting", swap(`"hint":"`, `"hint":`+strings.Repeat("[", 1500)+strings.Repeat("]", 1500)+`,"h":"`)},
		{"nothing but nesting", strings.Repeat("[", 4096)},
		{"a list", "[" + good + "]"},
		{"null", "null"},
		{"empty", ""},
	}
	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			calls := recordStart(t, nil)
			err := verifySignature(context.Background(), payload, []byte(vector.bundle), key)
			if Reason(err) != "SIGNATURE_BUNDLE_FORMAT_INVALID" || *calls != 0 {
				t.Fatalf("reason=%s starts=%d", Reason(err), *calls)
			}
		})
	}
}

// syntheticForm holds the values of the test of mas-harness-distribution for the same bundle form. They sign nothing.
type syntheticForm struct {
	payload, key                                     []byte
	signature, media, material, digest, good, legacy string
}

func synthetic() syntheticForm {
	counted := make([]byte, 91)
	for index := range counted {
		counted[index] = byte(index)
	}
	form := syntheticForm{
		payload:   []byte("{\"synthetic\":\"payload\"}\n"),
		key:       []byte("-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(counted) + "\n-----END PUBLIC KEY-----\n"),
		signature: base64.StdEncoding.EncodeToString(counted[:64]),
		media:     `"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"`,
		material:  `{"publicKey": {"hint": "synthetic-hint"}}`,
	}
	form.digest = digestText(form.payload)
	form.good = form.bundle(form.material, form.message(form.payload))
	form.legacy = `{"base64Signature": "` + form.signature + `", "cert": "` + base64.StdEncoding.EncodeToString(form.key) + `", "rekorBundle": null}`
	return form
}

func digestText(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (form syntheticForm) message(payload []byte) string {
	return `"messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": "` + digestText(payload) + `"}, "signature": "` + form.signature + `"}`
}

func (form syntheticForm) bundle(material, message string) string {
	return `{` + form.media + `, "verificationMaterial": ` + material + `, ` + message + `}`
}

func TestFormsDistributionRefusesNeverStartCosign(t *testing.T) {
	form := synthetic()
	swap := func(old, new string) string {
		t.Helper()
		if strings.Count(form.good, old) != 1 {
			t.Fatalf("%q stands %d times in the bundle, want once", old, strings.Count(form.good, old))
		}
		return strings.Replace(form.good, old, new, 1)
	}
	calls := recordStart(t, nil)
	if err := verifySignature(context.Background(), form.payload, []byte(form.good), form.key); err != nil || *calls != 1 {
		t.Fatalf("the unchanged form: %v starts=%d", err, *calls)
	}
	const mediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	message, signature := form.message(form.payload), `"signature": "`+form.signature+`"`
	envelope := `"dsseEnvelope": {"payload": "` + form.signature + `", "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "` + form.signature + `"}]}`
	for _, vector := range []struct{ name, bundle string }{
		{"old format", form.legacy},
		{"media type v0.1", swap(mediaType, "application/vnd.dev.sigstore.bundle+json;version=0.1")},
		{"media type v0.2", swap(mediaType, "application/vnd.dev.sigstore.bundle+json;version=0.2")},
		{"media type without version", swap(mediaType, "application/vnd.dev.sigstore.bundle+json")},
		{"extra member at the top", strings.TrimSuffix(form.good, "}") + `, "extra": 1}`},
		{"extra member in messageSignature", swap(signature, signature+`, "extra": 1`)},
		{"extra member in publicKey", swap(`"synthetic-hint"`, `"synthetic-hint", "extra": 1`)},
		{"missing verificationMaterial", `{` + form.media + `, ` + message + `}`},
		{"missing signature", swap(`, `+signature, ``)},
		{"missing algorithm", swap(`"algorithm": "SHA2_256", `, ``)},
		{"duplicate member", swap(`{"mediaType": `, `{"mediaType": "x", "mediaType": `)},
		{"certificate", form.bundle(`{"certificate": {"rawBytes": "`+form.signature+`"}}`, message)},
		{"log entry", swap(`{"hint": "synthetic-hint"}`, `{"hint": "synthetic-hint"}, "tlogEntries": [{"logIndex": "1"}]`)},
		{"envelope in place of messageSignature", form.bundle(form.material, envelope)},
		{"digest of another payload", swap(form.digest, digestText([]byte("another payload\n")))},
		{"over 4 KiB", swap("synthetic-hint", strings.Repeat("h", 5000))},
		{"invalid UTF-8", swap("synthetic-hint", "synthetic-\xff")},
		{"trailing data", form.good + "\nx"},
		{"very deep nesting", strings.Repeat("[", 2000) + strings.Repeat("]", 2000)},
		{"line break in the signature", swap(form.signature, form.signature[:40]+`\n`+form.signature[40:])},
		{"unused bits before two =", swap(form.signature, "AB==")},
		{"member name with another case", `{"verificationMaterial": ` + form.material + `, ` + message + `, "M` + strings.TrimPrefix(form.media, `"m`) + `}`},
		{"byte order mark", "\ufeff" + form.good},
	} {
		t.Run(vector.name, func(t *testing.T) {
			calls := recordStart(t, nil)
			err := verifySignature(context.Background(), form.payload, []byte(vector.bundle), form.key)
			if Reason(err) != "SIGNATURE_BUNDLE_FORMAT_INVALID" || *calls != 0 {
				t.Fatalf("reason=%s starts=%d", Reason(err), *calls)
			}
		})
	}
}

func object(t *testing.T, parts ...string) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(readFile(t, parts...), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func writeObject(t *testing.T, value map[string]any, parts ...string) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, data, parts...)
	return data
}

// Every digest around the old bundle is made anew, so only the bundle's form can refuse it.
func TestOldFormatIsRefusedAtEveryPlace(t *testing.T) {
	form, names := synthetic(), signedNames(t)
	legacy := []byte(form.legacy)
	for place, label := range []string{"root", "approval", "first component", "second component"} {
		t.Run(label, func(t *testing.T) {
			folder, name, release := signedCopy(t), names[place][1], ""
			writeFile(t, legacy, folder, name)
			if place >= 2 {
				manifest, renewed := object(t, folder, "release-manifest.json"), 0
				artifact := "sha256:" + strings.TrimSuffix(strings.TrimPrefix(name, "components/"), ".sigstore.json")
				for _, item := range manifest["components"].([]any) {
					if component := item.(map[string]any); component["artifactDigest"] == artifact {
						component["signatureBundleDigest"] = sha(legacy)
						renewed++
					}
				}
				if renewed != 1 {
					t.Fatalf("%d components renewed", renewed)
				}
				data := writeObject(t, manifest, folder, "release-manifest.json")
				writeFile(t, []byte(form.bundle(form.material, form.message(data))), folder, "release-manifest.sigstore.json")
			}
			if place != 1 {
				signed := object(t, folder, "signed-release.json")
				signed["rootManifestDigest"] = sha(readFile(t, folder, "release-manifest.json"))
				signed["rootSignatureBundleDigest"] = sha(readFile(t, folder, "release-manifest.sigstore.json"))
				release = selfDigest(signed, "releaseDigest")
				signed["releaseDigest"] = release
				writeObject(t, signed, folder, "signed-release.json")
			}
			calls := recordStart(t, func(call int, command *exec.Cmd) error {
				if bytes.Equal(readFile(t, startedWith(t, command)[1]), legacy) {
					t.Errorf("start %d was given the old bundle", call)
				}
				return nil
			})
			// The signatures before this place start Cosign, this one does not.
			if _, err := verifyRelease(t, folder, release); Reason(err) != "SIGNATURE_BUNDLE_FORMAT_INVALID" || *calls != place {
				t.Fatalf("reason=%s starts=%d, want %d", Reason(err), *calls, place)
			}
		})
	}
}

func TestOversizeBundleFileIsRefusedWithoutReadingItWhole(t *testing.T) {
	names := signedNames(t)
	for place, label := range []string{"root", "approval", "first component"} {
		for _, vector := range []struct {
			name string
			size int64
		}{{"4,097 bytes", 4097}, {"64 MiB", 64 << 20}} {
			t.Run(label+" "+vector.name, func(t *testing.T) {
				folder := signedCopy(t)
				name := filepath.Join(folder, names[place][1])
				if vector.size == 4097 {
					data := readFile(t, name)
					writeFile(t, append(data, bytes.Repeat([]byte(" "), 4097-len(data))...), name)
				} else if err := os.Truncate(name, vector.size); err != nil {
					t.Fatal(err)
				}
				calls := recordStart(t, nil)
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				_, err := verifyCopy(t, folder)
				runtime.ReadMemStats(&after)
				// Only the signatures before this place start Cosign.
				if Reason(err) != "SIGNATURE_BUNDLE_FORMAT_INVALID" || *calls != place {
					t.Fatalf("reason=%s starts=%d, want %d", Reason(err), *calls, place)
				}
				if used := after.TotalAlloc - before.TotalAlloc; used >= 8<<20 {
					t.Fatalf("allocated %d bytes", used)
				}
			})
		}
	}
}

func TestLinkedBundleKeepsItsCode(t *testing.T) {
	for _, link := range []struct {
		name string
		make func(old, new string) error
	}{{"link", os.Symlink}, {"second hard link", os.Link}} {
		t.Run(link.name, func(t *testing.T) {
			folder := signedCopy(t)
			name, other := filepath.Join(folder, "approval.sigstore.json"), filepath.Join(filepath.Dir(folder), "other")
			if err := os.Rename(name, other); err != nil {
				t.Fatal(err)
			}
			if err := link.make(other, name); err != nil {
				t.Fatal(err)
			}
			recordStart(t, nil)
			if _, err := verifyCopy(t, folder); Reason(err) != "BUNDLE_FILE_INVALID" {
				t.Fatalf("reason=%s", Reason(err))
			}
		})
	}
}

func TestCosignGetsTheBytesThatWereJudged(t *testing.T) {
	folder, names := signedCopy(t), signedNames(t)
	calls := recordStart(t, func(call int, command *exec.Cmd) error {
		started := startedWith(t, command)
		// All three files change on disk after they were read and before Cosign opens anything.
		for _, name := range names[call-1] {
			writeFile(t, []byte("changed after the read"), folder, name)
		}
		for index, name := range names[call-1] {
			if !bytes.Equal(readFile(t, started[index]), readFile(t, fixtureRoot(t), name)) {
				t.Errorf("start %d: Cosign was given other bytes than %s", call, name)
			}
			info, err := os.Stat(started[index])
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("start %d: mode of the copy of %s is not 0600", call, name)
			}
		}
		home, in := strings.TrimPrefix(command.Env[0], "HOME="), filepath.Dir(started[0])
		for _, private := range []string{filepath.Dir(in), in, home} {
			info, err := os.Stat(private)
			if err != nil || info.Mode().Perm() != 0o700 {
				t.Errorf("start %d: mode of the folder %s is not 0700", call, filepath.Base(private))
			}
		}
		entries, err := os.ReadDir(home)
		if err != nil || len(entries) != 0 || len(command.Env) != 2 || command.Env[1] != "PATH=/opt/planeon/bin:/usr/bin:/bin" {
			t.Errorf("start %d: environment=%q, %d entries in HOME, %v", call, command.Env, len(entries), err)
		}
		return nil
	})
	if _, err := verifyCopy(t, folder); err != nil || *calls != len(names) {
		t.Fatalf("reason=%v starts=%d", err, *calls)
	}
}

func TestPlatformAndModuleComeFromTheSignedBytes(t *testing.T) {
	folder, names := signedCopy(t), signedNames(t)
	component := names[2][0]
	calls := recordStart(t, func(call int, command *exec.Cmd) error {
		if call != 3 {
			return nil
		}
		var payload map[string]any
		if err := json.Unmarshal(readFile(t, folder, component), &payload); err != nil {
			t.Fatal(err)
		}
		payload["platform"], payload["moduleId"] = "linux/other", "other-module"
		changed, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, changed, folder, component)
		return nil
	})
	receipt, err := verifyCopy(t, folder)
	if err != nil || receipt.State != "VERIFIED" || receipt.Platform != "linux/arm64" || *calls != 4 {
		t.Fatalf("reason=%v state=%s platform=%s starts=%d", err, receipt.State, receipt.Platform, *calls)
	}
}

func TestPrivateFolderIsAlwaysRemoved(t *testing.T) {
	names := signedNames(t)[0]
	payload, bundle, key := readFile(t, fixtureRoot(t), names[0]), readFile(t, fixtureRoot(t), names[1]), readFile(t, fixtureRoot(t), names[2])
	for _, vector := range []struct {
		name, reason string
		bundle       []byte
		answer       error
		starts       int
	}{
		{"pass", "", bundle, nil, 1},
		{"refused form", "SIGNATURE_BUNDLE_FORMAT_INVALID", []byte("{}"), nil, 0},
		{"Cosign failure", "SIGNATURE_INVALID", bundle, errors.New("exit status 1"), 1},
	} {
		t.Run(vector.name, func(t *testing.T) {
			temporary := t.TempDir()
			t.Setenv("TMPDIR", temporary)
			calls := recordStart(t, func(_ int, command *exec.Cmd) error {
				for _, path := range startedWith(t, command) {
					if !strings.HasPrefix(path, temporary+string(filepath.Separator)) {
						t.Errorf("%s is outside the private folder", path)
					}
				}
				return vector.answer
			})
			err := verifySignature(context.Background(), payload, vector.bundle, key)
			if (err == nil) != (vector.reason == "") || (err != nil && Reason(err) != vector.reason) || *calls != vector.starts {
				t.Fatalf("reason=%v starts=%d", err, *calls)
			}
			if entries, err := os.ReadDir(temporary); err != nil || len(entries) != 0 {
				t.Fatalf("%d entries are left, %v", len(entries), err)
			}
		})
	}
}

// A folder that cannot be removed is a refusal after a pass, and never hides the refusal that came first.
func TestPrivateFolderThatStaysIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes the locked folder")
	}
	for _, vector := range []struct {
		name, reason string
		answer       error
	}{
		{"after a pass", "COSIGN_TEMP_UNAVAILABLE", nil},
		{"after a refusal", "SIGNATURE_INVALID", errors.New("exit status 1")},
	} {
		t.Run(vector.name, func(t *testing.T) {
			t.Setenv("TMPDIR", t.TempDir())
			calls := recordStart(t, func(_ int, command *exec.Cmd) error {
				locked := filepath.Join(strings.TrimPrefix(command.Env[0], "HOME="), "locked")
				if err := os.Mkdir(locked, 0o700); err != nil {
					t.Fatal(err)
				}
				writeFile(t, []byte("x"), locked, "x")
				if err := os.Chmod(locked, 0o500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
				return vector.answer
			})
			receipt, err := verifyCopy(t, signedCopy(t))
			if Reason(err) != vector.reason || receipt.State != "" || *calls != 1 {
				t.Fatalf("reason=%s state=%q starts=%d", Reason(err), receipt.State, *calls)
			}
		})
	}
}

func TestPrivateFileIsNeverWrittenOver(t *testing.T) {
	name := filepath.Join(t.TempDir(), "payload")
	if err := writePrivate(name, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(name, []byte("second")); err == nil || string(readFile(t, name)) != "first" {
		t.Fatalf("a second write gave %v", err)
	}
}
