package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"unicode/utf8"
)

const (
	maxSignatureBundleBytes  = 4096
	signatureBundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	signatureBundleDigest    = "SHA2_256"
)

// bundleShape names every member a signature bundle must have, no more and no less; nil stands for a text.
type bundleShape map[string]bundleShape

var signatureBundleShape = bundleShape{
	"mediaType":            nil,
	"verificationMaterial": {"publicKey": {"hint": nil}},
	"messageSignature":     {"messageDigest": {"algorithm": nil, "digest": nil}, "signature": nil},
}

// signatureBundleBytes reads at most one byte more than a signature bundle may have.
func signatureBundleBytes(base, relative string) ([]byte, error) {
	path, err := regularPath(base, relative)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, refuse("BUNDLE_FILE_INVALID")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSignatureBundleBytes+1))
	if err != nil {
		return nil, refuse("BUNDLE_FILE_INVALID")
	}
	if len(data) > maxSignatureBundleBytes {
		return nil, refuse("SIGNATURE_BUNDLE_FORMAT_INVALID")
	}
	return data, nil
}

// checkSignatureBundle accepts only a v0.3 key bundle over exactly this payload. It reads token by token, because
// decoding into a struct accepts duplicate members and ignores letter case.
func checkSignatureBundle(bundle, payload []byte) error {
	invalid := refuse("SIGNATURE_BUNDLE_FORMAT_INVALID")
	// json.Valid also refuses a byte order mark and anything but white space after the object.
	if len(bundle) > maxSignatureBundleBytes || !utf8.Valid(bundle) || !json.Valid(bundle) {
		return invalid
	}
	texts := map[string]string{}
	if !readShape(json.NewDecoder(bytes.NewReader(bundle)), signatureBundleShape, "", texts) {
		return invalid
	}
	digest := sha256.Sum256(payload)
	if texts["/mediaType"] != signatureBundleMediaType ||
		texts["/messageSignature/messageDigest/algorithm"] != signatureBundleDigest ||
		texts["/messageSignature/messageDigest/digest"] != base64.StdEncoding.EncodeToString(digest[:]) {
		return invalid
	}
	// Encoding again finds what the decoder forgives: line breaks and unused bits that are not zero.
	text := texts["/messageSignature/signature"]
	signature, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(signature) == 0 || base64.StdEncoding.EncodeToString(signature) != text {
		return invalid
	}
	return nil
}

// readShape reads one object with exactly the members of shape. It goes no deeper than shape does.
func readShape(decoder *json.Decoder, shape bundleShape, path string, texts map[string]string) bool {
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]struct{}{}
	for decoder.More() {
		token, err := decoder.Token()
		name, isText := token.(string)
		inner, known := shape[name]
		_, duplicate := seen[name]
		if err != nil || !isText || !known || duplicate {
			return false
		}
		seen[name] = struct{}{}
		if inner != nil {
			if !readShape(decoder, inner, path+"/"+name, texts) {
				return false
			}
			continue
		}
		token, err = decoder.Token()
		text, isText := token.(string)
		if err != nil || !isText {
			return false
		}
		texts[path+"/"+name] = text
	}
	_, err := decoder.Token()
	return err == nil && len(seen) == len(shape)
}
