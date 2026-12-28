package verify

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type chartMount struct {
	path     string
	readOnly bool
}

// chartFolders reads the value of TMPDIR and the container's mounts from the chart's template.
func chartFolders(t *testing.T) (string, []chartMount) {
	t.Helper()
	template := string(readFile(t, fixtureRoot(t), "..", "..", "..", "deploy", "helm", "bundle-verifier", "templates", "resources.yaml"))
	temporary, mounts := "", []chartMount{}
	lines := strings.Split(template, "\n")
	for index, line := range lines {
		line = strings.TrimSpace(line)
		if line == "- name: TMPDIR" {
			value, found := strings.CutPrefix(strings.TrimSpace(lines[index+1]), "value: ")
			if !found || temporary != "" {
				t.Fatal("the template does not hold exactly one TMPDIR value")
			}
			temporary = value
		}
		if path, found := strings.CutPrefix(line, "mountPath: "); found {
			mounts = append(mounts, chartMount{path, strings.TrimSpace(lines[index+1]) == "readOnly: true"})
		}
	}
	if temporary == "" || len(mounts) != 4 {
		t.Fatalf("TMPDIR=%q mounts=%v", temporary, mounts)
	}
	return temporary, mounts
}

func TestPrivateFolderCanBeMadeInTheChartsJob(t *testing.T) {
	chart, mounts := chartFolders(t)
	root := t.TempDir()
	for _, mount := range mounts {
		folder := filepath.Join(root, mount.path)
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if mount.readOnly {
			if err := os.Chmod(folder, 0o500); err != nil {
				t.Fatal(err)
			}
		}
	}
	names := signedNames(t)[0]
	payload, bundle, key := readFile(t, fixtureRoot(t), names[0]), readFile(t, fixtureRoot(t), names[1]), readFile(t, fixtureRoot(t), names[2])
	for _, vector := range []struct {
		name, temporary, reason string
		starts                  int
	}{
		{"the chart's value", chart, "", 1},
		{"a folder nobody makes", "/receipt/tmp", "COSIGN_TEMP_UNAVAILABLE", 0},
	} {
		t.Run(vector.name, func(t *testing.T) {
			t.Setenv("TMPDIR", filepath.Join(root, vector.temporary))
			calls := recordStart(t, nil)
			err := verifySignature(context.Background(), payload, bundle, key)
			if (err == nil) != (vector.reason == "") || (err != nil && Reason(err) != vector.reason) || *calls != vector.starts {
				t.Fatalf("TMPDIR=%s reason=%v starts=%d", vector.temporary, err, *calls)
			}
		})
	}
}
