package releasepolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func needTools(t *testing.T, tools ...string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("bash scripts")
	}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
}

// The guard refuses every unsafe case (wrong event, ref, actor, commit, checks, tags, notes).
func TestReleaseGuardScript(t *testing.T) {
	needTools(t, "bash", "jq")
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "release_guard_test.sh"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("release_guard_test.sh: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "cases passed") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

// release_verify.sh tells a bad release (1) from a check that could not run (75).
func TestReleaseVerifyScript(t *testing.T) {
	needTools(t, "bash", "jq", "sha256sum")
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "release_verify_test.sh"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("release_verify_test.sh: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "cases passed") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func writeDist(t *testing.T, dir, version string, names []string) {
	t.Helper()
	var sums strings.Builder
	for _, n := range names {
		body := []byte("archive " + n)
		if err := os.WriteFile(filepath.Join(dir, n), body, 0o644); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(body)
		sums.WriteString(hex.EncodeToString(h[:]) + "  " + n + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sixArchives(version string) []string {
	var names []string
	for _, p := range []string{"linux_amd64.tar.gz", "linux_arm64.tar.gz", "darwin_amd64.tar.gz",
		"darwin_arm64.tar.gz", "windows_amd64.zip", "windows_arm64.zip"} {
		names = append(names, "vulnfox_"+version+"_"+p)
	}
	return names
}

func checkDist(t *testing.T, dir, version string) error {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "release_check_dist.sh"), dir, version)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Logf("%s", out)
	}
	return err
}

func TestReleaseCheckDist(t *testing.T) {
	needTools(t, "bash")
	const v = "0.6.0"

	ok := t.TempDir()
	writeDist(t, ok, v, sixArchives(v))
	if err := checkDist(t, ok, v); err != nil {
		t.Fatalf("six archives with good checksums should pass: %v", err)
	}

	missing := t.TempDir()
	writeDist(t, missing, v, sixArchives(v)[:5])
	if checkDist(t, missing, v) == nil {
		t.Fatal("a missing archive should fail")
	}

	extra := t.TempDir()
	writeDist(t, extra, v, append(sixArchives(v), "vulnfox_"+v+"_linux_386.tar.gz"))
	if checkDist(t, extra, v) == nil {
		t.Fatal("an extra archive should fail")
	}

	other := t.TempDir()
	writeDist(t, other, "0.5.0", sixArchives("0.5.0"))
	if checkDist(t, other, v) == nil {
		t.Fatal("archives of another version should fail")
	}

	tampered := t.TempDir()
	writeDist(t, tampered, v, sixArchives(v))
	if err := os.WriteFile(filepath.Join(tampered, sixArchives(v)[0]), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if checkDist(t, tampered, v) == nil {
		t.Fatal("a changed archive should fail its checksum")
	}

	if checkDist(t, ok, "0.6.0;x") == nil {
		t.Fatal("a malformed version should fail")
	}
}
