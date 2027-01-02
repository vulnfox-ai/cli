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

// checkDist returns the exit code: 0 ok, 1 wrong contents, 2 could not check.
func checkDist(t *testing.T, dir, version string) int {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "release_check_dist.sh"), dir, version)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Logf("%s", out)
	}
	return cmd.ProcessState.ExitCode()
}

func TestReleaseCheckDist(t *testing.T) {
	needTools(t, "bash")
	const v = "0.6.0"

	ok := t.TempDir()
	writeDist(t, ok, v, sixArchives(v))
	if rc := checkDist(t, ok, v); rc != 0 {
		t.Fatalf("six archives with good checksums should pass, got exit %d", rc)
	}

	// Wrong contents: exit 1 (a verdict on the release).
	missing := t.TempDir()
	writeDist(t, missing, v, sixArchives(v)[:5])
	if rc := checkDist(t, missing, v); rc != 1 {
		t.Fatalf("a missing archive should exit 1, got %d", rc)
	}

	extra := t.TempDir()
	writeDist(t, extra, v, append(sixArchives(v), "vulnfox_"+v+"_linux_386.tar.gz"))
	if rc := checkDist(t, extra, v); rc != 1 {
		t.Fatalf("an extra archive should exit 1, got %d", rc)
	}

	// Any other entry, whatever its name, is wrong contents too: checksums.txt only covers the
	// six archives, so a file that is not an archive must not slip past the check.
	for _, name := range []string{"install.sh", "README.txt", "vulnfox", ".hidden"} {
		dir := t.TempDir()
		writeDist(t, dir, v, sixArchives(v))
		if err := os.WriteFile(filepath.Join(dir, name), []byte("extra"), 0o755); err != nil {
			t.Fatal(err)
		}
		if rc := checkDist(t, dir, v); rc != 1 {
			t.Fatalf("an extra file %q should exit 1, got %d", name, rc)
		}
	}
	sub := t.TempDir()
	writeDist(t, sub, v, sixArchives(v))
	if err := os.Mkdir(filepath.Join(sub, "extra"), 0o755); err != nil {
		t.Fatal(err)
	}
	if rc := checkDist(t, sub, v); rc != 1 {
		t.Fatalf("an extra folder should exit 1, got %d", rc)
	}
	// Same name and same bytes, but a link: only the regular-file check catches it.
	link := t.TempDir()
	writeDist(t, link, v, sixArchives(v))
	first := filepath.Join(link, sixArchives(v)[0])
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(ok, sixArchives(v)[0]), first); err != nil {
		t.Fatal(err)
	}
	if rc := checkDist(t, link, v); rc != 1 {
		t.Fatalf("an archive that is a link should exit 1, got %d", rc)
	}

	other := t.TempDir()
	writeDist(t, other, "0.5.0", sixArchives("0.5.0"))
	if rc := checkDist(t, other, v); rc != 1 {
		t.Fatalf("archives of another version should exit 1, got %d", rc)
	}

	tampered := t.TempDir()
	writeDist(t, tampered, v, sixArchives(v))
	if err := os.WriteFile(filepath.Join(tampered, sixArchives(v)[0]), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := checkDist(t, tampered, v); rc != 1 {
		t.Fatalf("a changed archive should exit 1, got %d", rc)
	}

	// Could not check: exit 2 (not a verdict on the release).
	if rc := checkDist(t, ok, "0.6.0;x"); rc != 2 {
		t.Fatalf("a malformed version should exit 2, got %d", rc)
	}
	if rc := checkDist(t, filepath.Join(ok, "nope"), v); rc != 2 {
		t.Fatalf("a missing folder should exit 2, got %d", rc)
	}
}
