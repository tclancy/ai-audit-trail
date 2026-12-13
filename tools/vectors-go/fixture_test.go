// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fixture writes a benchmark fixture of n records into a temp dir and
// returns its path.
func fixture(t *testing.T, n int) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "fixture")
	if err := writeFixture(dir, seedFile, n); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFixtureHoldsTheRecordsAskedForAndPassesEveryCheck(t *testing.T) {
	for _, n := range []int{1, 2, 61, 500} {
		dir := fixture(t, n)
		lines := readLog(t, dir)
		if len(lines) != n {
			t.Fatalf("asked for %d records, the file holds %d", n, len(lines))
		}
		if failed := firstFailingCheck(t, dir, dir, lines); failed != 0 {
			t.Errorf("fixture of %d records fails check %d", n, failed)
		}
	}
}

func TestFixtureHoldsEveryRecordTypeAVerifierSpendsTimeOn(t *testing.T) {
	counts := map[string]int{}
	for _, l := range readLog(t, fixture(t, 500)) {
		o := parse(t, l)
		counts[o["type"].(string)]++
		if o["type"] == "decision" {
			counts[o["decision"].(string)]++
		}
	}
	if counts["boot"] != 1 || counts["heartbeat"] != 8 || counts["decision"] != 491 {
		t.Fatalf("want 1 boot, 8 heartbeats and 491 decisions in 500 records, got %v", counts)
	}
	if counts["approve"] != 250 || counts["reject"] != 241 {
		t.Fatalf("want 250 approvals and 241 rejections, got %v", counts)
	}
}

// The Python verifier holds each of these files to exactly one line ending
// in one newline; the checker in this package does not, so it is held here.
func TestFixtureSideFilesAreOneLineEach(t *testing.T) {
	dir := fixture(t, 3)
	for _, name := range []string{"keyring.json", "boot-config.txt", "vector.now"} {
		data := string(mustRead(t, filepath.Join(dir, name)))
		if !strings.HasSuffix(data, "\n") || strings.Count(data, "\n") != 1 || len(data) < 2 {
			t.Errorf("%s is not one line ending in one newline: %q", name, data)
		}
	}
	if got := string(mustRead(t, filepath.Join(dir, "vector.now"))); got != "2026-10-10T00:00:03.000Z\n" {
		t.Errorf("vector.now of a 3-record fixture is %q, want one second after its last record", got)
	}
}

// A fixture is written beside its directory and renamed into place, so a
// directory that exists is whole.
func TestFixtureIsWrittenBesideItsDirAndRenamed(t *testing.T) {
	dir := fixture(t, 3)
	if _, err := os.Stat(dir + partialSuffix); !os.IsNotExist(err) {
		t.Fatalf("the .partial directory is still there after a finished run: %v", err)
	}
	blocked := filepath.Join(t.TempDir(), "fixture")
	if err := os.MkdirAll(blocked+partialSuffix, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked+partialSuffix, "left-over"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFixture(blocked, seedFile, 3); err == nil {
		t.Fatal("a fixture was written over a .partial directory another run left")
	}
	if _, err := os.Stat(blocked); !os.IsNotExist(err) {
		t.Fatalf("the fixture's directory is there after a refused run: %v", err)
	}
}

// A directory that is there and empty is one the fixture may be written to.
func TestFixtureGoesIntoADirThatIsThereAndEmpty(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fixture")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeFixture(dir, seedFile, 3); err != nil {
		t.Fatal(err)
	}
	if n := len(readLog(t, dir)); n != 3 {
		t.Fatalf("asked for 3 records, the file holds %d", n)
	}
}

// Requirement: the generator never calls fsync. Nothing observable tells a
// synced file from an unsynced one, so this reads the source.
func TestFixtureSourceNeverSyncs(t *testing.T) {
	for _, name := range []string{"fixture.go", "main.go", "vector.go"} {
		if src := string(mustRead(t, name)); strings.Contains(src, ".Sync(") || strings.Contains(src, "O_SYNC") {
			t.Errorf("%s syncs a file", name)
		}
	}
}

// The program as a user runs it: flags parsed by main, the mode checked, the
// seed and the count passed through.
func TestTheCommandWritesTheFixtureItIsAskedFor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fixture")
	out, err := exec.Command("go", "run", ".", "--fixture", dir, "--records", "7", "--seed", seedFile).CombinedOutput()
	if err != nil {
		t.Fatalf("go run failed: %v\n%s", err, out)
	}
	if n := len(readLog(t, dir)); n != 7 {
		t.Fatalf("asked for 7 records, the file holds %d", n)
	}
}

func TestTheCommandRefusesFlagsThatDoNotNameOneJob(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-seed.txt")
	cases := [][]string{
		{"--records", "7", "--seed", seedFile},
		{"--fixture", "DIR", "--records", "7"},
		{"--fixture", "DIR", "--records", "7", "--seed", missing},
		{"--fixture", "DIR", "--records", "0", "--seed", seedFile},
		{"--fixture", "DIR", "--records", "7", "--seed", seedFile, "extra"},
		{"--fixture", "DIR", "--out", "DIR", "--records", "7", "--seed", seedFile},
		{"--out", "DIR", "--seed", seedFile},
	}
	for _, args := range cases {
		dir := filepath.Join(t.TempDir(), "fixture")
		for i, a := range args {
			if a == "DIR" {
				args[i] = dir
			}
		}
		if out, err := exec.Command("go", append([]string{"run", "."}, args...)...).CombinedOutput(); err == nil {
			t.Errorf("%v succeeded:\n%s", args, out)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%v wrote %d entries", args, len(entries))
		}
	}
}

func TestFixtureIsByteIdenticalAcrossRuns(t *testing.T) {
	a, b := fixture(t, 200), fixture(t, 200)
	for _, name := range []string{logFileName(0), "keyring.json", "boot-config.txt", "vector.now"} {
		fa, fb := mustRead(t, filepath.Join(a, name)), mustRead(t, filepath.Join(b, name))
		if len(fa) == 0 || !bytes.Equal(fa, fb) {
			t.Errorf("%s differs between two runs, or is empty", name)
		}
	}
}

func TestFixtureWritesItsFourFilesAndNothingElse(t *testing.T) {
	entries, err := os.ReadDir(fixture(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	want := []string{"boot-config.txt", "keyring.json", logFileName(0), "vector.now"}
	if len(names) != len(want) {
		t.Fatalf("want %v, got %v", want, names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("want %v, got %v", want, names)
		}
	}
}

func TestFixtureRefusesANonEmptyDirAndACountBelowOne(t *testing.T) {
	dir := fixture(t, 3)
	if err := writeFixture(dir, seedFile, 3); err == nil {
		t.Error("a second fixture into a filled dir succeeded")
	}
	for _, n := range []int{0, -1} {
		if err := writeFixture(filepath.Join(t.TempDir(), "f"), seedFile, n); err == nil {
			t.Errorf("a fixture of %d records succeeded", n)
		}
	}
}

func TestExactlyOneModeIsChosen(t *testing.T) {
	cases := []struct {
		out, fix, seed string
		records, extra int
		ok             bool
	}{
		{"v", "", "", 0, 0, true},
		{"", "f", "s", 10, 0, true},
		{"", "", "", 0, 0, false},
		{"v", "f", "s", 10, 0, false},
		{"v", "", "", 10, 0, false},
		{"v", "", "s", 0, 0, false},
		{"", "f", "s", 0, 0, false},
		{"", "f", "s", -1, 0, false},
		{"", "f", "", 10, 0, false},
		{"v", "", "", 0, 1, false},
		{"", "f", "s", 10, 1, false},
	}
	for _, c := range cases {
		if err := checkMode(c.out, c.fix, c.seed, c.records, c.extra); (err == nil) != c.ok {
			t.Errorf("checkMode(%q, %q, %q, %d, %d): err=%v, want ok=%v", c.out, c.fix, c.seed, c.records, c.extra, err, c.ok)
		}
	}
}
