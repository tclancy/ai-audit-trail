// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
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
		counts[parse(t, l)["type"].(string)]++
	}
	if counts["boot"] != 1 || counts["heartbeat"] != 8 || counts["decision"] != 491 {
		t.Fatalf("want 1 boot, 8 heartbeats and 491 decisions in 500 records, got %v", counts)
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
		out, fix string
		records  int
		ok       bool
	}{
		{"v", "", 0, true},
		{"", "f", 10, true},
		{"", "", 0, false},
		{"v", "f", 10, false},
		{"v", "", 10, false},
		{"", "f", 0, false},
	}
	for _, c := range cases {
		if err := checkMode(c.out, c.fix, c.records); (err == nil) != c.ok {
			t.Errorf("checkMode(%q, %q, %d): err=%v, want ok=%v", c.out, c.fix, c.records, err, c.ok)
		}
	}
}
