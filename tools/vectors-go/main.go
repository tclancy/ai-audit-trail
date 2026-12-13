// SPDX-License-Identifier: Apache-2.0

// Command vectors-go writes the conformance vectors of SPEC §11 and, when
// asked, a log of any length for the verifier benchmark (SPEC §12.8).
//
// It is the reference for canonical bytes and is not the code under test.
// Every value it writes is fixed in this source; nothing is random or read
// from the clock, so two runs produce identical bytes.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	out := flag.String("out", "", "directory to create and fill with vectors (must not exist or be empty)")
	fixture := flag.String("fixture", "", "directory to create and fill with a benchmark fixture (must not exist or be empty)")
	records := flag.Int("records", 0, "with --fixture: how many records the fixture holds")
	seed := flag.String("seed", "", "with --fixture: the published seed file, spec/test-seed.txt")
	flag.Parse()
	if err := checkMode(*out, *fixture, *seed, *records, flag.NArg()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := run(*out, *fixture, *seed, *records); err != nil {
		fmt.Fprintln(os.Stderr, "vectors-go:", err)
		os.Exit(1)
	}
}

// run writes the fixture when one was asked for and the vectors otherwise.
// The vectors read their seeds from beside out; a fixture is told where.
func run(out, fixture, seed string, records int) error {
	if fixture != "" {
		return writeFixture(fixture, seed, records)
	}
	return generate(out, filepath.Join(filepath.Dir(filepath.Clean(out)), "test-seed.txt"))
}

// generate reads the published seeds, writes every vector under out, and
// writes the manifest to out + ".sha256". It does not overwrite: a non-empty
// out directory is an error.
func generate(out, seedPath string) error {
	keys, err := readSeeds(seedPath)
	if err != nil {
		return err
	}
	if err := requireEmptyDir(out); err != nil {
		return err
	}
	g := &generator{keys: keys}
	for _, v := range g.allVectors() {
		if err := v.write(out); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(out, "keyring.json"), concat(g.keyring(defaultWindows()), "\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "boot-config.txt"), []byte(bootConfig+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "README.md"), []byte(vectorsReadme), 0o644); err != nil {
		return err
	}
	return writeManifest(out)
}

// requireEmptyDir creates dir if missing and fails if it already holds files.
// It never deletes anything.
func requireEmptyDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s is not empty; remove it first", dir)
	}
	return nil
}
