// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// fixtureHeartbeatEvery is the spacing of heartbeat records in a fixture:
// every 60th record after the boot record, one a minute at one second a
// record, which is the cadence the boot configuration names.
const fixtureHeartbeatEvery = 60

// fixtureChain is a log of n records for the verifier benchmark (SPEC §12.8):
// a genesis boot, then approve and reject decisions in turn with a heartbeat
// as every 60th record. It passes checks 1 to 7 and 9. It holds no rotation
// and no anchor record, and it is not a vector: nothing under spec/ is made
// from it.
func (g *generator) fixtureChain(n int) *chain {
	c := g.newChain()
	c.boot()
	for i := 1; i < n; i++ {
		if i%fixtureHeartbeatEvery == 0 {
			c.heartbeat()
		} else {
			c.decision(i%2 == 1)
		}
	}
	return c
}

// partialSuffix is added to a fixture's directory name while it is written.
const partialSuffix = ".partial"

// writeFixture writes a log of n records into dir with the keyring, the boot
// configuration line and the clock a verifier needs to check it: the log
// file, keyring.json, boot-config.txt and vector.now. It never calls fsync;
// the files are for a benchmark and are made again when lost. It does not
// overwrite: a dir that holds anything is an error, and so is n below 1.
// The files are written into dir + ".partial", which is renamed to dir once
// all four are there, so a dir that holds any of them holds all of them. A
// run that stops part way leaves the ".partial" directory, which the next
// run refuses as not empty; it does not clean up.
func writeFixture(dir, seedPath string, n int) error {
	if n < 1 {
		return errors.New("a fixture holds at least one record")
	}
	keys, err := readSeeds(seedPath)
	if err != nil {
		return err
	}
	if err := requireAbsentOrEmpty(dir); err != nil {
		return err
	}
	partial := filepath.Clean(dir) + partialSuffix
	if err := requireEmptyDir(partial); err != nil {
		return err
	}
	if err := writeFixtureFiles(partial, keys, n); err != nil {
		return err
	}
	return os.Rename(partial, dir)
}

// requireAbsentOrEmpty fails if dir holds anything. A dir that is there and
// empty is taken away, so that the rename that puts the fixture in place has
// no target in its way; os.Remove takes away an empty directory and nothing
// else. It does not create dir.
func requireAbsentOrEmpty(dir string) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s is not empty; remove it first", dir)
	}
	return os.Remove(dir)
}

// writeFixtureFiles writes the four files of a fixture of n records into
// dir, which must exist. It does not check that dir is empty.
func writeFixtureFiles(dir string, keys map[string]testKey, n int) error {
	g := &generator{keys: keys}
	c := g.fixtureChain(n)
	files := []struct {
		name string
		data []byte
	}{
		{logFileName(0), jsonl(c.lines)},
		{"keyring.json", concat(g.keyring(defaultWindows()), "\n")},
		{"boot-config.txt", []byte(bootConfig + "\n")},
		{"vector.now", []byte(c.lastTSPlus(time.Second) + "\n")},
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// checkMode returns an error unless the flags name exactly one job and
// nothing else: the vectors (--out alone) or a fixture (--fixture with
// --records above 0 and --seed). extra is the number of arguments that are
// not flags, which must be 0. It does not look at any path.
func checkMode(out, fixture, seed string, records, extra int) error {
	switch {
	case extra != 0:
	case out != "" && fixture == "" && seed == "" && records == 0:
		return nil
	case out == "" && fixture != "" && seed != "" && records > 0:
		return nil
	}
	return fmt.Errorf("usage: go run . --out <dir>  |  go run . --fixture <dir> --records <n> --seed <file>")
}
