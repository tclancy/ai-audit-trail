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

// writeFixture writes a log of n records into dir with the keyring, the boot
// configuration line and the clock a verifier needs to check it: the log
// file, keyring.json, boot-config.txt and vector.now. It never calls fsync;
// the files are for a benchmark and are made again when lost. It does not
// overwrite: a dir that holds anything is an error, and so is n below 1.
// vector.now is written last, so a dir that holds it holds the other three.
func writeFixture(dir, seedPath string, n int) error {
	if n < 1 {
		return errors.New("a fixture holds at least one record")
	}
	keys, err := readSeeds(seedPath)
	if err != nil {
		return err
	}
	if err := requireEmptyDir(dir); err != nil {
		return err
	}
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

// checkMode returns an error unless the flags name exactly one job: the
// vectors (--out alone) or a fixture (--fixture with --records above 0).
func checkMode(out, fixture string, records int) error {
	switch {
	case out != "" && fixture == "" && records == 0:
		return nil
	case out == "" && fixture != "" && records > 0:
		return nil
	}
	return fmt.Errorf("usage: go run . --out <dir>  |  go run . --fixture <dir> --records <n> --seed <file>")
}
