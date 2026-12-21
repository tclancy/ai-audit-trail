// SPDX-License-Identifier: Apache-2.0

package main

// A minimal checker for SPEC §5 check 8, written apart from the generator's
// own helpers, and the tests that hold every anchor vector to what it claims.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sinkReceipt is one receipt file that passed the receipt rule.
type sinkReceipt struct {
	seq    int64
	head   string
	sinkTS time.Time
	line   []byte
}

// anchorDir is what a vector's anchors directory holds: the receipts that
// passed the receipt rule, whether anything in it broke that rule, and how
// many files carry each seq in their name.
type anchorDir struct {
	sound   []sinkReceipt
	invalid bool
	files   map[int64]int
}

var (
	receiptName    = regexp.MustCompile(`^([0-9]{16})(\.[1-9][0-9]*)?\.json$`)
	receiptEntry   = regexp.MustCompile(`^[A-Za-z0-9/._-]{1,128}$`)
	receiptMembers = strings.Fields("entry head log_id proof seq sig sink sink_ts v")
)

// readAnchors reads dir/anchors. ok is false when the vector has no such
// directory, and check 8 is then not run. It does not stop at the first bad
// file: every file is read so the fork rule sees all of them.
func readAnchors(t *testing.T, out, dir string) (a anchorDir, ok bool) {
	t.Helper()
	root := filepath.Join(dir, "anchors")
	logs, err := os.ReadDir(root)
	if err != nil {
		return a, false
	}
	a.files = map[int64]int{}
	keys := keyringFor(t, out, dir)
	plain := map[int64]bool{}
	for _, l := range logs {
		if l.Name() != logID || !l.IsDir() {
			a.invalid = true
			continue
		}
		files, err := os.ReadDir(filepath.Join(root, logID))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			m := receiptName.FindStringSubmatch(f.Name())
			if m == nil || f.IsDir() {
				a.invalid = true
				continue
			}
			seq, _ := strconv.ParseInt(m[1], 10, 64)
			a.files[seq]++
			plain[seq] = plain[seq] || m[2] == ""
			r, sound := readReceipt(mustRead(t, filepath.Join(root, logID, f.Name())), seq, keys)
			if !sound {
				a.invalid = true
				continue
			}
			a.sound = append(a.sound, r)
		}
	}
	for seq := range a.files {
		if !plain[seq] {
			a.invalid = true
		}
	}
	sort.Slice(a.sound, func(i, j int) bool { return a.sound[i].seq < a.sound[j].seq })
	return a, true
}

// readReceipt is the receipt rule for one file stored under seq: one
// canonical line and its newline, exactly the §3.7 members, v 1, an empty
// proof, this log's id, the seq of its file name, a sink_ts that is an
// instant, and a signature under the anchor-receipt domain by a keyring key
// of role sink whose window holds the seq. It does not compare head with
// any log.
func readReceipt(data []byte, seq int64, keys map[string]ringKey) (sinkReceipt, bool) {
	line := bytes.TrimSuffix(data, []byte("\n"))
	if len(line)+1 != len(data) || bytes.Contains(line, []byte("\n")) || !roundTrips(line) {
		return sinkReceipt{}, false
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	var o map[string]any
	if d.Decode(&o) != nil || len(o) != len(receiptMembers) {
		return sinkReceipt{}, false
	}
	for _, m := range receiptMembers {
		if _, has := o[m]; !has {
			return sinkReceipt{}, false
		}
	}
	text := func(m string) string { s, _ := o[m].(string); return s }
	sinkTS := text("sink_ts")
	if o["v"] != json.Number("1") || o["proof"] != "" || o["log_id"] != logID ||
		o["seq"] != json.Number(fmt.Sprint(seq)) || !receiptEntry.MatchString(text("entry")) ||
		!stringRules["prev"].MatchString(text("head")) || !stringRules["sig"].MatchString(text("sig")) ||
		!stringRules["ts"].MatchString(sinkTS) || !isInstant(sinkTS) {
		return sinkReceipt{}, false
	}
	k, known := keys[text("sink")]
	if !known || k.role != "sink" || seq < k.from || (k.to >= 0 && seq > k.to) ||
		!sigValid(o, k.pub, domainAnchorReceipt) {
		return sinkReceipt{}, false
	}
	at, _ := time.Parse(tsLayout, sinkTS)
	return sinkReceipt{seq: seq, head: text("head"), sinkTS: at, line: line}, true
}

// isFork is the fork rule: two files for one seq whatever they hold, or a
// sound receipt whose head is not the hash of the log's record at its seq,
// which includes a seq the log does not reach.
func isFork(a anchorDir, lines [][]byte) bool {
	for _, n := range a.files {
		if n > 1 {
			return true
		}
	}
	for _, r := range a.sound {
		if r.seq >= int64(len(lines)) || r.head != hashOf(lines[r.seq]) {
			return true
		}
	}
	return false
}

// isUnmatched is the anchor record rule: an anchor record whose oracle_ref
// is the hash of no sound receipt line, or whose cart_hash is not that
// receipt's head, or that names a receipt an earlier anchor record named.
func isUnmatched(a anchorDir, objs []map[string]any) bool {
	heads := map[string]string{}
	for _, r := range a.sound {
		heads[hashOf(r.line)] = r.head
	}
	named := map[string]bool{}
	for _, o := range objs {
		if o["type"] != "anchor" {
			continue
		}
		ref := o["oracle_ref"].(string)
		head, known := heads[ref]
		if !known || o["cart_hash"] != head || named[ref] {
			return true
		}
		named[ref] = true
	}
	return false
}

// agreed returns, in seq order, the sound receipts the log agrees with: the
// anchors of the clock and cadence rules. It does not drop a second receipt
// for one seq; that is a fork, and the two rules read the same record twice.
func agreed(a anchorDir, lines [][]byte) []sinkReceipt {
	var out []sinkReceipt
	for _, r := range a.sound {
		if r.seq < int64(len(lines)) && r.head == hashOf(lines[r.seq]) {
			out = append(out, r)
		}
	}
	return out
}

// recordTS is the ts of a record that has passed check 2.
func recordTS(o map[string]any) time.Time {
	ts, _ := time.Parse(tsLayout, o["ts"].(string))
	return ts
}

// pastSinkClock is the clock rule: an anchored record dated more than 60 s
// after its receipt's sink_ts. A sink_ts later than the record is no fault.
func pastSinkClock(anchors []sinkReceipt, objs []map[string]any) bool {
	for _, r := range anchors {
		if recordTS(objs[r.seq]).Sub(r.sinkTS) > 60*time.Second {
			return true
		}
	}
	return false
}

// hasGap is the cadence rule over the stretches the anchored seqs cut the
// log into, the first starting at the first record and the last ending at
// the last record: more than anchor_every decision records after a
// stretch's first record, or a decision record dated more than anchor_max_s
// after it. A stretch that is long and holds no such decision is no fault
// here, and a boot record starts nothing again.
func hasGap(anchored []int64, objs []map[string]any, config string) bool {
	var heartbeatS, maxS, every int
	if _, err := fmt.Sscanf(config, "heartbeat_s=%d;anchor_max_s=%d;anchor_every=%d;", &heartbeatS, &maxS, &every); err != nil {
		return true
	}
	ends := append(append([]int64{}, anchored...), int64(len(objs)-1))
	start := int64(0)
	for _, end := range ends {
		decisions := 0
		for seq := start + 1; seq <= end; seq++ {
			if objs[seq]["type"] != "decision" {
				continue
			}
			decisions++
			if decisions > every || recordTS(objs[seq]).Sub(recordTS(objs[start])) > time.Duration(maxS)*time.Second {
				return true
			}
		}
		start = end
	}
	return false
}

// seqsOf returns the seqs of receipts.
func seqsOf(receipts []sinkReceipt) []int64 {
	out := make([]int64, len(receipts))
	for i, r := range receipts {
		out[i] = r.seq
	}
	return out
}

// anchorFailures returns the name of every check 8 rule the vector breaks,
// in the order the rules run, or nil when it breaks none or has no anchors
// directory. Each rule is asked on its own, so a vector that breaks two is
// seen to break two.
func anchorFailures(t *testing.T, out, dir string, lines [][]byte, objs []map[string]any) []string {
	t.Helper()
	a, present := readAnchors(t, out, dir)
	if !present {
		return nil
	}
	anchors := agreed(a, lines)
	rules := []struct {
		name   string
		broken bool
	}{
		{receiptInvalid, a.invalid},
		{fork, isFork(a, lines)},
		{anchorUnmatched, isUnmatched(a, objs)},
		{clockBound, pastSinkClock(anchors, objs)},
		{anchorGap, hasGap(seqsOf(anchors), objs, bootConfigFor(t, out, dir))},
	}
	var names []string
	for _, r := range rules {
		if r.broken {
			names = append(names, r.name)
		}
	}
	return names
}

// load reads a vector's log as lines and parsed records.
func load(t *testing.T, dir string) ([][]byte, []map[string]any) {
	t.Helper()
	lines := readLog(t, dir)
	objs := make([]map[string]any, len(lines))
	for i, l := range lines {
		objs[i] = parse(t, l)
	}
	return lines, objs
}

// check8Negatives is every check 8 negative and the one rule it breaks.
var check8Negatives = map[string]string{
	"receipt-unsigned": receiptInvalid, "receipt-gate-signed": receiptInvalid,
	"receipt-unknown-sink": receiptInvalid, "receipt-record-domain": receiptInvalid,
	"receipt-anchor-domain": receiptInvalid, "receipt-changed-after-signing": receiptInvalid,
	"receipt-outside-window": receiptInvalid, "receipt-unsorted-keys": receiptInvalid,
	"receipt-extra-member": receiptInvalid, "receipt-missing-member": receiptInvalid,
	"receipt-v-2": receiptInvalid, "receipt-proof-not-empty": receiptInvalid,
	"receipt-sink-ts-no-instant": receiptInvalid, "receipt-no-newline": receiptInvalid,
	"receipt-cut-short": receiptInvalid, "receipt-wrong-key": receiptInvalid,
	"receipt-other-log": receiptInvalid, "receipt-version-alone": receiptInvalid,
	"receipt-bad-file-name": receiptInvalid,
	"fork-identical":        fork, "fork-same-head": fork, "fork-other-head": fork,
	"fork-head-mismatch": fork, "fork-past-the-end": fork,
	"anchor-names-no-receipt": anchorUnmatched, "anchor-cart-hash-mismatch": anchorUnmatched,
	"anchor-named-twice": anchorUnmatched,
	"clock-bound":        clockBound,
	"gap-anchor-every":   anchorGap, "gap-anchor-every-across-boot": anchorGap,
	"gap-anchor-max-s": anchorGap, "gap-before-first-anchor": anchorGap, "gap-tail": anchorGap,
}

// check8Positives is every positive vector that has an anchors directory.
var check8Positives = []string{
	"anchor", "anchor-clock-at-limit", "anchor-every-at-limit", "anchor-max-s-at-limit",
	"anchor-not-adjacent", "anchor-second-file", "anchor-sink-clock-later",
	"anchor-stretch-without-decision", "anchor-tail-at-limit", "anchor-unnamed-counts",
	"receipt-unnamed", "receipt-unnamed-then-named",
}

// TestCheck8NegativesBreakExactlyTheirOneRule holds every check 8 negative
// to three things: vector.expect carries the name in the table above, the
// vector breaks that rule of check 8 and no other, and it passes checks 1 to
// 7 and 9, so nothing but check 8 can refuse it. The table and the vectors
// on disk must be the same set.
func TestCheck8NegativesBreakExactlyTheirOneRule(t *testing.T) {
	out := generated(t)
	found := 0
	for _, dir := range vectorDirs(t, out, "negative") {
		check, name := expected(t, dir)
		if check != checkAnchors {
			if _, listed := check8Negatives[filepath.Base(dir)]; listed {
				t.Errorf("%s: listed as a check 8 vector, expects check %d", filepath.Base(dir), check)
			}
			continue
		}
		found++
		if want := check8Negatives[filepath.Base(dir)]; name != want {
			t.Errorf("%s: vector.expect names %q, want %q", filepath.Base(dir), name, want)
		}
		lines, objs := load(t, dir)
		if failed := failsBeforeAnchors(t, out, dir, lines); failed != 0 || !reasonsHold(t, objs) {
			t.Errorf("%s: fails a check other than 8 (first of 1 to 7: %d)", filepath.Base(dir), failed)
		}
		if got := anchorFailures(t, out, dir, lines, objs); !reflect.DeepEqual(got, []string{name}) {
			t.Errorf("%s: breaks %v, want only %q", filepath.Base(dir), got, name)
		}
	}
	if found != len(check8Negatives) || found != 33 {
		t.Errorf("%d check 8 negatives on disk, %d in the table, want 33", found, len(check8Negatives))
	}
}

// TestCheck8PositivesAreTheOnesWithAnAnchorsDirectory holds the list above
// to the vectors on disk, and each of them to breaking no rule of check 8.
func TestCheck8PositivesAreTheOnesWithAnAnchorsDirectory(t *testing.T) {
	out := generated(t)
	var have []string
	for _, dir := range vectorDirs(t, out, "positive") {
		lines, objs := load(t, dir)
		if _, present := readAnchors(t, out, dir); !present {
			continue
		}
		have = append(have, filepath.Base(dir))
		if got := anchorFailures(t, out, dir, lines, objs); got != nil {
			t.Errorf("%s: breaks %v", filepath.Base(dir), got)
		}
	}
	sort.Strings(have)
	if !reflect.DeepEqual(have, check8Positives) {
		t.Errorf("positive vectors with an anchors directory: %v", have)
	}
}

// onlyReceipt returns the parsed single file under a vector's anchors/test.
func onlyReceipt(t *testing.T, dir string) (string, map[string]any) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "anchors", logID, "*"))
	if len(files) != 1 {
		t.Fatalf("%s: %d files under anchors, want 1", dir, len(files))
	}
	return filepath.Base(files[0]), parse(t, bytes.TrimSuffix(mustRead(t, files[0]), []byte("\n")))
}

// TestReceiptNegativesAreSignedUnlessTheSignatureIsThePoint pins which key
// and domain each receipt negative verifies under. A receipt whose fault is
// its contents or its place is signed by sink-test-1 over those contents, so
// a verifier that refuses it for a bad signature has refused the wrong
// thing; the five signature vectors each verify under the one key and
// domain that makes them wrong, and under sink-test-1's proper one not at
// all.
func TestReceiptNegativesAreSignedUnlessTheSignatureIsThePoint(t *testing.T) {
	out := generated(t)
	keys := loadKeyring(t, filepath.Join(out, "keyring.json"))
	sink, gate := keys[kidSink].pub, keys[kidGate1].pub
	proper := func(o map[string]any) bool { return sigValid(o, sink, domainAnchorReceipt) }
	for _, name := range []string{
		"receipt-outside-window", "receipt-unsorted-keys", "receipt-extra-member",
		"receipt-missing-member", "receipt-v-2", "receipt-proof-not-empty",
		"receipt-sink-ts-no-instant", "receipt-no-newline", "receipt-wrong-key",
		"receipt-other-log", "receipt-version-alone", "receipt-bad-file-name",
		"fork-head-mismatch", "clock-bound",
	} {
		if _, o := onlyReceipt(t, filepath.Join(out, "negative", name)); !proper(o) {
			t.Errorf("%s: its receipt is not signed by sink-test-1 over its contents", name)
		}
	}
	wrong := map[string]func(o map[string]any) bool{
		"receipt-gate-signed":   func(o map[string]any) bool { return sigValid(o, gate, domainAnchorReceipt) && o["sink"] == kidGate1 },
		"receipt-unknown-sink":  func(o map[string]any) bool { o["sink"] = "sink-test-9"; return proper(o) },
		"receipt-record-domain": func(o map[string]any) bool { return sigValid(o, sink, domainRecord) },
		"receipt-anchor-domain": func(o map[string]any) bool { return sigValid(o, sink, domainAnchor) },
		"receipt-changed-after-signing": func(o map[string]any) bool {
			o["sink_ts"] = "2026-10-10T00:00:01.500Z"
			return proper(o)
		},
		"receipt-unsigned": func(o map[string]any) bool { return o["sig"] == "" },
	}
	for name, holds := range wrong {
		_, o := onlyReceipt(t, filepath.Join(out, "negative", name))
		if proper(o) && name != "receipt-unknown-sink" {
			t.Errorf("%s: verifies under sink-test-1 and the anchor-receipt domain", name)
		}
		if !holds(o) {
			t.Errorf("%s: is not signed the way its name says", name)
		}
	}
}

// TestReceiptFileVectorsDifferFromTheSoundReceiptOnlyWhereTheySay pins the
// vectors whose fault is the file and not the receipt in it: each holds the
// bytes of the sound receipt of receipt-unnamed, under another name,
// without its newline, or cut in half.
func TestReceiptFileVectorsDifferFromTheSoundReceiptOnlyWhereTheySay(t *testing.T) {
	out := generated(t)
	sound := mustRead(t, filepath.Join(out, "positive", "receipt-unnamed", "anchors", logID, seqFile(1)))
	line := bytes.TrimSuffix(sound, []byte("\n"))
	cases := map[string]struct {
		file string
		data []byte
	}{
		"receipt-wrong-key":      {seqFile(2), sound},
		"receipt-version-alone":  {versionFile(1, 1), sound},
		"receipt-bad-file-name":  {"1.json", sound},
		"receipt-no-newline":     {seqFile(1), line},
		"receipt-cut-short":      {seqFile(1), line[:len(line)/2]},
		"receipt-outside-window": {seqFile(1), sound},
	}
	for name, want := range cases {
		dir := filepath.Join(out, "negative", name, "anchors", logID)
		files, _ := filepath.Glob(filepath.Join(dir, "*"))
		if len(files) != 1 || filepath.Base(files[0]) != want.file || !bytes.Equal(mustRead(t, files[0]), want.data) {
			t.Errorf("%s: not the sound receipt as %s", name, want.file)
		}
	}
	for _, name := range []string{"fork-identical", "fork-same-head", "fork-other-head", "fork-past-the-end"} {
		first := mustRead(t, filepath.Join(out, "negative", name, "anchors", logID, seqFile(1)))
		if !bytes.Equal(first, sound) {
			t.Errorf("%s: its first version is not the sound receipt", name)
		}
	}
	twin := mustRead(t, filepath.Join(out, "negative", "fork-identical", "anchors", logID, versionFile(1, 1)))
	if !bytes.Equal(twin, sound) {
		t.Error("fork-identical: its two versions differ")
	}
}

// spanOf returns the ts of the record at seq to minus that of the record at
// seq from.
func spanOf(objs []map[string]any, from, to int) time.Duration {
	return recordTS(objs[to]).Sub(recordTS(objs[from]))
}

// TestLimitVectorsSitExactlyOnAndOneStepPastEachLimit pins the numbers the
// cadence and clock vectors are named for: 900 s and 900.001 s, 3 and 4
// decisions, 60 s and 60.001 s.
func TestLimitVectorsSitExactlyOnAndOneStepPastEachLimit(t *testing.T) {
	out := generated(t)
	last := func(kind, name string) (time.Duration, []map[string]any) {
		_, objs := load(t, filepath.Join(out, kind, name))
		if objs[1]["type"] != "decision" || objs[len(objs)-1]["type"] != "decision" {
			t.Errorf("%s: seq 1 and the last record are not both decisions", name)
		}
		return spanOf(objs, 1, len(objs)-1), objs
	}
	for name, want := range map[string]time.Duration{
		"positive/anchor-max-s-at-limit": 900 * time.Second,
		"positive/anchor-tail-at-limit":  900 * time.Second,
		"negative/gap-anchor-max-s":      900*time.Second + time.Millisecond,
		"negative/gap-tail":              900*time.Second + time.Millisecond,
	} {
		kind, base := filepath.Split(name)
		if got, _ := last(filepath.Clean(kind), base); got != want {
			t.Errorf("%s: %v between the anchored decision and the last, want %v", name, got, want)
		}
	}
	// Which records are anchored: the decision at seq 1 and the last record,
	// the decision at seq 1 alone, or the last record alone.
	for name, want := range map[string][2]bool{
		"positive/anchor-max-s-at-limit": {true, true}, "positive/anchor-tail-at-limit": {true, false},
		"negative/gap-anchor-max-s": {true, true}, "negative/gap-tail": {true, false},
		"negative/gap-before-first-anchor": {false, true},
	} {
		dir := filepath.Join(out, filepath.FromSlash(name))
		lines, _ := load(t, dir)
		a, _ := readAnchors(t, out, dir)
		var wantSeqs []int64
		if want[0] {
			wantSeqs = append(wantSeqs, 1)
		}
		if want[1] {
			wantSeqs = append(wantSeqs, int64(len(lines)-1))
		}
		if got := seqsOf(agreed(a, lines)); !reflect.DeepEqual(got, wantSeqs) {
			t.Errorf("%s: anchored seqs %v of %d records, want %v", name, got, len(lines), wantSeqs)
		}
	}
	_, objs := load(t, filepath.Join(out, "negative", "gap-before-first-anchor"))
	if got := spanOf(objs, 0, len(objs)-1); got != 900*time.Second+time.Millisecond || objs[len(objs)-1]["type"] != "decision" {
		t.Errorf("gap-before-first-anchor: %v from genesis to its decision", got)
	}
	for name, want := range map[string]int{
		"positive/anchor-every-at-limit": 3, "negative/gap-anchor-every": 4, "negative/gap-anchor-every-across-boot": 4,
	} {
		dir := filepath.Join(out, filepath.FromSlash(name))
		_, objs := load(t, dir)
		decisions, boots := 0, 0
		for _, o := range objs[2:] {
			switch o["type"] {
			case "decision":
				decisions++
			case "boot":
				boots++
			}
		}
		wantBoots := 0
		if strings.HasSuffix(name, "across-boot") {
			wantBoots = 1
		}
		if decisions != want || boots != wantBoots {
			t.Errorf("%s: %d decisions and %d boot records after the first anchor", name, decisions, boots)
		}
		if got := bootConfigFor(t, out, dir); got != everyThreeConfig {
			t.Errorf("%s: verified under %q", name, got)
		}
	}
	for name, want := range map[string]time.Duration{
		"positive/anchor-clock-at-limit": 60 * time.Second, "negative/clock-bound": 60*time.Second + time.Millisecond,
		"positive/anchor-sink-clock-later": -time.Hour,
	} {
		dir := filepath.Join(out, filepath.FromSlash(name))
		_, objs := load(t, dir)
		_, r := onlyReceipt(t, dir)
		sinkTS, _ := time.Parse(tsLayout, r["sink_ts"].(string))
		if got := recordTS(objs[1]).Sub(sinkTS); got != want {
			t.Errorf("%s: record ts is %v past sink_ts, want %v", name, got, want)
		}
	}
}

// TestCadencePositivesAreSoundOnlyForTheReasonTheyAreNamedFor takes away the
// one thing each of three positives stands on and expects a gap: the orphan
// receipt in the middle of anchor-unnamed-counts, and, for the quiet stretch,
// the rule that a stretch with no decision in it is no failure (a decision
// in place of its last heartbeat would be one).
func TestCadencePositivesAreSoundOnlyForTheReasonTheyAreNamedFor(t *testing.T) {
	out := generated(t)
	dir := filepath.Join(out, "positive", "anchor-unnamed-counts")
	lines, objs := load(t, dir)
	a, _ := readAnchors(t, out, dir)
	seqs := seqsOf(agreed(a, lines))
	if len(seqs) != 3 || hasGap(seqs, objs, bootConfig) {
		t.Fatalf("anchor-unnamed-counts: anchors %v", seqs)
	}
	if objs[seqs[1]]["type"] != "heartbeat" || !hasGap([]int64{seqs[0], seqs[2]}, objs, bootConfig) {
		t.Error("anchor-unnamed-counts: sound without its middle receipt")
	}
	for _, o := range objs {
		if o["type"] == "anchor" {
			t.Error("anchor-unnamed-counts: an anchor record names a receipt")
		}
	}
	dir = filepath.Join(out, "positive", "anchor-stretch-without-decision")
	lines, objs = load(t, dir)
	a, _ = readAnchors(t, out, dir)
	seqs = seqsOf(agreed(a, lines))
	if len(seqs) != 2 || spanOf(objs, int(seqs[0]), int(seqs[1])) != 1200*time.Second {
		t.Fatalf("anchor-stretch-without-decision: anchors %v", seqs)
	}
	boots := 0
	for _, o := range objs[seqs[0]+1 : seqs[1]+1] {
		if o["type"] == "decision" {
			t.Error("anchor-stretch-without-decision: a decision in the stretch")
		}
		if o["type"] == "boot" {
			boots++
		}
	}
	if boots != 1 {
		t.Errorf("anchor-stretch-without-decision: %d boot records in the stretch, want 1", boots)
	}
	objs[seqs[1]]["type"] = "decision"
	if !hasGap(seqs, objs, bootConfig) {
		t.Error("anchor-stretch-without-decision: a decision at its end would not be a gap")
	}
}

// TestAnchorRecordVectorsNameWhatTheySay pins the anchor records of the
// vectors that are about them: where the record sits against its head, and
// which of oracle_ref and cart_hash is off in each negative.
func TestAnchorRecordVectorsNameWhatTheySay(t *testing.T) {
	out := generated(t)
	receiptHash := func(dir string, seq int64) (string, string) {
		line := bytes.TrimSuffix(mustRead(t, filepath.Join(dir, "anchors", logID, seqFile(seq))), []byte("\n"))
		return hashOf(line), parse(t, line)["head"].(string)
	}
	dir := filepath.Join(out, "positive", "anchor-not-adjacent")
	_, objs := load(t, dir)
	ref, head := receiptHash(dir, 1)
	rec := objs[3]
	if rec["type"] != "anchor" || objs[2]["type"] != "decision" || rec["oracle_ref"] != ref ||
		rec["cart_hash"] != head || rec["cart_hash"] == rec["prev"] {
		t.Error("anchor-not-adjacent: the anchor record is not one decision after its head")
	}
	dir = filepath.Join(out, "positive", "anchor-second-file")
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	_, objs = load(t, dir)
	ref, head = receiptHash(dir, 3)
	if len(files) != 2 || filepath.Base(files[1]) != logFileName(3) || objs[4]["oracle_ref"] != ref ||
		objs[4]["cart_hash"] != head || objs[4]["kid"] != kidGate2 {
		t.Error("anchor-second-file: the anchored record is not the first of the second file")
	}
	dir = filepath.Join(out, "positive", "receipt-unnamed-then-named")
	_, objs = load(t, dir)
	first, _ := receiptHash(dir, 1)
	ref, head = receiptHash(dir, 2)
	if objs[3]["type"] != "anchor" || objs[3]["oracle_ref"] != ref || objs[3]["cart_hash"] != head || first == ref {
		t.Error("receipt-unnamed-then-named: the anchor record does not name the second receipt")
	}
	for name, want := range map[string][2]bool{
		"anchor-names-no-receipt": {false, true}, "anchor-cart-hash-mismatch": {true, false},
		"anchor-named-twice": {true, true},
	} {
		dir := filepath.Join(out, "negative", name)
		_, objs := load(t, dir)
		ref, head := receiptHash(dir, 1)
		anchors := 0
		for _, o := range objs {
			if o["type"] != "anchor" {
				continue
			}
			anchors++
			if got := [2]bool{o["oracle_ref"] == ref, o["cart_hash"] == head}; got != want {
				t.Errorf("%s: oracle_ref and cart_hash agree with the receipt: %v, want %v", name, got, want)
			}
		}
		wantAnchors := 1
		if name == "anchor-named-twice" {
			wantAnchors = 2
		}
		if anchors != wantAnchors {
			t.Errorf("%s: %d anchor records", name, anchors)
		}
	}
}

// differences returns the members of got that are not in want with the same
// value, and the members of want that got lacks (as nil), leaving sig out.
func differences(got, want map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range got {
		if k != "sig" && !reflect.DeepEqual(v, want[k]) {
			out[k] = v
		}
	}
	for k := range want {
		if _, has := got[k]; !has && k != "sig" {
			out[k] = nil
		}
	}
	return out
}

// TestEachReceiptNegativeDiffersFromTheSoundReceiptInTheNamedMemberOnly
// compares the members of every receipt whose fault is in its contents with
// those of the sound receipt of receipt-unnamed. The checker above answers
// one yes or no for a whole receipt, so it cannot see a second fault beside
// the first; this can. sig is left out here and pinned by the signature
// test. It also pins the fault itself: v is 2 and not 3, the ts is one that
// matches the pattern and names no instant, the 1 ms is 1 ms.
func TestEachReceiptNegativeDiffersFromTheSoundReceiptInTheNamedMemberOnly(t *testing.T) {
	out := generated(t)
	_, sound := onlyReceipt(t, filepath.Join(out, "positive", "receipt-unnamed"))
	if sound["entry"] != logID+"/"+seqFile(1) || len(sound) != len(receiptMembers) {
		t.Fatalf("receipt-unnamed: its receipt is %v", sound)
	}
	otherHead := hashText(otherHeadText)
	for name, want := range map[string]map[string]any{
		"receipt-unsigned": {}, "receipt-record-domain": {}, "receipt-anchor-domain": {},
		"receipt-unsorted-keys": {}, "receipt-outside-window": {}, "receipt-no-newline": {},
		"receipt-wrong-key": {}, "receipt-version-alone": {}, "receipt-bad-file-name": {},
		"receipt-gate-signed":           {"sink": kidGate1},
		"receipt-unknown-sink":          {"sink": "sink-test-9"},
		"receipt-changed-after-signing": {"sink_ts": "2026-10-10T00:00:01.501Z"},
		"receipt-extra-member":          {"note": "x"},
		"receipt-missing-member":        {"proof": nil},
		"receipt-v-2":                   {"v": json.Number("2")},
		"receipt-proof-not-empty":       {"proof": "x"},
		"receipt-sink-ts-no-instant":    {"sink_ts": "2026-02-30T00:00:01.500Z"},
		"receipt-other-log":             {"log_id": "other"},
		"fork-head-mismatch":            {"head": otherHead},
		"clock-bound":                   {"sink_ts": "2026-10-09T23:59:00.999Z"},
	} {
		_, o := onlyReceipt(t, filepath.Join(out, "negative", name))
		if got := differences(o, sound); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: differs from the sound receipt in %v, want %v", name, got, want)
		}
	}
	_, changed := onlyReceipt(t, filepath.Join(out, "negative", "receipt-changed-after-signing"))
	if changed["sig"] != sound["sig"] {
		t.Error("receipt-changed-after-signing: its sig is not the sound receipt's")
	}
	noInstant := "2026-02-30T00:00:01.500Z"
	if !stringRules["ts"].MatchString(noInstant) || isInstant(noInstant) {
		t.Error("receipt-sink-ts-no-instant: its sink_ts does not match the pattern, or names an instant")
	}
	version := func(name, file string) map[string]any {
		path := filepath.Join(out, "negative", name, "anchors", logID, file)
		return parse(t, bytes.TrimSuffix(mustRead(t, path), []byte("\n")))
	}
	for name, want := range map[string]map[string]any{
		"fork-identical":  {},
		"fork-same-head":  {"sink_ts": "2026-10-10T00:00:01.750Z"},
		"fork-other-head": {"head": otherHead},
	} {
		if got := differences(version(name, versionFile(1, 1)), sound); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: its second version differs from the first in %v, want %v", name, got, want)
		}
	}
	lines, _ := load(t, filepath.Join(out, "negative", "fork-past-the-end"))
	past := version("fork-past-the-end", seqFile(int64(len(lines))))
	want := map[string]any{
		"seq": json.Number(fmt.Sprint(len(lines))), "entry": logID + "/" + seqFile(int64(len(lines))),
		"head": otherHead, "sink_ts": "2026-10-10T00:00:03.500Z",
	}
	if got := differences(past, sound); !reflect.DeepEqual(got, want) {
		t.Errorf("fork-past-the-end: its second receipt differs from the first in %v, want %v", got, want)
	}
}

// TestCheck8VectorsStandOnTheTwoBasesOfTheAnchorVector pins the logs the
// receipt, fork, anchor record and clock vectors are built on. Each starts
// with the two lines of the committed anchor vector, a genesis boot and an
// approval. The unnamed base then has one heartbeat and no anchor record;
// the anchor vector's base then has anchor records only, or for the vector
// that is about it one decision before the anchor record.
func TestCheck8VectorsStandOnTheTwoBasesOfTheAnchorVector(t *testing.T) {
	out := generated(t)
	base, _ := load(t, filepath.Join(out, "positive", "anchor"))
	types := func(dir string) string {
		lines, objs := load(t, dir)
		if len(lines) < 2 || !bytes.Equal(lines[0], base[0]) || !bytes.Equal(lines[1], base[1]) {
			t.Errorf("%s: does not start with the anchor vector's two lines", filepath.Base(dir))
		}
		var names []string
		for _, o := range objs[2:] {
			names = append(names, o["type"].(string))
		}
		return strings.Join(names, " ")
	}
	named := map[string]string{
		"positive/anchor": "anchor", "positive/anchor-clock-at-limit": "anchor",
		"positive/anchor-sink-clock-later": "anchor", "positive/anchor-not-adjacent": "decision anchor",
		"negative/anchor-names-no-receipt": "anchor", "negative/anchor-cart-hash-mismatch": "anchor",
		"negative/anchor-named-twice": "anchor anchor",
	}
	for name, want := range named {
		if got := types(filepath.Join(out, filepath.FromSlash(name))); got != want {
			t.Errorf("%s: after its two base lines come %q, want %q", name, got, want)
		}
	}
	unnamed := []string{"positive/receipt-unnamed", "negative/clock-bound"}
	for name, failure := range check8Negatives {
		if failure == receiptInvalid || failure == fork {
			unnamed = append(unnamed, "negative/"+name)
		}
	}
	if len(unnamed) != 26 {
		t.Fatalf("%d vectors on the unnamed base, want 26", len(unnamed))
	}
	for _, name := range unnamed {
		if got := types(filepath.Join(out, filepath.FromSlash(name))); got != "heartbeat" {
			t.Errorf("%s: after its two base lines come %q, want one heartbeat", name, got)
		}
	}
}

// TestEverySoundReceiptNamesItsOwnKeyAsEntry holds entry, which no rule of
// check 8 compares with anything, to the sink key the receipt is stored at
// in every positive vector: <log_id>/<seq:016d>.json.
func TestEverySoundReceiptNamesItsOwnKeyAsEntry(t *testing.T) {
	out := generated(t)
	seen := 0
	for _, name := range check8Positives {
		files, _ := filepath.Glob(filepath.Join(out, "positive", name, "anchors", logID, "*.json"))
		for _, f := range files {
			seen++
			o := parse(t, bytes.TrimSuffix(mustRead(t, f), []byte("\n")))
			if o["entry"] != logID+"/"+filepath.Base(f) {
				t.Errorf("%s: entry %v in %s", name, o["entry"], filepath.Base(f))
			}
		}
	}
	if seen != 18 {
		t.Errorf("%d receipts in the positive vectors, want 18", seen)
	}
}
