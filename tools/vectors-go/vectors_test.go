// SPDX-License-Identifier: Apache-2.0

package main

// These tests read only the files the generator wrote, through a separate
// minimal checker, so a generator bug that produces self-consistent but
// wrong bytes in memory still has to survive a round trip through disk.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gowebpki/jcs"
)

const seedFile = "../../spec/test-seed.txt"

// generated writes a fresh vector set into a temp dir and returns its path.
func generated(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "vectors")
	if err := generate(out, seedFile); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestGenerateIsByteIdenticalAcrossRuns(t *testing.T) {
	a, b := generated(t), generated(t)
	ma, _ := os.ReadFile(a + ".sha256")
	mb, _ := os.ReadFile(b + ".sha256")
	if len(ma) == 0 || !bytes.Equal(ma, mb) {
		t.Fatal("two runs produced different manifests")
	}
}

func TestGenerateRefusesNonEmptyOut(t *testing.T) {
	out := generated(t)
	if err := generate(out, seedFile); err == nil {
		t.Fatal("second generate into an already-filled dir succeeded")
	}
}

func TestPositiveVectorsPassEveryCheck(t *testing.T) {
	out := generated(t)
	dirs := vectorDirs(t, out, "positive")
	if len(dirs) != 28 {
		t.Fatalf("want 28 positive vectors, got %d", len(dirs))
	}
	for _, dir := range dirs {
		lines := readLog(t, dir)
		if failed := firstFailingCheck(t, out, dir, lines); failed != 0 {
			t.Errorf("%s: fails check %d", filepath.Base(dir), failed)
		}
		var want strings.Builder
		for _, l := range lines {
			want.WriteString(hashOf(l) + "\n")
		}
		got, _ := os.ReadFile(filepath.Join(dir, "vector.hash"))
		if string(got) != want.String() {
			t.Errorf("%s: vector.hash does not match its lines", filepath.Base(dir))
		}
	}
}

func TestNegativeVectorsFailAtTheirExpectedCheck(t *testing.T) {
	out := generated(t)
	dirs := vectorDirs(t, out, "negative")
	if len(dirs) != 78 {
		t.Fatalf("want 78 negative vectors, got %d", len(dirs))
	}
	for _, dir := range dirs {
		want, _ := expected(t, dir)
		if got := firstFailingCheck(t, out, dir, readLog(t, dir)); got != want {
			t.Errorf("%s: first failing check is %d, vector.expect says %d", filepath.Base(dir), got, want)
		}
	}
}

// TestDecisionRuleVectorsBreakOneRuleEach pins what each SPEC §3.4 decision
// vector carries, so none can drift into breaking two rules or into a reason
// that check 9 would refuse as well. unknown-reason is the reverse case: a
// rejection that breaks no check-2 rule and carries a code in no section.
func TestDecisionRuleVectorsBreakOneRuleEach(t *testing.T) {
	out := generated(t)
	reasons := reasonsV1(t)
	cases := []struct {
		name, decision, oracle, reason string
		listed                         bool
	}{
		{"approve-oracle-mismatch", "approve", "mismatch", "R_ORACLE_MATCH", true},
		{"approve-wrong-reason", "approve", "match", "R_POLICY_DENY", true},
		{"decision-reserved-reason", "reject", "mismatch", "R_HEARTBEAT", true},
		{"unknown-reason", "reject", "mismatch", "R_NOT_A_REASON", false},
	}
	for _, c := range cases {
		lines := readLog(t, filepath.Join(out, "negative", c.name))
		if len(lines) != 2 {
			t.Fatalf("%s: %d lines, want genesis and one decision", c.name, len(lines))
		}
		o := parse(t, lines[1])
		if o["type"] != "decision" || o["decision"] != c.decision || o["oracle"] != c.oracle || o["reason"] != c.reason {
			t.Errorf("%s: got %v/%v/%v/%v", c.name, o["type"], o["decision"], o["oracle"], o["reason"])
		}
		if reasons[c.reason] != c.listed {
			t.Errorf("%s: reason %s listed in reasons.txt = %v, want %v", c.name, c.reason, reasons[c.reason], c.listed)
		}
	}
}

// TestUnknownReasonVersionVectorBreaksOnlyTheVersion pins what the
// unknown-reason-version vector carries: a rejection whose code is listed in
// section 1, naming version 2, which spec/reasons.txt has no section for. If
// the file ever gains a section 2 this fails, and the vector needs a new
// version to name (issue #63).
func TestUnknownReasonVersionVectorBreaksOnlyTheVersion(t *testing.T) {
	lines := readLog(t, filepath.Join(generated(t), "negative", "unknown-reason-version"))
	if len(lines) != 2 {
		t.Fatalf("%d lines, want genesis and one decision", len(lines))
	}
	o := parse(t, lines[1])
	if o["type"] != "decision" || o["decision"] != "reject" || o["reason"] != "R_ORACLE_MISMATCH" {
		t.Errorf("got %v/%v/%v", o["type"], o["decision"], o["reason"])
	}
	if got := o["reason_v"].(json.Number).String(); got != "2" {
		t.Errorf("reason_v is %s, want 2", got)
	}
	sections := reasonSections(t)
	if !sections["1"]["R_ORACLE_MISMATCH"] {
		t.Error("R_ORACLE_MISMATCH is not listed in section 1")
	}
	if sections["2"] != nil {
		t.Error("spec/reasons.txt has a section 2, so the vector no longer names a missing version")
	}
}

// TestDecisionRulesHoldOverEveryReasonAndOracle runs the checker's SPEC §3.4
// rule over every code in reasons.txt and every oracle value: an approval
// holds only as match with R_ORACLE_MATCH, a rejection holds unless its
// reason is one of the five type-reserved codes, and no other type is judged.
func TestDecisionRulesHoldOverEveryReasonAndOracle(t *testing.T) {
	reserved := []string{"R_BOOT", "R_BOOT_TRUNCATED", "R_HEARTBEAT", "R_ANCHOR", "R_KEY_ROTATION"}
	if len(typeReservedReasons) != len(reserved) {
		t.Fatalf("typeReservedReasons has %d codes, want %d", len(typeReservedReasons), len(reserved))
	}
	isReserved := map[string]bool{}
	for _, r := range reserved {
		isReserved[r] = true
	}
	reasons := reasonsV1(t)
	if len(reasons) != 14 {
		t.Fatalf("reasons.txt [v=1] has %d codes, want 14", len(reasons))
	}
	reasons["R_NOT_A_REASON"] = true
	for reason := range reasons {
		for _, oracle := range []string{"match", "mismatch", "unavailable", "timeout", "not_consulted"} {
			approve := map[string]any{"type": "decision", "decision": "approve", "oracle": oracle, "reason": reason}
			if got, want := decisionRulesHold(approve), oracle == "match" && reason == "R_ORACLE_MATCH"; got != want {
				t.Errorf("approve %s %s: holds = %v, want %v", oracle, reason, got, want)
			}
			reject := map[string]any{"type": "decision", "decision": "reject", "oracle": oracle, "reason": reason}
			if got, want := decisionRulesHold(reject), !isReserved[reason]; got != want {
				t.Errorf("reject %s %s: holds = %v, want %v", oracle, reason, got, want)
			}
			if !decisionRulesHold(map[string]any{"type": "heartbeat", "decision": "approve", "oracle": oracle, "reason": reason}) {
				t.Errorf("heartbeat %s %s: judged by the decision rule", oracle, reason)
			}
		}
	}
}

// TestParseReasonsIsStrict pins SPEC §3.5 for this tool's own reader: the
// committed file parses, each malformed file is refused, and one bad line
// among valid lines refuses the whole file. The Python reader has its own
// tables of the same kind; neither imports the other.
func TestParseReasonsIsStrict(t *testing.T) {
	good, err := parseReasons([]byte("# c\n[v=1]\nR_BOOT\nR_PARSE\n[v=2]\nR_BOOT\n"))
	if err != nil || !good["1"]["R_PARSE"] || good["2"]["R_PARSE"] || !good["2"]["R_BOOT"] {
		t.Fatalf("well-formed file: %v %v", good, err)
	}
	bad := map[string]string{
		"empty":               "",
		"no-final-newline":    "[v=1]\nR_BOOT",
		"non-ascii":           "[v=1]\nR_BOOT\n# caf\u00e9\n",
		"blank-line":          "[v=1]\n\nR_BOOT\n",
		"trailing-blank-line": "[v=1]\nR_BOOT\n\n",
		"crlf":                "[v=1]\r\nR_BOOT\r\n",
		"leading-space":       "[v=1]\n R_BOOT\n",
		"trailing-space":      "[v=1]\nR_BOOT \n",
		"indented-comment":    "[v=1]\nR_BOOT\n # note\n",
		"lowercase-code":      "[v=1]\nr_boot\n",
		"code-too-long":       "[v=1]\nR_" + strings.Repeat("A", 41) + "\n",
		"code-before-header":  "R_BOOT\n[v=1]\nR_PARSE\n",
		"no-section":          "# nothing here\n",
		"empty-section":       "[v=1]\nR_BOOT\n[v=2]\n",
		"repeated-section":    "[v=1]\nR_BOOT\n[v=1]\nR_PARSE\n",
		"repeated-code":       "[v=1]\nR_BOOT\nR_BOOT\n",
		"header-leading-zero": "[v=01]\nR_BOOT\n",
		"header-negative":     "[v=-1]\nR_BOOT\n",
		"header-spaces":       "[v = 1]\nR_BOOT\n",
		"header-2-pow-53":     "[v=9007199254740992]\nR_BOOT\n",
		"header-17-digits":    "[v=10000000000000000]\nR_BOOT\n",
	}
	for name, data := range bad {
		if got, err := parseReasons([]byte(data)); err == nil {
			t.Errorf("%s: accepted as %v", name, got)
		}
	}
	among := func(line string) []byte {
		return []byte("[v=1]\nR_BOOT\n" + line + "\nR_ANCHOR\n[v=2]\nR_BOOT\n")
	}
	for _, line := range []string{"# a comment", "#", "R_PARSE", "[v=3]"} {
		if _, err := parseReasons(among(line)); err != nil {
			t.Errorf("valid line %q among valid lines: %v", line, err)
		}
	}
	badLines := []string{
		"", " R_PARSE", "R_PARSE ", "R_PARSE\r", "r_parse", "R_" + strings.Repeat("A", 41), "R_BOOT",
		" # note", "\t# note", "# note\r", "# a\tb", "# a\x00b", "# a\x0cb", "# a\x7fb", "# caf\xc3\xa9",
		"[v=03]", "[v=-3]", "[v=+3]", "[v = 3]", "[v=3]x", "[v=3] ", "[v=3]\r", "[v=1]",
		"[v=9007199254740992]", "[v=10000000000000000]",
	}
	for _, line := range badLines {
		if got, err := parseReasons(among(line)); err == nil {
			t.Errorf("bad line %q among valid lines: accepted as %v", line, got)
		}
	}
	if _, err := parseReasons([]byte("[v=9007199254740991]\nR_BOOT\n")); err != nil {
		t.Errorf("largest version below 2^53: %v", err)
	}
}

func TestLineTooLongIsExactlyOneByteOverTheSpecMaximum(t *testing.T) {
	out := generated(t)
	line := bytes.TrimSuffix(mustRead(t, filepath.Join(out, "negative", "line-too-long", logFileName(0))), []byte("\n"))
	if len(line) != 1399 { // SPEC §3.2 states 1398; the literal here pins the constant, as the Python does
		t.Fatalf("line-too-long is %d bytes, want 1399", len(line))
	}
	if nestingDepth(line) != 1 {
		t.Fatalf("line-too-long nests %d deep, want 1", nestingDepth(line))
	}
}

func TestNestingDepthCountsContainersOutsideStrings(t *testing.T) {
	cases := []struct {
		line  string
		depth int
	}{
		{`{}`, 1},
		{`{"a":[1]}`, 2},
		{`{"a":[[[[1]]]]}`, 5},
		{`{"a":[[[[[1]]]]]}`, 6},
		{`{"a":"{{{{{{{{"}`, 1},
		{`{"a":"[\"[[[[[[["}`, 1},
		{`{"a":"\\","b":[[[[[[1]]]]]]}`, 7},
		{`{"a":"\u0022[[[["}`, 1},
		{``, 0},
	}
	for _, c := range cases {
		if got := nestingDepth([]byte(c.line)); got != c.depth {
			t.Errorf("%s: depth %d, want %d", c.line, got, c.depth)
		}
	}
}

// A JCS-canonical float such as 0.5 survives jcs.Transform unchanged, so the
// number-token scan is the only thing that makes it check 1 as SPEC §5 says.
func TestRoundTripsRefusesEveryNumberThatIsNotAnIntegerLiteral(t *testing.T) {
	cases := []struct {
		line string
		ok   bool
	}{
		{`{"mono":0}`, true},
		{`{"mono":9007199254740991}`, true},
		{`{"mono":0.5}`, false},
		{`{"mono":1.0}`, false},
		{`{"mono":1e3}`, false},
		{`{"mono":1E3}`, false},
		{`{"mono":1e+21}`, false}, // jcs prints these two verbatim: only the scan refuses them
		{`{"mono":1e-7}`, false},
		{`{"mono":-0}`, false},
		{`{"a":[0.5]}`, false},
		{`{"a":{"b":2.5}}`, false},
		{`{"a":"0.5"}`, true},
		{`{"a":"1e3"}`, true},
		{`{"a":"\"0.5"}`, true},
		{`{"a":"\\","b":0.5}`, false},
		{`{"a":-5}`, true}, // an integer out of range is check 2, as in the Python
		{`{"a":true}`, true},
		{`{"a":false}`, true},
		{`{"a":null}`, true},
		{`{"a":[true,0.5]}`, false},
	}
	for _, c := range cases {
		if got := roundTrips([]byte(c.line)); got != c.ok {
			t.Errorf("%s: roundTrips %v, want %v", c.line, got, c.ok)
		}
	}
}

// TestHeartbeatVectorsBreakOneRuleEach pins what each check 7 vector is: the
// gap and the age are one millisecond over the limit in the negatives and
// exactly the limit in the positives, and the mismatch vector's boot record
// carries the hash of a configuration that is not the one in boot-config.txt.
func TestHeartbeatVectorsBreakOneRuleEach(t *testing.T) {
	out := generated(t)
	instant := func(s string) time.Time {
		at, err := time.Parse(tsLayout, s)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	lastGap := func(kind, name string) (time.Duration, time.Duration, string) {
		dir := filepath.Join(out, kind, name)
		lines := readLog(t, dir)
		last := parse(t, lines[len(lines)-1])
		at := instant(last["ts"].(string))
		gap := at.Sub(instant(parse(t, lines[len(lines)-2])["ts"].(string)))
		return gap, vectorNow(t, dir).Sub(at), last["type"].(string)
	}
	for _, c := range []struct {
		kind, name string
		gap, age   time.Duration
		last       string
	}{
		{"negative", "heartbeat-gap", heartbeatLimit + time.Millisecond, 0, "decision"},
		{"positive", "gap-at-limit", heartbeatLimit, 0, "heartbeat"},
		{"negative", "stale", time.Second, heartbeatLimit + time.Millisecond, "decision"},
		{"positive", "fresh-at-limit", time.Second, heartbeatLimit, "decision"},
		{"positive", "downtime", time.Second, 0, "decision"},
	} {
		gap, age, last := lastGap(c.kind, c.name)
		if gap != c.gap || age != c.age || last != c.last {
			t.Errorf("%s: gap %v age %v last %s", c.name, gap, age, last)
		}
	}
	down := readLog(t, filepath.Join(out, "positive", "downtime"))
	before, boot := parse(t, down[1]), parse(t, down[2])
	if boot["type"] != "boot" || instant(boot["ts"].(string)).Sub(instant(before["ts"].(string))) != time.Hour+time.Second {
		t.Error("downtime: the gap before the second boot record is not an hour and a second")
	}
	mismatch := parse(t, readLog(t, filepath.Join(out, "negative", "boot-config-mismatch"))[0])
	config := bootConfigLine(t, out)
	if config != bootConfig || mismatch["oracle_ref"] != hashText(otherBootConfig) || otherBootConfig == bootConfig {
		t.Error("boot-config-mismatch: the boot record does not hash the other configuration")
	}
}

// TestTSVectorsMatchThePatternAndNameNoInstant pins that each ts negative
// passes the §3.1 pattern, so only the instant rule can refuse it, and that
// the leap-day positive is a day the same rule accepts.
func TestTSVectorsMatchThePatternAndNameNoInstant(t *testing.T) {
	out := generated(t)
	names, _ := filepath.Glob(filepath.Join(out, "negative", "ts-*"))
	bad := 0
	for _, dir := range names {
		if filepath.Base(dir) == "ts-decreases" {
			continue
		}
		bad++
		ts := parse(t, readLog(t, dir)[0])["ts"].(string)
		if !stringRules["ts"].MatchString(ts) || isInstant(ts) {
			t.Errorf("%s: %s is not a pattern match that names no instant", filepath.Base(dir), ts)
		}
	}
	if bad != 6 {
		t.Fatalf("want 6 ts vectors, got %d", bad)
	}
	leap := parse(t, readLog(t, filepath.Join(out, "positive", "leap-day"))[0])["ts"].(string)
	if leap != "2028-02-29T00:00:00.000Z" || !isInstant(leap) {
		t.Errorf("leap-day: %s", leap)
	}
}

// TestNoTwoNegativeVectorsHoldTheSameInput compares everything a verifier is
// given for a vector: its log files, its anchor directory, and its own
// keyring and boot configuration when it has them. Check 8 negatives share a
// log and differ only under anchors/ or in the keyring, so the log bytes
// alone do not tell them apart. vector.expect and vector.now are left out.
func TestNoTwoNegativeVectorsHoldTheSameInput(t *testing.T) {
	out := generated(t)
	seen := map[string]string{}
	for _, dir := range vectorDirs(t, out, "negative") {
		key := inputBytes(t, dir)
		if other, dup := seen[key]; dup {
			t.Errorf("%s and %s hold the same input", filepath.Base(other), filepath.Base(dir))
		}
		seen[key] = dir
	}
}

// inputBytes is every file of a vector but vector.expect and vector.now, as
// path and bytes in path order.
func inputBytes(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "vector.expect" || d.Name() == "vector.now" {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		b.WriteString(rel + "\x00" + string(mustRead(t, path)) + "\x00")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestAnchorFilesVerifyUnderTheirOwnDomainsOnly(t *testing.T) {
	out := generated(t)
	dir := filepath.Join(out, "positive", "anchor")
	keys := loadKeyring(t, filepath.Join(out, "keyring.json"))
	cases := []struct {
		file, kid string
		domain    []byte
	}{
		{"submission.json", kidGate1, domainAnchor},
		{"anchors/test/0000000000000001.json", kidSink, domainAnchorReceipt},
	}
	for _, c := range cases {
		line := bytes.TrimSuffix(mustRead(t, filepath.Join(dir, c.file)), []byte("\n"))
		obj := parse(t, line)
		if !sigValid(obj, keys[c.kid].pub, c.domain) {
			t.Errorf("%s does not verify under its domain", c.file)
		}
		if sigValid(obj, keys[c.kid].pub, domainRecord) {
			t.Errorf("%s verifies under the record domain", c.file)
		}
	}
	logLines := readLog(t, dir)
	receipt := bytes.TrimSuffix(mustRead(t, filepath.Join(dir, cases[1].file)), []byte("\n"))
	if parse(t, logLines[2])["oracle_ref"] != hashOf(receipt) {
		t.Error("anchor record oracle_ref is not the hash of the sink receipt")
	}
}

// expected reads a negative vector's vector.expect: the check number and,
// for a check 8 vector only, the name it fails under. Any other form fails
// the test, as does a name on another check or a check 8 vector with none.
func expected(t *testing.T, dir string) (int, string) {
	t.Helper()
	raw := string(mustRead(t, filepath.Join(dir, "vector.expect")))
	m := regexp.MustCompile(`^check=([1-9][0-9]?)(?: name=([a-z_]+))? exit=2\n$`).FindStringSubmatch(raw)
	if m == nil {
		t.Fatalf("%s: bad vector.expect %q", dir, raw)
	}
	check, _ := strconv.Atoi(m[1])
	if (check == checkAnchors) != (m[2] != "") {
		t.Fatalf("%s: a name goes with check 8 and with no other: %q", dir, raw)
	}
	return check, m[2]
}

// firstFailingCheck returns the first of SPEC §5 checks 1, 2 (field set,
// integer range and the §3.4 decision rules only), 3, 4, 5, 6, 7, 8, 9 that
// the log fails, or 0 if none. Check 8 is run only for a vector that has an
// anchors directory.
func firstFailingCheck(t *testing.T, out, dir string, lines [][]byte) int {
	t.Helper()
	if failed := failsBeforeAnchors(t, out, dir, lines); failed != 0 {
		return failed
	}
	objs := make([]map[string]any, len(lines))
	for i, l := range lines {
		objs[i] = parse(t, l)
	}
	if len(anchorFailures(t, out, dir, lines, objs)) > 0 {
		return checkAnchors
	}
	if !reasonsHold(t, objs) {
		return checkReason
	}
	return 0
}

// failsBeforeAnchors returns the first of checks 1 to 7 that the log fails,
// or 0 if none.
func failsBeforeAnchors(t *testing.T, out, dir string, lines [][]byte) int {
	t.Helper()
	objs := make([]map[string]any, len(lines))
	for i, l := range lines {
		if !roundTrips(l) {
			return 1
		}
		objs[i] = parse(t, l)
	}
	for _, o := range objs {
		if !fieldsValid(o) || !decisionRulesHold(o) {
			return 2
		}
	}
	for i, o := range objs {
		if o["seq"] != json.Number(fmt.Sprint(i)) {
			return 3
		}
	}
	for i, o := range objs {
		want := zeroHash
		if i > 0 {
			want = hashOf(lines[i-1])
		}
		if o["prev"] != want {
			return 4
		}
	}
	keys := keyringFor(t, out, dir)
	for i, o := range objs {
		k, ok := keys[o["kid"].(string)]
		if !ok || int64(i) < k.from || (k.to >= 0 && int64(i) > k.to) || !sigValid(o, k.pub, domainRecord) {
			return 5
		}
	}
	for i := 1; i < len(objs); i++ {
		if !clocksHold(objs[i-1], objs[i]) {
			return 6
		}
	}
	if !heartbeatsHold(objs, bootConfigFor(t, out, dir), vectorNow(t, dir)) || !sinceHBHolds(objs) {
		return 7
	}
	return 0
}

// reasonsHold is check 9: every record's reason is in the section of
// spec/reasons.txt that its reason_v names.
func reasonsHold(t *testing.T, objs []map[string]any) bool {
	t.Helper()
	sections := reasonSections(t)
	for _, o := range objs {
		if !sections[o["reason_v"].(json.Number).String()][o["reason"].(string)] {
			return false
		}
	}
	return true
}

// bootConfigFor is the configuration line a vector is verified with: its own
// boot-config.txt if it has one, else the shared one.
func bootConfigFor(t *testing.T, out, dir string) string {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, "boot-config.txt")); err == nil {
		return bootConfigLine(t, dir)
	}
	return bootConfigLine(t, out)
}

// bootConfigLine reads the boot-config.txt in dir without its newline.
func bootConfigLine(t *testing.T, out string) string {
	t.Helper()
	data := string(mustRead(t, filepath.Join(out, "boot-config.txt")))
	if !strings.HasSuffix(data, "\n") || strings.Count(data, "\n") != 1 {
		t.Fatalf("boot-config.txt is not one line: %q", data)
	}
	return strings.TrimSuffix(data, "\n")
}

// vectorNow reads the vector's vector.now as an instant.
func vectorNow(t *testing.T, dir string) time.Time {
	t.Helper()
	data := string(mustRead(t, filepath.Join(dir, "vector.now")))
	now, err := time.Parse(tsLayout+"\n", data)
	if err != nil {
		t.Fatalf("%s: bad vector.now %q", dir, data)
	}
	return now
}

// bootHashHolds is the boot-record rule of SPEC §5 check 7 (issue #82): an
// R_BOOT record's oracle_ref is the hash of the configuration line, which
// ends in a truncated_bytes count of 0, and an R_BOOT_TRUNCATED record's is
// the hash of that line with a count from 1 to maxLineBytes in place of the
// 0. It does not say which count.
func bootHashHolds(o map[string]any, config string) bool {
	if o["reason"] != "R_BOOT_TRUNCATED" {
		return o["oracle_ref"] == hashText(config)
	}
	stem := strings.TrimSuffix(config, "0")
	for n := 1; n <= maxLineBytes; n++ {
		if o["oracle_ref"] == hashText(stem+fmt.Sprint(n)) {
			return true
		}
	}
	return false
}

// TestTruncatedBootVectorsAreWhatTheyClaim pins the five vectors of issue
// #82: each is boot, decision, boot, decision; the second boot record
// carries the reason and the hash of the count named here; and the counts in
// the positives are the two ends of the range while those in the negatives
// are one outside each end, and a count under the reason that has none.
func TestTruncatedBootVectorsAreWhatTheyClaim(t *testing.T) {
	out := generated(t)
	if !strings.HasSuffix(bootConfig, ";truncated_bytes=0") || maxLineBytes != 1398 {
		t.Fatal("the configuration line or the longest line is not what the counts assume")
	}
	for _, c := range []struct {
		kind, name, reason string
		count              int
	}{
		{"positive", "boot-truncated", "R_BOOT_TRUNCATED", 1},
		{"positive", "boot-truncated-at-limit", "R_BOOT_TRUNCATED", 1398},
		{"negative", "boot-truncated-count-zero", "R_BOOT_TRUNCATED", 0},
		{"negative", "boot-truncated-over-limit", "R_BOOT_TRUNCATED", 1399},
		{"negative", "boot-count-not-zero", "R_BOOT", 1},
	} {
		lines := readLog(t, filepath.Join(out, c.kind, c.name))
		types := ""
		for _, l := range lines {
			types += parse(t, l)["type"].(string) + " "
		}
		if types != "boot decision boot decision " {
			t.Errorf("%s: records are %q", c.name, types)
			continue
		}
		first, second := parse(t, lines[0]), parse(t, lines[2])
		line := fmt.Sprintf("heartbeat_s=60;anchor_max_s=900;anchor_every=1000;truncated_bytes=%d", c.count)
		if first["reason"] != "R_BOOT" || first["oracle_ref"] != hashText(bootConfig) {
			t.Errorf("%s: the genesis boot record is not a plain one", c.name)
		}
		if second["reason"] != c.reason || second["oracle_ref"] != hashText(line) {
			t.Errorf("%s: the second boot record is not %s hashing a count of %d", c.name, c.reason, c.count)
		}
		if bootHashHolds(second, bootConfig) != (c.kind == "positive") {
			t.Errorf("%s: the boot rule does not judge it as its kind says", c.name)
		}
	}
}

// heartbeatsHold is SPEC §5 check 7. heartbeat_s is the first number in the
// configuration line; every boot record's oracle_ref is the hash bootHashHolds
// requires; no
// record is more than 2 x heartbeat_s after the one before it unless it is a
// boot record; and the last record is not more than 2 x heartbeat_s before
// now. It does not report the gap that ends at a boot record.
func heartbeatsHold(objs []map[string]any, config string, now time.Time) bool {
	var heartbeatS int64
	if _, err := fmt.Sscanf(config, "heartbeat_s=%d;", &heartbeatS); err != nil {
		return false
	}
	limit := 2 * time.Duration(heartbeatS) * time.Second
	var before time.Time
	for i, o := range objs {
		ts, err := time.Parse(tsLayout, o["ts"].(string))
		if err != nil {
			return false
		}
		if o["type"] == "boot" {
			if !bootHashHolds(o, config) {
				return false
			}
		} else if i > 0 && ts.Sub(before) > limit {
			return false
		}
		before = ts
	}
	return now.Sub(before) <= limit
}

// sinceHBHolds is the since_hb rule of SPEC §5 check 7: every heartbeat
// carries the number of decision records since the most recent heartbeat or
// boot record. Every vector starts at seq 0 with a boot record, so there is
// always one to count from; it does not handle a log that starts later.
func sinceHBHolds(objs []map[string]any) bool {
	decisions := 0
	for _, o := range objs {
		switch o["type"] {
		case "boot":
			decisions = 0
		case "decision":
			decisions++
		case "heartbeat":
			if o["since_hb"] != json.Number(fmt.Sprint(decisions)) {
				return false
			}
			decisions = 0
		}
	}
	return true
}

// TestSinceHBVectorsAreWhatTheyClaim pins what the since_hb vectors are: the
// record types of each, with a rejected decision written as "reject", and
// the since_hb every heartbeat in it carries. Each negative has the types of
// its positive twin and another count on its last record.
func TestSinceHBVectorsAreWhatTheyClaim(t *testing.T) {
	out := generated(t)
	shape := func(kind, name string) (string, string) {
		var types, counts []string
		for _, l := range readLog(t, filepath.Join(out, kind, name)) {
			o := parse(t, l)
			typ := o["type"].(string)
			if typ == "decision" && o["decision"] == "reject" {
				typ = "reject"
			}
			types = append(types, typ)
			if typ == "heartbeat" {
				counts = append(counts, o["since_hb"].(json.Number).String())
			}
		}
		return strings.Join(types, " "), strings.Join(counts, " ")
	}
	for _, c := range []struct{ kind, name, types, counts string }{
		{"positive", "heartbeat", "boot decision heartbeat", "1"},
		{"negative", "since-hb-too-high", "boot decision heartbeat", "2"},
		{"negative", "since-hb-too-low", "boot decision heartbeat", "0"},
		{"positive", "heartbeat-after-restart", "boot decision boot decision heartbeat", "1"},
		{"negative", "since-hb-counts-before-boot", "boot decision boot decision heartbeat", "2"},
		{"positive", "heartbeat-counts", "boot decision reject heartbeat heartbeat reject heartbeat", "2 0 1"},
		{"positive", "heartbeat-after-rotation", "boot decision rotation decision heartbeat", "2"},
	} {
		types, counts := shape(c.kind, c.name)
		if types != c.types || counts != c.counts {
			t.Errorf("%s: types %q since_hb %q", c.name, types, counts)
		}
	}
}

// roundTrips is check 1: ASCII only, within the SPEC §3.1 depth and §3.2
// length bounds (counted over the bytes before parsing), every number an
// integer literal, and JCS(parse(line)) == line.
func roundTrips(line []byte) bool {
	for _, c := range line {
		if c > 0x7e || c < 0x20 {
			return false
		}
	}
	if len(line) > maxLineBytes || nestingDepth(line) > maxNestingDepth {
		return false
	}
	if !numbersAreIntegerLiterals(line) {
		return false
	}
	got, err := jcs.Transform(line)
	return err == nil && bytes.Equal(got, line)
}

// integerLiteral is the only number shape SPEC §5 check 1's strict parse accepts.
var integerLiteral = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)$`)

// numbersAreIntegerLiterals reports whether every number token outside string
// literals is an integer literal. A token starts at a digit or minus and runs
// over the JSON number alphabet, so true/false/null are not tokens and stay
// check 2, as in the Python. jcs.Transform prints a canonical float such as
// 0.5 unchanged, so the round trip alone cannot refuse it (issue #21).
func numbersAreIntegerLiterals(line []byte) bool {
	inString, escaped := false, false
	var token []byte
	for _, c := range line {
		switch {
		case inString && escaped:
			escaped = false
		case inString && c == '\\':
			escaped = true
		case inString && c == '"':
			inString = false
		case inString:
		case c == '"':
			inString = true
		case len(token) > 0 && strings.IndexByte("-+.0123456789eE", c) >= 0,
			len(token) == 0 && (c == '-' || ('0' <= c && c <= '9')):
			token = append(token, c)
			continue
		}
		if len(token) > 0 && !integerLiteral.Match(token) {
			return false
		}
		token = token[:0]
	}
	return len(token) == 0 || integerLiteral.Match(token)
}

// nestingDepth is SPEC §3.1's structural depth: `{` and `[` outside string
// literals open a level, the outer object counting as 1; bytes inside a
// string literal, including escaped quotes, never change it.
func nestingDepth(line []byte) int {
	depth, deepest := 0, 0
	inString, escaped := false, false
	for _, c := range line {
		switch {
		case inString && escaped:
			escaped = false
		case inString && c == '\\':
			escaped = true
		case inString && c == '"':
			inString = false
		case inString:
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			depth++
			if depth > deepest {
				deepest = depth
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return deepest
}

// recordFields is SPEC §3.1's field list.
var recordFields = strings.Fields(`v log_id type seq boot ts mono request_id actor app
	template_hash model_id policy_hash input_ref cart_hash oracle oracle_ref decision
	reason reason_v since_hb canary kid prev sig`)

// stringRules is SPEC §3.1's regex or enum for every string field, anchored.
var stringRules = func() map[string]*regexp.Regexp {
	sha := `sha256:[0-9a-f]{64}`
	ulid := `[0-9A-HJKMNP-TV-Z]{26}`
	id := `[a-z0-9-]{1,32}`
	src := map[string]string{
		"log_id": id, "type": `boot|decision|heartbeat|anchor|rotation`, "boot": ulid,
		"ts":         `[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z`,
		"request_id": ulid, "actor": `spiffe://[a-z0-9.-]{1,64}/[a-z0-9/_.-]{1,128}`, "app": id,
		"template_hash": sha, "model_id": `[A-Za-z0-9._:-]{1,64}`, "policy_hash": sha,
		"input_ref": sha, "cart_hash": sha, "oracle": `match|mismatch|unavailable|timeout|not_consulted`,
		"oracle_ref": sha, "decision": `approve|reject`, "reason": `R_[A-Z0-9_]{1,40}`,
		"canary": `pass|fail|not_run`, "kid": id, "prev": sha, "sig": `ed25519:[A-Za-z0-9+/]{86}==`,
	}
	rules := map[string]*regexp.Regexp{}
	for f, s := range src {
		rules[f] = regexp.MustCompile(`^(?:` + s + `)$`)
	}
	return rules
}()

// fieldsValid is the part of check 2 this test needs: exact field set, every
// string matching its §3.1 rule, every number an integer in [0, 2^53), and
// nothing else as a value. It does not check the §3.4 per-type values;
// decisionRulesHold checks the ones for decision records.
func fieldsValid(o map[string]any) bool {
	if len(o) != len(recordFields) {
		return false
	}
	for _, f := range recordFields {
		v, ok := o[f]
		if !ok {
			return false
		}
		switch n := v.(type) {
		case string:
			rule, isString := stringRules[f]
			if !isString || !rule.MatchString(n) {
				return false
			}
			if f == "ts" && !isInstant(n) {
				return false
			}
		case json.Number:
			if _, isString := stringRules[f]; isString {
				return false
			}
			i, err := n.Int64()
			if err != nil || i < 0 || i >= 1<<53 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// isInstant says whether a string in the §3.1 ts form names a real UTC
// instant in years 0001 to 9999: a month, a day of that month in that year,
// an hour below 24, a minute and a second below 60 (issue #55). time.Parse
// refuses all of those but year 0000, which is refused here.
func isInstant(ts string) bool {
	_, err := time.Parse(tsLayout, ts)
	return err == nil && !strings.HasPrefix(ts, "0000")
}

// typeReservedReasons are the codes SPEC §3.4 gives to one non-decision type.
var typeReservedReasons = map[string]bool{
	"R_BOOT": true, "R_BOOT_TRUNCATED": true, "R_HEARTBEAT": true,
	"R_ANCHOR": true, "R_KEY_ROTATION": true,
}

// decisionRulesHold is the SPEC §3.4 rule for decision records: none carries a
// type-reserved reason, and one that approves has oracle "match" and reason
// "R_ORACLE_MATCH". It says nothing about any other record type, and does not
// check the other per-type values.
func decisionRulesHold(o map[string]any) bool {
	if o["type"] != "decision" {
		return true
	}
	reason, _ := o["reason"].(string)
	if typeReservedReasons[reason] {
		return false
	}
	if o["decision"] != "approve" {
		return true
	}
	return o["oracle"] == "match" && reason == "R_ORACLE_MATCH"
}

// clocksHold is SPEC §5 check 6 for one record against the one before it:
// boot differs only on a boot record, mono does not fall while boot is the
// same, and ts does not fall. ts is compared as text, which orders the
// fixed-width §3.1 pattern as time. It does not compare mono across a change
// of boot and does not measure the gap between the two records (check 7).
func clocksHold(prev, o map[string]any) bool {
	if o["boot"] != prev["boot"] {
		if o["type"] != "boot" {
			return false
		}
	} else {
		mono, _ := o["mono"].(json.Number).Int64()
		before, _ := prev["mono"].(json.Number).Int64()
		if mono < before {
			return false
		}
	}
	return o["ts"].(string) >= prev["ts"].(string)
}

// TestClockVectorsBreakOneRuleEach pins what each check-6 vector changes
// against the record before it, so none drifts into breaking two rules, and
// that the restart vector really does change boot and reset mono.
func TestClockVectorsBreakOneRuleEach(t *testing.T) {
	out := generated(t)
	last := func(kind, name string) (map[string]any, map[string]any) {
		lines := readLog(t, filepath.Join(out, kind, name))
		return parse(t, lines[len(lines)-2]), parse(t, lines[len(lines)-1])
	}
	num := func(o map[string]any, f string) int64 {
		n, _ := o[f].(json.Number).Int64()
		return n
	}
	cases := []struct {
		name                          string
		bootChanged, monoFell, tsFell bool
	}{
		{"boot-id-changes-at-decision", true, false, false},
		{"mono-decreases", false, true, false},
		{"ts-decreases", false, false, true},
	}
	for _, c := range cases {
		prev, o := last("negative", c.name)
		got := []bool{o["boot"] != prev["boot"], num(o, "mono") < num(prev, "mono"), o["ts"].(string) < prev["ts"].(string)}
		want := []bool{c.bootChanged, c.monoFell, c.tsFell}
		if fmt.Sprint(got) != fmt.Sprint(want) || o["type"] != "decision" {
			t.Errorf("%s: boot changed, mono fell, ts fell = %v, want %v", c.name, got, want)
		}
	}
	lines := readLog(t, filepath.Join(out, "positive", "restart"))
	if len(lines) != 4 {
		t.Fatalf("restart: %d lines, want 4", len(lines))
	}
	before, boot, after := parse(t, lines[1]), parse(t, lines[2]), parse(t, lines[3])
	if boot["type"] != "boot" || boot["boot"] == before["boot"] || num(boot, "mono") != 0 ||
		num(before, "mono") == 0 || boot["ts"].(string) <= before["ts"].(string) ||
		after["boot"] != boot["boot"] || after["type"] != "decision" {
		t.Errorf("restart: second boot does not change boot, reset mono and keep ts rising")
	}
}

// sigValid checks obj's sig over DOMAIN || JCS(obj without sig).
func sigValid(obj map[string]any, pub ed25519.PublicKey, domain []byte) bool {
	s, _ := obj["sig"].(string)
	sig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "ed25519:"))
	if err != nil || !strings.HasPrefix(s, "ed25519:") {
		return false
	}
	body := map[string]any{}
	for k, v := range obj {
		if k != "sig" {
			body[k] = v
		}
	}
	raw, _ := json.Marshal(body)
	canon, err := jcs.Transform(raw)
	return err == nil && ed25519.Verify(pub, append(append([]byte{}, domain...), canon...), sig)
}

type ringKey struct {
	pub      ed25519.PublicKey
	role     string
	from, to int64
}

// keyringFor loads the vector's own keyring if it has one, else the shared one.
func keyringFor(t *testing.T, out, dir string) map[string]ringKey {
	own := filepath.Join(dir, "keyring.json")
	if _, err := os.Stat(own); err == nil {
		return loadKeyring(t, own)
	}
	return loadKeyring(t, filepath.Join(out, "keyring.json"))
}

// loadKeyring parses a keyring file; null valid_to_seq becomes -1. A kid or a
// pub listed twice fails the test (SPEC §3.8).
func loadKeyring(t *testing.T, path string) map[string]ringKey {
	t.Helper()
	var ring struct {
		Keys []struct {
			Kid  string `json:"kid"`
			Pub  string `json:"pub"`
			Role string `json:"role"`
			From int64  `json:"valid_from_seq"`
			To   *int64 `json:"valid_to_seq"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(mustRead(t, path), &ring); err != nil {
		t.Fatal(err)
	}
	keys := map[string]ringKey{}
	pubs := map[string]bool{}
	for _, k := range ring.Keys {
		pub, err := base64.StdEncoding.DecodeString(k.Pub)
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := keys[k.Kid]; dup {
			t.Fatalf("%s: kid %q listed twice", path, k.Kid)
		}
		if pubs[k.Pub] {
			t.Fatalf("%s: pub of %q listed under two kids", path, k.Kid)
		}
		pubs[k.Pub] = true
		to := int64(-1)
		if k.To != nil {
			to = *k.To
		}
		keys[k.Kid] = ringKey{pub: pub, role: k.Role, from: k.From, to: to}
	}
	return keys
}

// reasonSections returns every section of spec/reasons.txt, keyed by its
// version as written. The file must be exactly SPEC §3.5; a file that is not
// fails the test. It does not pick a section: the caller names one.
func reasonSections(t *testing.T) map[string]map[string]bool {
	t.Helper()
	sections, err := parseReasons(mustRead(t, "../../spec/reasons.txt"))
	if err != nil {
		t.Fatalf("spec/reasons.txt: %v", err)
	}
	return sections
}

// reasonsV1 returns the codes in spec/reasons.txt section [v=1].
func reasonsV1(t *testing.T) map[string]bool {
	t.Helper()
	return reasonSections(t)["1"]
}

var (
	reasonsHeader = regexp.MustCompile(`^\[v=(0|[1-9][0-9]{0,15})\]$`)
	reasonsCode   = regexp.MustCompile(`^R_[A-Z0-9_]{1,40}$`)
)

// parseReasons reads a reasons file strictly, per SPEC §3.5: ASCII, ending in
// "\n", every line a "#" comment, a "[v=N]" header with N below 2^53, or a
// code. It refuses anything else, including a blank line, a space around a
// code, a code before the first header, a repeated header, a code repeated in
// its section, a section with no codes and a file with no section. It trims
// and skips nothing. Sections are keyed by N as written.
func parseReasons(data []byte) (map[string]map[string]bool, error) {
	if !bytes.HasSuffix(data, []byte("\n")) {
		return nil, fmt.Errorf("does not end with a newline")
	}
	sections := map[string]map[string]bool{}
	var current map[string]bool
	for i, line := range strings.Split(string(data[:len(data)-1]), "\n") {
		for _, c := range []byte(line) {
			if c < 0x20 || c > 0x7e {
				return nil, fmt.Errorf("line %d: not printable ASCII", i+1)
			}
		}
		switch m := reasonsHeader.FindStringSubmatch(line); {
		case strings.HasPrefix(line, "#"):
		case m != nil:
			n, err := strconv.ParseInt(m[1], 10, 64)
			if err != nil || n >= 1<<53 {
				return nil, fmt.Errorf("line %d: version is not below 2^53", i+1)
			}
			if sections[m[1]] != nil {
				return nil, fmt.Errorf("line %d: section repeated", i+1)
			}
			current = map[string]bool{}
			sections[m[1]] = current
		case !reasonsCode.MatchString(line):
			return nil, fmt.Errorf("line %d: not a comment, a [v=N] header, or a code", i+1)
		case current == nil:
			return nil, fmt.Errorf("line %d: a code before the first header", i+1)
		case current[line]:
			return nil, fmt.Errorf("line %d: code repeated within its section", i+1)
		default:
			current[line] = true
		}
	}
	if len(sections) == 0 {
		return nil, fmt.Errorf("no [v=N] section")
	}
	for v, codes := range sections {
		if len(codes) == 0 {
			return nil, fmt.Errorf("section %s has no codes", v)
		}
	}
	return sections, nil
}

// readLog returns every line of the vector's .jsonl files in name order,
// without "\n". A file not ending in "\n" fails the test.
func readLog(t *testing.T, dir string) [][]byte {
	t.Helper()
	var lines [][]byte
	for _, data := range readLogFiles(t, dir) {
		if !bytes.HasSuffix(data, []byte("\n")) {
			t.Fatalf("%s: a log file does not end in a newline", dir)
		}
		lines = append(lines, bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))...)
	}
	return lines
}

// readLogFiles returns the raw bytes of the vector's .jsonl files in name order.
func readLogFiles(t *testing.T, dir string) [][]byte {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	sort.Strings(files)
	out := make([][]byte, len(files))
	for i, f := range files {
		out[i] = mustRead(t, f)
	}
	return out
}

// parse decodes a line keeping numbers as json.Number.
func parse(t *testing.T, line []byte) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	var obj map[string]any
	if err := d.Decode(&obj); err != nil {
		t.Fatalf("parse %q: %v", line, err)
	}
	return obj
}

// vectorDirs lists the vector directories under out/kind.
func vectorDirs(t *testing.T, out, kind string) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(out, kind, "*"))
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
