// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"time"
)

// SPEC §5 check numbers recorded in vector.expect.
const (
	checkRoundTrip = 1
	checkSchema    = 2
	checkPrev      = 4
	checkSig       = 5
	checkClocks    = 6
	checkHeartbeat = 7
	checkAnchors   = 8
	checkReason    = 9
)

// negativeVectors returns one vector per rule in SPEC §11's negative list.
// Each records the first check, in SPEC §5 order, that it fails.
func (g *generator) negativeVectors() []vector {
	return append(g.byteNegatives(), g.signedNegatives()...)
}

// genesisLine is the canonical genesis boot line every byte-level negative edits.
func (g *generator) genesisLine() []byte {
	c := g.newChain()
	return c.boot()
}

// edit returns line with the single occurrence of old replaced by new. It
// panics if old does not occur exactly once, so an edit can never silently
// do nothing.
func edit(line []byte, old, new string) []byte {
	if bytes.Count(line, []byte(old)) != 1 {
		panic("edit target not unique: " + old)
	}
	return bytes.Replace(line, []byte(old), []byte(new), 1)
}

// concat returns a new slice holding b then s. It never shares b's backing
// array, so vectors built from one line cannot overwrite each other.
func concat(b []byte, s string) []byte {
	out := make([]byte, 0, len(b)+len(s))
	return append(append(out, b...), s...)
}

// byteNegatives are the genesis line with one non-canonical byte change.
// None of them can come out of a JCS encoder; all fail check 1.
func (g *generator) byteNegatives() []vector {
	l := g.genesisLine()
	nl := func(b []byte) []byte { return concat(b, "\n") }
	return []vector{
		negative("duplicate-key", checkRoundTrip, nl(edit(l, `{"actor":`, `{"v":1,"actor":`))),
		negative("float-1.0", checkRoundTrip, nl(edit(l, `"v":1}`, `"v":1.0}`))),
		negative("exponent-1e3", checkRoundTrip, nl(edit(l, `"mono":0,`, `"mono":1e3,`))),
		negative("negative-zero", checkRoundTrip, nl(edit(l, `"mono":0,`, `"mono":-0,`))),
		negative("non-ascii", checkRoundTrip, nl(edit(l, `"model_id":"test-model-1"`, "\"model_id\":\"test-model-é\""))),
		negative("unpaired-surrogate", checkRoundTrip, nl(edit(l, `"model_id":"test-model-1"`, `"model_id":"test-model-\ud800"`))),
		negative("bom", checkRoundTrip, concat([]byte("\xef\xbb\xbf"), string(l)+"\n")),
		negative("crlf", checkRoundTrip, concat(l, "\r\n")),
		negative("trailing-space", checkRoundTrip, concat(l, " \n")),
		negative("unsorted-keys", checkRoundTrip, nl(edit(edit(l, `,"v":1}`, `}`), `{"actor":`, `{"v":1,"actor":`))),
	}
}

// signedNegatives are canonical, correctly signed lines (unless the signature
// is the point) that break exactly one later rule. nested-too-deep and
// line-too-long are canonical too: they fail check 1 only because SPEC §3.1
// and §3.2 bound depth and length before parsing.
func (g *generator) signedNegatives() []vector {
	fiveDeep := []any{[]any{[]any{[]any{[]any{int64(0)}}}}}
	return []vector{
		g.genesisVariant("float-0.5", checkRoundTrip, func(f map[string]any) { f["mono"] = 0.5 }),
		g.genesisVariant("int-2-pow-53", checkSchema, func(f map[string]any) { f["mono"] = int64(1) << 53 }),
		g.genesisVariant("extra-field", checkSchema, func(f map[string]any) { f["note"] = "x" }),
		g.genesisVariant("missing-field", checkSchema, func(f map[string]any) { delete(f, "canary") }),
		g.genesisVariant("nested-value", checkSchema, func(f map[string]any) { f["mono"] = map[string]any{"a": int64(1)} }),
		g.genesisVariant("brackets-in-string", checkSchema, func(f map[string]any) { f["model_id"] = "{{{{{{" }),
		g.genesisVariant("nested-too-deep", checkRoundTrip, func(f map[string]any) { f["mono"] = fiveDeep }),
		g.lineTooLong(),
		g.unknownReason(),
		g.unknownReasonVersion(),
		g.decisionVariant("approve-oracle-mismatch", func(f map[string]any) { f["oracle"] = "mismatch" }),
		g.decisionVariant("approve-wrong-reason", func(f map[string]any) { f["reason"] = "R_POLICY_DENY" }),
		g.decisionVariant("decision-reserved-reason", func(f map[string]any) {
			f["oracle"], f["decision"], f["reason"] = "mismatch", "reject", "R_HEARTBEAT"
		}),
		g.zeroPrevAtSeq3(),
		g.wrongDomain(),
		g.wrongDomainAnchorReceipt(),
		g.retiredKid(),
		g.clockVariant("boot-id-changes-at-decision", func(f map[string]any) { f["boot"] = secondBootULID }),
		g.clockVariant("mono-decreases", func(f map[string]any) { f["mono"] = int64(999_999_999) }),
		g.clockVariant("ts-decreases", func(f map[string]any) { f["ts"] = "2026-10-10T00:00:00.999Z" }),
		g.tsVariant("ts-year-0000", "0000-10-10T00:00:00.000Z"),
		g.tsVariant("ts-month-13", "2026-13-10T00:00:00.000Z"),
		g.tsVariant("ts-day-29-february", "2026-02-29T00:00:00.000Z"),
		g.tsVariant("ts-hour-24", "2026-10-10T24:00:00.000Z"),
		g.tsVariant("ts-minute-60", "2026-10-10T00:60:00.000Z"),
		g.tsVariant("ts-second-60", "2026-10-10T23:59:60.000Z"),
		g.bootConfigMismatch(),
		g.heartbeatGap(),
		g.stale(),
		g.sinceHBOff("since-hb-too-high", 2),
		g.sinceHBOff("since-hb-too-low", 0),
		g.sinceHBCountsBeforeBoot(),
		g.bootCountVariant("boot-truncated-count-zero", "R_BOOT_TRUNCATED", 0),
		g.bootCountVariant("boot-truncated-over-limit", "R_BOOT_TRUNCATED", maxLineBytes+1),
		g.bootCountVariant("boot-count-not-zero", "R_BOOT", 1),
	}
}

// tsVariant is a genesis boot record whose ts matches the §3.1 pattern and
// names no instant, signed so the signature is valid (issue #55).
func (g *generator) tsVariant(name, ts string) vector {
	return g.genesisVariant(name, checkSchema, func(f map[string]any) { f["ts"] = ts })
}

// bootConfigMismatch is a genesis boot record whose oracle_ref is the hash of
// a configuration other than the one in boot-config.txt (issue #73).
func (g *generator) bootConfigMismatch() vector {
	return g.genesisVariant("boot-config-mismatch", checkHeartbeat, func(f map[string]any) {
		f["oracle_ref"] = hashText(otherBootConfig)
	})
}

// heartbeatGap is genesis, a decision, then a decision one millisecond more
// than the limit later, with no heartbeat and no boot record between.
func (g *generator) heartbeatGap() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.pause(heartbeatLimit - time.Second + time.Millisecond)
	c.decision(true)
	v := negative("heartbeat-gap", checkHeartbeat, jsonl(c.lines))
	v.now = c.lastTSPlus(0)
	return v
}

// stale is genesis and two rejecting decisions, verified at a `now` one
// millisecond more than the limit after the last one's ts. The log is sound; only its age fails.
func (g *generator) stale() vector {
	c := g.newChain()
	c.boot()
	c.decision(false)
	c.decision(false)
	v := negative("stale", checkHeartbeat, jsonl(c.lines))
	v.now = c.lastTSPlus(heartbeatLimit + time.Millisecond)
	return v
}

// sinceHBOff is the heartbeat vector with since_hb count where one decision
// was written since the boot record, so any count but 1 is wrong (issue #49).
func (g *generator) sinceHBOff(name string, count int64) vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.add("heartbeat", heartbeatFields(count))
	return negative(name, checkHeartbeat, jsonl(c.lines))
}

// sinceHBCountsBeforeBoot is the heartbeat-after-restart vector with since_hb
// 2: the heartbeat counts the decision written before the second boot
// record, which the count does not carry across (issue #49).
func (g *generator) sinceHBCountsBeforeBoot() vector {
	c := g.heartbeatAfterRestart(1)
	return negative("since-hb-counts-before-boot", checkHeartbeat, jsonl(c.lines))
}

// bootCountVariant is the boot-truncated vector with a reason and a count
// that do not go together: R_BOOT_TRUNCATED with 0 or with more than the
// longest record line, or R_BOOT with a count other than 0 (issue #82).
func (g *generator) bootCountVariant(name, reason string, n int) vector {
	return negative(name, checkHeartbeat, jsonl(g.restartCutting(reason, n).lines))
}

// genesisVariant is a genesis boot record with one field change, re-signed so
// the signature is valid for the changed contents.
func (g *generator) genesisVariant(name string, check int, change func(map[string]any)) vector {
	c := g.newChain()
	f := c.next("boot", map[string]any{
		"reason": "R_BOOT", "cart_hash": zeroHash, "oracle_ref": hashText(bootConfig),
	})
	change(f)
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	return negative(name, check, jsonl(c.lines))
}

// lineTooLong is a canonical, correctly signed genesis line of exactly
// maxLineBytes+1 bytes: an extra last field padded to the byte. The signature
// has a fixed length, so the padding is measured on a first build and applied
// on a second.
func (g *generator) lineTooLong() vector {
	build := func(pad int) vector {
		return g.genesisVariant("line-too-long", checkRoundTrip, func(f map[string]any) {
			f["zz"] = strings.Repeat("a", pad)
		})
	}
	unpadded := len(build(0).files[logFileName(0)]) - 1 // without "\n"
	v := build(maxLineBytes + 1 - unpadded)
	if got := len(v.files[logFileName(0)]) - 1; got != maxLineBytes+1 {
		panic("line-too-long is not maxLineBytes+1 bytes")
	}
	return v
}

// unknownReason is genesis then a decision whose reason matches the regex but
// is absent from reasons.txt section v=1. It rejects: an approval's reason is
// fixed by SPEC §3.4, so an approval with any other reason fails check 2 and
// would never reach check 9 (issues #28, #29).
func (g *generator) unknownReason() vector {
	c := g.newChain()
	c.boot()
	f := c.next("decision", decisionFields(false))
	f["reason"] = "R_NOT_A_REASON"
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	return negative("unknown-reason", checkReason, jsonl(c.lines))
}

// unknownReasonVersion is genesis then a rejecting decision whose reason is
// listed in reasons.txt section v=1 and whose reason_v is 2, a section the
// file does not have. The code is a listed one so the version is the only
// thing wrong: a reader that looks a code up in any section, or falls back to
// the section it has, passes this record (issue #63).
func (g *generator) unknownReasonVersion() vector {
	c := g.newChain()
	c.boot()
	f := c.next("decision", decisionFields(false))
	f["reason_v"] = int64(2)
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	return negative("unknown-reason-version", checkReason, jsonl(c.lines))
}

// decisionVariant is genesis then an approving decision with one change,
// signed so the signature is valid for the changed contents. Each breaks one
// SPEC §3.4 rule for decision records and nothing else (issues #28, #29): the
// changed values all pass their §3.1 enum or regex and are in reasons.txt.
func (g *generator) decisionVariant(name string, change func(map[string]any)) vector {
	c := g.newChain()
	c.boot()
	f := c.next("decision", decisionFields(true))
	change(f)
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	return negative(name, checkSchema, jsonl(c.lines))
}

// clockVariant is genesis, a decision (mono 1e9, ts ...:01.000Z), then a second
// decision with one clock field changed, signed so the signature is valid.
// Each passes checks 1 to 5 and breaks one rule of SPEC §5 check 6 against the
// record before it (issue #60).
func (g *generator) clockVariant(name string, change func(map[string]any)) vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	f := c.next("decision", decisionFields(true))
	change(f)
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	return negative(name, checkClocks, jsonl(c.lines))
}

// zeroPrevAtSeq3 is a valid chain whose record at seq 3 has a zero-hash prev.
func (g *generator) zeroPrevAtSeq3() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.decision(false)
	f := c.next("decision", decisionFields(true))
	f["prev"] = zeroHash
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	return negative("zero-prev-seq-3", checkPrev, jsonl(c.lines))
}

// wrongDomain is genesis then a decision signed under the anchor domain.
func (g *generator) wrongDomain() vector {
	c := g.newChain()
	c.boot()
	c.commit(c.next("decision", decisionFields(true)), g.keys[kidGate1].priv, domainAnchor)
	return negative("wrong-domain", checkSig, jsonl(c.lines))
}

// wrongDomainAnchorReceipt is genesis then a decision signed under the sink's
// anchor-receipt domain: the same key and bytes as a valid decision, so only
// the domain can be what check 5 refuses (issue #21).
func (g *generator) wrongDomainAnchorReceipt() vector {
	c := g.newChain()
	c.boot()
	c.commit(c.next("decision", decisionFields(true)), g.keys[kidGate1].priv, domainAnchorReceipt)
	return negative("wrong-domain-anchor-receipt", checkSig, jsonl(c.lines))
}

// retiredKid is the rotation chain plus a record signed by gate-test-1 after
// its valid_to_seq.
func (g *generator) retiredKid() vector {
	c := g.rotationChain()
	f := c.next("decision", decisionFields(true))
	f["kid"] = kidGate1
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	v := negative("retired-kid", checkSig, jsonl(c.lines))
	v.files["keyring.json"] = concat(g.keyring(rotationWindows()), "\n")
	return v
}
