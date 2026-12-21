// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"time"
)

// The names a check 8 negative fails under, in the order the rules of SPEC
// §5 check 8 run (issue #90, question 1).
const (
	receiptInvalid  = "receipt_invalid"
	fork            = "fork"
	anchorUnmatched = "anchor_unmatched"
	clockBound      = "clock_bound"
	anchorGap       = "anchor_gap"
)

const (
	// everyThreeConfig is the configuration line of the vectors that count
	// decisions between anchors: bootConfig with anchor_every 3. Each of
	// those vectors holds it as its own boot-config.txt.
	everyThreeConfig = "heartbeat_s=60;anchor_max_s=900;anchor_every=3;truncated_bytes=0"
	// anchorMax is anchor_max_s of bootConfig.
	anchorMax = 900 * time.Second
	// clockSkew is how far a record's ts may be past its receipt's sink_ts.
	clockSkew = 60 * time.Second
	// otherHeadText is hashed into a head that no record in any vector has.
	otherHeadText = "another-head"
)

// seqFile is the name of the one receipt for seq under anchors/<log_id>/.
func seqFile(seq int64) string {
	return fmt.Sprintf("%016d.json", seq)
}

// versionFile is the name of a further version n (from 1) at seq's sink key.
func versionFile(seq int64, n int) string {
	return fmt.Sprintf("%016d.%d.json", seq, n)
}

// headReceipt returns the members, without sig, of the sink receipt for the
// last committed record: its seq, its hash as head, and a sink_ts half a
// second after its ts. It signs nothing.
func (c *chain) headReceipt() map[string]any {
	seq := c.seq - 1
	return map[string]any{
		"entry": fmt.Sprintf("%s/%s", logID, seqFile(seq)), "head": c.prev, "log_id": logID,
		"proof": "", "seq": seq, "sink": kidSink,
		"sink_ts": c.lastTSPlus(500 * time.Millisecond), "v": 1,
	}
}

// sinkSigned is the receipt line for f, signed by sink-test-1 under the
// anchor-receipt domain. It does not append "\n".
func (g *generator) sinkSigned(f map[string]any) []byte {
	return signedLine(f, g.keys[kidSink].priv, domainAnchorReceipt)
}

// receiptFile is the sound receipt file for the last committed record.
func (g *generator) receiptFile(c *chain) []byte {
	return concat(g.sinkSigned(c.headReceipt()), "\n")
}

// restart appends a boot record under the second boot id that hashes config,
// and makes every later record carry that id and a mono counted from it.
func (c *chain) restart(config string) {
	c.sinceHB = 0
	c.bootID, c.monoFrom = secondBootULID, c.seq
	c.add("boot", map[string]any{"reason": "R_BOOT", "cart_hash": c.prev, "oracle_ref": hashText(config)})
}

// idle makes the next record's ts exactly d after the last record's, writing
// a heartbeat every heartbeatLimit on the way so no gap fails check 7. It
// does not write the record that ends the wait.
func (c *chain) idle(d time.Duration) {
	for d > heartbeatLimit {
		c.pause(heartbeatLimit - time.Second)
		c.heartbeat()
		d -= heartbeatLimit
	}
	c.pause(d - time.Second)
}

// anchored turns a chain and the files under anchors/<log_id>/ into a
// positive vector verified at the ts of its last record.
func anchored(name string, c *chain, receipts map[string][]byte) vector {
	v := positive(name, c)
	v.now = c.lastTSPlus(0)
	for file, data := range receipts {
		v.files["anchors/"+logID+"/"+file] = data
	}
	return v
}

// refused is anchored as a negative vector failing check 8 under failure.
func refused(name, failure string, c *chain, receipts map[string][]byte) vector {
	v := anchored(name, c, receipts)
	v.kind, v.check, v.failure = "negative", checkAnchors, failure
	return v
}

// unnamed is the base every receipt negative changes one thing in: genesis, a
// decision, a heartbeat, and the members of the receipt for the decision.
// No anchor record names the receipt, so changing its bytes breaks nothing
// else (SPEC §3.7 allows a receipt no anchor record names).
func (g *generator) unnamed() (*chain, map[string]any) {
	c := g.newChain()
	c.boot()
	c.decision(true)
	f := c.headReceipt()
	c.heartbeat()
	return c, f
}

// named is the base of the anchor vector: genesis, a decision, the members
// of the receipt for it, and its hash. The caller writes the anchor record.
func (g *generator) named() (*chain, map[string]any, string) {
	c := g.newChain()
	c.boot()
	c.decision(true)
	return c, c.headReceipt(), c.prev
}

// anchorPositives are the logs with an anchor directory that check 8 accepts.
func (g *generator) anchorPositives() []vector {
	return []vector{
		g.unnamedReceipt(),
		g.unnamedThenNamed(),
		g.anchorNotAdjacent(),
		g.anchorSecondFile(),
		g.sinkClock("anchor-clock-at-limit", -clockSkew),
		g.sinkClock("anchor-sink-clock-later", time.Hour),
		g.everyThree("anchor-every-at-limit", 3, false),
		g.maxS("anchor-max-s-at-limit", anchorMax, true),
		g.maxS("anchor-tail-at-limit", anchorMax, false),
		g.unnamedCounts(),
		g.stretchWithoutDecision(),
	}
}

// unnamedReceipt is the unnamed base as it stands.
func (g *generator) unnamedReceipt() vector {
	c, f := g.unnamed()
	return anchored("receipt-unnamed", c, map[string][]byte{seqFile(1): concat(g.sinkSigned(f), "\n")})
}

// unnamedThenNamed is the SPEC §3.7 case: a receipt for the decision that no
// anchor record names, a heartbeat, a receipt for the heartbeat, and an
// anchor record naming the second receipt.
func (g *generator) unnamedThenNamed() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	first := g.receiptFile(c)
	c.heartbeat()
	f, head := c.headReceipt(), c.prev
	second := g.sinkSigned(f)
	c.anchor(head, second)
	return anchored("receipt-unnamed-then-named", c, map[string][]byte{
		seqFile(1): first, seqFile(2): concat(second, "\n"),
	})
}

// anchorNotAdjacent has a decision between the submitted head and the anchor
// record, so the anchor record's cart_hash is not its prev (SPEC §4).
func (g *generator) anchorNotAdjacent() vector {
	c, f, head := g.named()
	receipt := g.sinkSigned(f)
	c.decision(true)
	c.anchor(head, receipt)
	return anchored("anchor-not-adjacent", c, map[string][]byte{seqFile(1): concat(receipt, "\n")})
}

// anchorSecondFile is rotationChain with a receipt for its last decision,
// which is the first record of the second file, and the anchor record that
// names it, signed by gate-test-2.
func (g *generator) anchorSecondFile() vector {
	c := g.rotationChain()
	f, head := c.headReceipt(), c.prev
	receipt := g.sinkSigned(f)
	c.anchor(head, receipt)
	split := rotationSeq + 1
	v := anchored("anchor-second-file", c, map[string][]byte{seqFile(int64(split)): concat(receipt, "\n")})
	v.files[logFileName(0)] = jsonl(c.lines[:split])
	v.files[logFileName(int64(split))] = jsonl(c.lines[split:])
	v.files["keyring.json"] = concat(g.keyring(rotationWindows()), "\n")
	return v
}

// sinkClock is the anchor vector's shape with a sink_ts that is offset from
// the anchored record's ts.
func (g *generator) sinkClock(name string, offset time.Duration) vector {
	c, f, head := g.named()
	f["sink_ts"] = c.lastTSPlus(offset)
	receipt := g.sinkSigned(f)
	c.anchor(head, receipt)
	return anchored(name, c, map[string][]byte{seqFile(1): concat(receipt, "\n")})
}

// everyThreeChain is, under everyThreeConfig: genesis, an anchored decision,
// then n more decisions of which the last is anchored. With acrossBoot a
// boot record is written after the second of them.
func (g *generator) everyThreeChain(n int, acrossBoot bool) (*chain, map[string][]byte) {
	c := g.newChain()
	c.add("boot", map[string]any{"reason": "R_BOOT", "cart_hash": c.prev, "oracle_ref": hashText(everyThreeConfig)})
	c.decision(true)
	receipts := map[string][]byte{seqFile(c.seq - 1): g.receiptFile(c)}
	for i := 0; i < n; i++ {
		if acrossBoot && i == 2 {
			c.restart(everyThreeConfig)
		}
		c.decision(true)
	}
	receipts[seqFile(c.seq-1)] = g.receiptFile(c)
	return c, receipts
}

// everyThree is everyThreeChain as a positive vector with its own
// boot-config.txt.
func (g *generator) everyThree(name string, n int, acrossBoot bool) vector {
	c, receipts := g.everyThreeChain(n, acrossBoot)
	v := anchored(name, c, receipts)
	v.files["boot-config.txt"] = []byte(everyThreeConfig + "\n")
	return v
}

// maxSChain is genesis, an anchored decision, heartbeats, and a decision
// whose ts is d after the anchored one's. With anchorLast that decision is
// anchored too; without, it is the log's unanchored last record.
func (g *generator) maxSChain(d time.Duration, anchorLast bool) (*chain, map[string][]byte) {
	c := g.newChain()
	c.boot()
	c.decision(true)
	receipts := map[string][]byte{seqFile(c.seq - 1): g.receiptFile(c)}
	c.idle(d)
	c.decision(true)
	if anchorLast {
		receipts[seqFile(c.seq-1)] = g.receiptFile(c)
	}
	return c, receipts
}

// maxS is maxSChain as a positive vector.
func (g *generator) maxS(name string, d time.Duration, anchorLast bool) vector {
	c, receipts := g.maxSChain(d, anchorLast)
	return anchored(name, c, receipts)
}

// unnamedCounts has two anchored decisions 1200 s apart and, 600 s after the
// first, an anchored heartbeat. No anchor record names any receipt. It is
// sound only if a receipt that nothing names counts as an anchor.
func (g *generator) unnamedCounts() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	receipts := map[string][]byte{seqFile(c.seq - 1): g.receiptFile(c)}
	c.idle(600 * time.Second)
	c.heartbeat()
	receipts[seqFile(c.seq-1)] = g.receiptFile(c)
	c.idle(600 * time.Second)
	c.decision(true)
	receipts[seqFile(c.seq-1)] = g.receiptFile(c)
	return anchored("anchor-unnamed-counts", c, receipts)
}

// stretchWithoutDecision has an anchored decision and, 1200 s later, an anchored
// heartbeat, with only heartbeats and one boot record between them: longer
// than anchor_max_s, and no decision in it (issue #90, question 6).
func (g *generator) stretchWithoutDecision() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	receipts := map[string][]byte{seqFile(c.seq - 1): g.receiptFile(c)}
	c.idle(600 * time.Second)
	c.restart(bootConfig)
	c.idle(600 * time.Second)
	c.heartbeat()
	receipts[seqFile(c.seq-1)] = g.receiptFile(c)
	return anchored("anchor-stretch-without-decision", c, receipts)
}

// anchorNegatives are the logs with an anchor directory that check 8 refuses.
func (g *generator) anchorNegatives() []vector {
	all := append(g.receiptNegatives(), g.forkNegatives()...)
	all = append(all, g.unmatchedNegatives()...)
	return append(all, g.clockAndGapNegatives()...)
}

// receiptNegatives are the unnamed base with one thing wrong in the receipt
// or in where it is stored. Unless the signature is the point, each receipt
// is signed by sink-test-1 over its changed members.
func (g *generator) receiptNegatives() []vector {
	at := func(name, file string, data []byte) vector {
		c, _ := g.unnamed()
		return refused(name, receiptInvalid, c, map[string][]byte{file: data})
	}
	with := func(change func(map[string]any)) map[string]any {
		_, f := g.unnamed()
		change(f)
		return f
	}
	one := func(name string, line []byte) vector { return at(name, seqFile(1), concat(line, "\n")) }
	signed := func(name string, change func(map[string]any)) vector {
		return one(name, g.sinkSigned(with(change)))
	}
	sound := g.sinkSigned(with(func(map[string]any) {}))
	plain := with(func(map[string]any) {})
	outside := one("receipt-outside-window", sound)
	outside.files["keyring.json"] = concat(g.keyring([]window{{kidGate1, 0, -1}, {kidSink, 2, -1}}), "\n")
	return []vector{
		one("receipt-unsigned", canonical(with(func(f map[string]any) { f["sig"] = "" }))),
		one("receipt-gate-signed", signedLine(with(func(f map[string]any) { f["sink"] = kidGate1 }),
			g.keys[kidGate1].priv, domainAnchorReceipt)),
		signed("receipt-unknown-sink", func(f map[string]any) { f["sink"] = "sink-test-9" }),
		one("receipt-record-domain", signedLine(plain, g.keys[kidSink].priv, domainRecord)),
		one("receipt-anchor-domain", signedLine(plain, g.keys[kidSink].priv, domainAnchor)),
		one("receipt-changed-after-signing", edit(sound, `.500Z"`, `.501Z"`)),
		outside,
		one("receipt-unsorted-keys", edit(edit(sound, `,"v":1}`, `}`), `{"entry":`, `{"v":1,"entry":`)),
		signed("receipt-extra-member", func(f map[string]any) { f["note"] = "x" }),
		signed("receipt-missing-member", func(f map[string]any) { delete(f, "proof") }),
		signed("receipt-v-2", func(f map[string]any) { f["v"] = 2 }),
		signed("receipt-proof-not-empty", func(f map[string]any) { f["proof"] = "x" }),
		signed("receipt-sink-ts-no-instant", func(f map[string]any) { f["sink_ts"] = "2026-02-30T00:00:01.500Z" }),
		at("receipt-no-newline", seqFile(1), sound),
		at("receipt-cut-short", seqFile(1), sound[:len(sound)/2]),
		at("receipt-wrong-key", seqFile(2), concat(sound, "\n")),
		signed("receipt-other-log", func(f map[string]any) { f["log_id"] = "other" }),
		at("receipt-version-alone", versionFile(1, 1), concat(sound, "\n")),
		at("receipt-bad-file-name", "1.json", concat(sound, "\n")),
	}
}

// forkNegatives are the unnamed base with a second version at the decision's
// sink key, or with a receipt the log does not agree with.
func (g *generator) forkNegatives() []vector {
	return []vector{
		g.secondVersion("fork-identical", func(map[string]any) {}),
		g.secondVersion("fork-same-head", func(f map[string]any) { f["sink_ts"] = "2026-10-10T00:00:01.750Z" }),
		g.secondVersion("fork-other-head", func(f map[string]any) { f["head"] = hashText(otherHeadText) }),
		g.forkHeadMismatch(),
		g.forkPastTheEnd(),
	}
}

// secondVersion is the unnamed base with its sound receipt and, as version 1
// at the same sink key, that receipt after change, signed again.
func (g *generator) secondVersion(name string, change func(map[string]any)) vector {
	c, f := g.unnamed()
	first := concat(g.sinkSigned(f), "\n")
	change(f)
	return refused(name, fork, c, map[string][]byte{
		seqFile(1): first, versionFile(1, 1): concat(g.sinkSigned(f), "\n"),
	})
}

// forkHeadMismatch is the unnamed base whose one receipt names a head that
// is not the hash of the record at its seq.
func (g *generator) forkHeadMismatch() vector {
	c, f := g.unnamed()
	f["head"] = hashText(otherHeadText)
	return refused("fork-head-mismatch", fork, c, map[string][]byte{seqFile(1): concat(g.sinkSigned(f), "\n")})
}

// forkPastTheEnd is the unnamed base with its sound receipt and a second
// receipt for the seq after the log's last record.
func (g *generator) forkPastTheEnd() vector {
	c, f := g.unnamed()
	first := concat(g.sinkSigned(f), "\n")
	f["seq"], f["entry"] = c.seq, fmt.Sprintf("%s/%s", logID, seqFile(c.seq))
	f["head"], f["sink_ts"] = hashText(otherHeadText), c.lastTSPlus(1500*time.Millisecond)
	return refused("fork-past-the-end", fork, c, map[string][]byte{
		seqFile(1): first, seqFile(c.seq): concat(g.sinkSigned(f), "\n"),
	})
}

// unmatchedNegatives are the anchor vector's shape with an anchor record
// that does not agree with the sound receipt beside it.
func (g *generator) unmatchedNegatives() []vector {
	build := func(name string, records func(c *chain, head string, receipt []byte)) vector {
		c, f, head := g.named()
		receipt := g.sinkSigned(f)
		records(c, head, receipt)
		return refused(name, anchorUnmatched, c, map[string][]byte{seqFile(1): concat(receipt, "\n")})
	}
	record := func(c *chain, cartHash, oracleRef string) {
		c.add("anchor", map[string]any{"reason": "R_ANCHOR", "cart_hash": cartHash, "oracle_ref": oracleRef})
	}
	return []vector{
		build("anchor-names-no-receipt", func(c *chain, head string, _ []byte) {
			record(c, head, hashText("no-such-receipt"))
		}),
		build("anchor-cart-hash-mismatch", func(c *chain, _ string, receipt []byte) {
			record(c, hashText(otherHeadText), hashOf(receipt))
		}),
		build("anchor-named-twice", func(c *chain, head string, receipt []byte) {
			c.anchor(head, receipt)
			c.anchor(head, receipt)
		}),
	}
}

// clockAndGapNegatives are one record dated more than 60 s past its
// receipt's sink_ts, and the five ways a log is longer between anchors than
// its configuration allows.
func (g *generator) clockAndGapNegatives() []vector {
	c, f := g.unnamed()
	f["sink_ts"] = "2026-10-09T23:59:00.999Z"
	clock := refused("clock-bound", clockBound, c, map[string][]byte{seqFile(1): concat(g.sinkSigned(f), "\n")})
	every := func(name string, acrossBoot bool) vector {
		c, receipts := g.everyThreeChain(4, acrossBoot)
		v := refused(name, anchorGap, c, receipts)
		v.files["boot-config.txt"] = []byte(everyThreeConfig + "\n")
		return v
	}
	late := func(name string, anchorLast bool) vector {
		c, receipts := g.maxSChain(anchorMax+time.Millisecond, anchorLast)
		return refused(name, anchorGap, c, receipts)
	}
	return []vector{
		clock,
		every("gap-anchor-every", false),
		every("gap-anchor-every-across-boot", true),
		late("gap-anchor-max-s", true),
		g.gapBeforeFirstAnchor(),
		late("gap-tail", false),
	}
}

// gapBeforeFirstAnchor is genesis, heartbeats, and an anchored decision 1 ms
// more than anchor_max_s after the genesis record: the stretch before the
// first anchor is held to the limit like any other.
func (g *generator) gapBeforeFirstAnchor() vector {
	c := g.newChain()
	c.boot()
	c.idle(anchorMax + time.Millisecond)
	c.decision(true)
	return refused("gap-before-first-anchor", anchorGap, c, map[string][]byte{seqFile(c.seq - 1): g.receiptFile(c)})
}
