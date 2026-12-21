// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"time"
)

// allVectors returns every vector of SPEC §11 in a fixed order.
func (g *generator) allVectors() []vector {
	all := append(g.positiveVectors(), g.anchorPositives()...)
	all = append(all, g.negativeVectors()...)
	return append(all, g.anchorNegatives()...)
}

// positiveVectors returns the vectors written before check 8 had any of its
// own: logs no check refuses, of which only anchor has an anchors directory.
func (g *generator) positiveVectors() []vector {
	return []vector{
		g.genesisBoot(),
		g.decisionVector("decision-approve", true),
		g.decisionVector("decision-reject", false),
		g.heartbeatVector(),
		g.anchorVector(),
		g.rotationVector(),
		g.rotationTwoFilesVector(),
		g.restartVector(),
		g.downtimeVector(),
		g.gapAtLimitVector(),
		g.freshAtLimitVector(),
		g.leapDayVector(),
		g.heartbeatAfterRestartVector(),
		g.heartbeatCountsVector(),
		g.heartbeatAfterRotationVector(),
		g.bootTruncatedVector("boot-truncated", 1),
		g.bootTruncatedVector("boot-truncated-at-limit", maxLineBytes),
	}
}

// genesisBoot is a log holding only its genesis boot record.
func (g *generator) genesisBoot() vector {
	c := g.newChain()
	c.boot()
	return positive("genesis-boot", c)
}

// decisionVector is genesis followed by one approve or reject decision.
func (g *generator) decisionVector(name string, approve bool) vector {
	c := g.newChain()
	c.boot()
	c.decision(approve)
	return positive(name, c)
}

// heartbeatVector is genesis, one decision, then a heartbeat with since_hb 1.
func (g *generator) heartbeatVector() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.heartbeat()
	return positive("heartbeat", c)
}

// anchorVector is genesis, one decision, its anchor submission and signed
// sink receipt, and the anchor record that follows.
func (g *generator) anchorVector() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	headSeq, head := c.seq-1, c.prev
	submission := signedLine(map[string]any{
		"head": head, "kid": kidGate1, "log_id": logID, "seq": headSeq,
		"ts": "2026-10-10T00:00:01.250Z", "v": 1,
	}, g.keys[kidGate1].priv, domainAnchor)
	receipt := signedLine(map[string]any{
		"entry": fmt.Sprintf("%s/%016d.json", logID, headSeq), "head": head, "log_id": logID,
		"proof": "", "seq": headSeq, "sink": kidSink, "sink_ts": "2026-10-10T00:00:01.500Z", "v": 1,
	}, g.keys[kidSink].priv, domainAnchorReceipt)
	c.anchor(head, receipt)
	v := positive("anchor", c)
	v.files["submission.json"] = concat(submission, "\n")
	v.files[fmt.Sprintf("anchors/%s/%016d.json", logID, headSeq)] = concat(receipt, "\n")
	return v
}

// restartVector is genesis, a decision, a second boot record with a new boot
// id and mono back at 0, then a decision under the new boot id. A boot record
// is the one place SPEC §5 check 6 lets boot change and mono fall; ts keeps
// rising across it (issue #60).
func (g *generator) restartVector() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.reboot()
	f := c.next("decision", decisionFields(true))
	f["boot"], f["mono"] = secondBootULID, int64(1_000_000_000)
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	return positive("restart", c)
}

// restartCutting is genesis, a decision, a second boot record with the given
// reason that hashes the configuration line with a truncated_bytes count of
// n, and a decision under the second boot id. The bytes cut off are not in
// the log: only the count is, inside the hash (issue #82).
func (g *generator) restartCutting(reason string, n int) *chain {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.add("boot", c.truncatedBootFields(reason, n))
	f := c.next("decision", decisionFields(true))
	f["boot"], f["mono"] = secondBootULID, int64(1_000_000_000)
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	return c
}

// bootTruncatedVector is restartCutting with R_BOOT_TRUNCATED and a count a
// boot may carry: from 1 to the longest record line.
func (g *generator) bootTruncatedVector(name string, n int) vector {
	return positive(name, g.restartCutting("R_BOOT_TRUNCATED", n))
}

// heartbeatLimit is 2 x heartbeat_s for bootConfig: the longest two
// consecutive records may be apart, and the oldest a last record may be.
const heartbeatLimit = 120 * time.Second

// downtimeVector is genesis, a decision, then a second boot record one hour
// later and a decision under it. A gap over the limit that ends at a boot
// record is not a check 7 failure; a verifier reports it as a `downtime`
// finding (issue #47).
func (g *generator) downtimeVector() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.pause(time.Hour)
	c.reboot()
	f := c.next("decision", decisionFields(true))
	f["boot"], f["mono"] = secondBootULID, int64(1_000_000_000)
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	v := positive("downtime", c)
	v.now = c.lastTSPlus(0)
	return v
}

// gapAtLimitVector is genesis, a decision, then a heartbeat whose ts is
// exactly the limit after the decision's: the longest gap check 7 allows.
func (g *generator) gapAtLimitVector() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.pause(heartbeatLimit - time.Second)
	c.heartbeat()
	v := positive("gap-at-limit", c)
	v.now = c.lastTSPlus(0)
	return v
}

// freshAtLimitVector is genesis and a decision, verified at a `now` exactly
// the limit after the decision's ts: the oldest log that is not stale.
func (g *generator) freshAtLimitVector() vector {
	c := g.newChain()
	c.boot()
	c.decision(false)
	v := positive("fresh-at-limit", c)
	v.now = c.lastTSPlus(heartbeatLimit)
	return v
}

// leapDayVector is a genesis boot record dated 29 February of a leap year:
// a day a ts may name in 2028 and not in 2026 (issue #55).
func (g *generator) leapDayVector() vector {
	c := g.newChain()
	f := c.next("boot", map[string]any{
		"reason": "R_BOOT", "cart_hash": zeroHash, "oracle_ref": hashText(bootConfig),
		"ts": "2028-02-29T00:00:00.000Z",
	})
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	v := positive("leap-day", c)
	v.now = "2028-02-29T00:00:00.000Z"
	return v
}

// heartbeatAfterRestart is genesis, a decision, a second boot record, a
// decision under the second boot id, and a heartbeat under it: one decision
// on each side of the boot record. The heartbeat's since_hb is the chain's
// own count, which reboot starts again at 0, plus extra; a negative vector
// passes an extra other than 0.
func (g *generator) heartbeatAfterRestart(extra int64) *chain {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.reboot()
	f := c.next("decision", decisionFields(true))
	f["boot"], f["mono"] = secondBootULID, int64(1_000_000_000)
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	c.sinceHB++
	f = c.next("heartbeat", heartbeatFields(c.sinceHB+extra))
	f["boot"], f["mono"] = secondBootULID, int64(2_000_000_000)
	c.commit(f, g.keys[kidGate1].priv, domainRecord)
	return c
}

// heartbeatAfterRestartVector is heartbeatAfterRestart with since_hb 1: the
// count starts again at 0 at a boot record, so the decision before the
// restart is not in it (issue #49).
func (g *generator) heartbeatAfterRestartVector() vector {
	return positive("heartbeat-after-restart", g.heartbeatAfterRestart(0))
}

// heartbeatCountsVector is genesis, an approval, a rejection, a heartbeat
// with since_hb 2, a heartbeat with since_hb 0, a rejection, and a heartbeat
// with since_hb 1: a rejection is counted like an approval, and a heartbeat
// starts the count again and is not itself counted (issue #49).
func (g *generator) heartbeatCountsVector() vector {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.decision(false)
	c.heartbeat()
	c.heartbeat()
	c.decision(false)
	c.heartbeat()
	return positive("heartbeat-counts", c)
}

// heartbeatAfterRotationVector is rotationChain and a heartbeat with since_hb
// 2, signed by gate-test-2, with the rotation keyring: a rotation record
// between two decisions is not counted and does not start the count again
// (issue #49).
func (g *generator) heartbeatAfterRotationVector() vector {
	c := g.rotationChain()
	c.heartbeat()
	v := positive("heartbeat-after-rotation", c)
	v.files["keyring.json"] = concat(g.keyring(rotationWindows()), "\n")
	return v
}

// rotationChain is genesis, a decision, rotation to gate-test-2 at
// rotationSeq, and a decision signed by gate-test-2.
func (g *generator) rotationChain() *chain {
	c := g.newChain()
	c.boot()
	c.decision(true)
	c.rotate(kidGate2)
	c.decision(true)
	return c
}

// rotationVector is rotationChain in one file with its own keyring.
func (g *generator) rotationVector() vector {
	v := positive("rotation", g.rotationChain())
	v.files["keyring.json"] = concat(g.keyring(rotationWindows()), "\n")
	return v
}

// rotationTwoFilesVector is rotationChain split into two files after the
// rotation record, so seq continuity and key windows cross a file boundary.
func (g *generator) rotationTwoFilesVector() vector {
	c := g.rotationChain()
	split := rotationSeq + 1
	return vector{kind: "positive", name: "rotation-two-files", lines: c.lines, now: defaultNow,
		files: map[string][]byte{
			logFileName(0):            jsonl(c.lines[:split]),
			logFileName(int64(split)): jsonl(c.lines[split:]),
			"keyring.json":            concat(g.keyring(rotationWindows()), "\n"),
		}}
}
