package harness

import "testing"

func TestSummarizeChecksLabels(t *testing.T) {
	root := 100
	fx := func(at, op string, pid, ppid int, hash string, project bool) Effect {
		return Effect{At: "2026-11-14T10:00:" + at + "Z", Op: op, PID: pid, PPID: ppid, Hash: hash, Project: project}
	}
	entries := []Entry{
		{Type: "agent.start", Summary: &RunSummary{PID: root}},
		{Type: "label.edit", Target: "h1", Timestamp: "2026-11-14T10:00:01Z"},
		{Type: "label.edit", Target: "h9", Timestamp: "2026-11-14T10:00:01Z"},
		{Type: "effects", Effects: []Effect{
			fx("02", "write", root, 1, "h1", true),
			fx("03", "exec", 200, root, "", false),
			fx("04", "create", 200, root, "h2", true),
			fx("04", "connect", 201, 200, "", false),
			fx("05", "exit", 200, root, "", false),
		}},
		{Type: "agent.end", Summary: &RunSummary{PID: root}, Effects: []Effect{fx("06", "final", 0, 0, "h1", true)}},
	}
	entries[3].Effects[3].Escape = "connected to a process outside the session"
	ov := Summarize(entries)
	if ov == nil || len(ov.Runs) != 1 || len(ov.Final) != 1 {
		t.Fatalf("overview %+v", ov)
	}
	if ov.Labels != 2 || ov.Checked != 2 || len(ov.Unmatched) != 1 || ov.Unmatched[0].Target != "h9" {
		t.Fatalf("labels: %d checked %d unmatched %+v", ov.Labels, ov.Checked, ov.Unmatched)
	}
	if len(ov.Unlabeled) != 1 || ov.Unlabeled[0].Hash != "h2" {
		t.Fatalf("unlabeled %+v", ov.Unlabeled)
	}
	if len(ov.Escapes) != 1 {
		t.Fatalf("escapes %+v", ov.Escapes)
	}
	if len(ov.Actions) != 2 || ov.Actions[1].PID != 200 || ov.Actions[1].Counts["connect"] != 1 {
		t.Fatalf("actions %+v", ov.Actions)
	}
}
