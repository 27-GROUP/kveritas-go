package harness

import (
	"sort"
	"strings"
	"time"
)

type Effect struct {
	At      string `json:"at"`
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid,omitempty"`
	Op      string `json:"op"`
	Subject string `json:"subject,omitempty"`
	Hash    string `json:"hash,omitempty"`
	To      string `json:"to,omitempty"`
	ToHash  string `json:"to_hash,omitempty"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
	Exit    *int   `json:"exit,omitempty"`
	Escape  string `json:"escape,omitempty"`
	Project bool   `json:"project,omitempty"`
}

type RunSummary struct {
	Command     string `json:"command,omitempty"`
	CommandHash string `json:"command_hash"`
	PID         int    `json:"pid"`
	Tracer      string `json:"tracer"`
	Reads       bool   `json:"reads,omitempty"`
	StartAt     string `json:"start_at"`
	EndAt       string `json:"end_at,omitempty"`
	DurationMS  int64  `json:"duration_ms,omitempty"`
	Exit        *int   `json:"exit,omitempty"`
	Processes   int    `json:"processes,omitempty"`
	CPUTimeMS   int64  `json:"cpu_time_ms,omitempty"`
	PeakMemMB   int64  `json:"peak_mem_mb,omitempty"`
	GPUUtilPct  int64  `json:"gpu_util_pct,omitempty"`
	GPUMemMB    int64  `json:"gpu_mem_mb,omitempty"`
	Samples     int    `json:"samples,omitempty"`
}

type Action struct {
	PID       int
	Command   string
	InProcess bool
	Start     string
	End       string
	Exit      *int
	Counts    map[string]int
	Escapes   []string
}

type Overview struct {
	Runs      []RunSummary
	Actions   []Action
	Counts    map[string]int
	Escapes   []Effect
	Stopped   int
	Final     []Effect
	Labels    int
	Checked   int
	Unmatched []Entry
	Unlabeled []Effect
}

const (
	burstGap   = 2 * time.Second
	labelSlack = 2 * time.Second
)

func at(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func Summarize(entries []Entry) *Overview {
	o := &Overview{Counts: map[string]int{}}
	var all []Effect
	roots := map[int]bool{}
	for _, e := range entries {
		switch e.Type {
		case "agent.start":
			if e.Summary != nil {
				roots[e.Summary.PID] = true
			}
		case "agent.end":
			if e.Summary != nil {
				o.Runs = append(o.Runs, *e.Summary)
			}
			o.Final = append(o.Final, e.Effects...)
			continue
		}
		for _, f := range e.Effects {
			all = append(all, f)
			o.Counts[f.Op]++
			switch f.Op {
			case "escape":
				o.Escapes = append(o.Escapes, f)
			case "connect":
				if f.Escape != "" {
					o.Escapes = append(o.Escapes, f)
				}
			case "stopped":
				o.Stopped++
			}
		}
	}
	if len(all) == 0 && len(o.Runs) == 0 {
		return nil
	}
	o.Actions = actions(all, roots)
	o.reconcile(entries, all)
	return o
}

func actions(all []Effect, roots map[int]bool) []Action {
	parent := map[int]int{}
	for _, f := range all {
		if f.PPID != 0 {
			parent[f.PID] = f.PPID
		}
	}
	owner := func(pid int) int {
		for depth := 0; depth < 64; depth++ {
			pp, ok := parent[pid]
			if !ok || roots[pp] {
				return pid
			}
			pid = pp
		}
		return pid
	}
	byPID := map[int]*Action{}
	var order []int
	var bursts []*Action
	var last time.Time
	for _, f := range all {
		var a *Action
		if roots[f.PID] && f.Op != "exec" {
			t := at(f.At)
			if len(bursts) == 0 || t.Sub(last) > burstGap {
				bursts = append(bursts, &Action{PID: f.PID, InProcess: true, Start: f.At, Counts: map[string]int{}})
			}
			last = t
			a = bursts[len(bursts)-1]
		} else if roots[f.PID] {
			continue
		} else {
			key := owner(f.PID)
			if a = byPID[key]; a == nil {
				a = &Action{PID: key, Start: f.At, Counts: map[string]int{}}
				byPID[key] = a
				order = append(order, key)
			}
			if f.Op == "exec" && f.PID == key && a.Command == "" {
				a.Command = f.Subject
			}
			if f.Op == "exit" && f.PID == key {
				a.Exit = f.Exit
			}
		}
		a.End = f.At
		if f.Op != "exit" {
			a.Counts[f.Op]++
		}
		if f.Escape != "" {
			a.Escapes = append(a.Escapes, f.Escape)
		}
	}
	out := make([]Action, 0, len(order)+len(bursts))
	for _, k := range order {
		out = append(out, *byPID[k])
	}
	for _, b := range bursts {
		out = append(out, *b)
	}
	sort.SliceStable(out, func(i, j int) bool { return at(out[i].Start).Before(at(out[j].Start)) })
	return out
}

type window struct {
	from, to time.Time
	entry    Entry
	file     bool
	exec     bool
}

func labelWindows(entries []Entry) []window {
	ends := map[string]time.Time{}
	for _, e := range entries {
		if e.ToolUseID != "" && strings.HasSuffix(e.Type, ".result") {
			ends[e.ToolUseID] = at(e.Timestamp)
		}
	}
	var ws []window
	for _, e := range entries {
		isLabel := strings.HasPrefix(e.Type, "label")
		if !isLabel && e.Type != "file_effect" && e.Type != "tool_call.exec" {
			continue
		}
		// A printed label reaches us through a pipe, so it can trail the effect it names.
		w := window{from: at(e.Timestamp).Add(-labelSlack), entry: e}
		w.to = w.from.Add(time.Minute)
		if end, ok := ends[e.ToolUseID]; ok && e.ToolUseID != "" {
			w.to = end.Add(time.Second)
		}
		tool := strings.TrimPrefix(strings.TrimPrefix(e.Type, "label"), ".")
		w.file = e.Target != "" || e.Type == "file_effect"
		w.exec = e.Type == "tool_call.exec" || tool == "bash" || tool == "shell" || tool == "exec" || tool == "run"
		ws = append(ws, w)
	}
	return ws
}

func changes(op string) bool {
	return op == "write" || op == "create" || op == "delete" || op == "rename"
}

func (o *Overview) reconcile(entries []Entry, all []Effect) {
	ws := labelWindows(entries)
	o.Labels = len(ws)
	if len(ws) == 0 {
		return
	}
	in := func(f Effect, w window) bool {
		t := at(f.At)
		return !t.Before(w.from) && !t.After(w.to)
	}
	for _, w := range ws {
		if !w.file && !w.exec {
			continue
		}
		o.Checked++
		matched := false
		for _, f := range all {
			if !in(f, w) {
				continue
			}
			if w.file && changes(f.Op) && (w.entry.Target == "" || f.Hash == w.entry.Target || f.ToHash == w.entry.Target) {
				matched = true
				break
			}
			if w.exec && f.Op == "exec" {
				matched = true
				break
			}
		}
		if !matched {
			o.Unmatched = append(o.Unmatched, w.entry)
		}
	}
	for _, f := range all {
		if !f.Project || !changes(f.Op) {
			continue
		}
		covered := false
		for _, w := range ws {
			if w.file && in(f, w) && (w.entry.Target == "" || w.entry.Target == f.Hash || w.entry.Target == f.ToHash) {
				covered = true
				break
			}
		}
		if !covered {
			o.Unlabeled = append(o.Unlabeled, f)
		}
	}
}
