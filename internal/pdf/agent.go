package pdf

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Mamadou2727/kveritas-go/internal/harness"
)

const (
	agentBegin = "%%KVERITAS_AGENT_BEGIN%%"
	agentEnd   = "%%KVERITAS_AGENT_END%%"
)

// Built only from the genesis and entries, so the pages hash the same before and after the seal.
func AgentVisual(g harness.Genesis, entries []harness.Entry) ([]byte, error) {
	b := newBuilder()
	b.agentReport(g, entries)
	b.decorate("K-Veritas agent session " + short(g.SessionID, 8))
	return b.render()
}

func WriteAgent(visual, report []byte, outPath string) error {
	var out bytes.Buffer
	out.Write(visual)
	out.WriteString("\n" + agentBegin + "\n")
	out.Write(report)
	out.WriteString("\n" + agentEnd + "\n")
	return os.WriteFile(outPath, out.Bytes(), 0644)
}

func ExtractAgent(path string) (visual, report []byte, ok bool, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, false, err
	}
	i := bytes.Index(data, []byte("\n"+agentBegin+"\n"))
	if i < 0 {
		return nil, nil, false, nil
	}
	rest := data[i+len(agentBegin)+2:]
	j := bytes.LastIndex(rest, []byte("\n"+agentEnd))
	if j < 0 {
		return nil, nil, true, fmt.Errorf("agent report is truncated")
	}
	if len(bytes.TrimSpace(rest[j+len(agentEnd)+1:])) > 0 {
		return data[:i], rest[:j], true, fmt.Errorf("content was appended after the signed agent report")
	}
	return data[:i], rest[:j], true, nil
}

func (b *builder) agentReport(g harness.Genesis, entries []harness.Entry) {
	ov := harness.Summarize(entries)
	b.gap(22)
	b.centered("Agent Session Report", "Tb", 18)
	b.gap(6)
	b.centered(fmt.Sprintf("Agent %s, operator %s", g.AgentIdentity, g.OperatorID), "T", 12)
	b.centered("Session "+g.SessionID+", started "+g.StartAt, "T", bodySize)
	b.gap(14)

	lines := []string{"Every entry is hash-chained to the one before it, starting from a genesis signed by K-Veritas. " +
		"The seal signs the last entry, which commits to these pages."}
	if ov != nil {
		c := ov.Counts
		lines = append(lines, fmt.Sprintf("Recorded from outside the agent by the system-call tracer: %s, %s, %s, %s, %s.",
			count(len(ov.Runs), "run"), count(c["exec"], "command"), count(c["write"]+c["create"]+c["delete"]+c["rename"], "file change"),
			count(c["connect"], "connection"), count(len(ov.Escapes)+ov.Stopped, "flagged event")))
	}
	lines = append(lines, "Covers this session only. The author's other sessions are listed in the signed seal data, shown by kveritas verify.")
	b.box("About this report", lines)

	if ov == nil {
		b.section("Recorded actions")
		b.para(fmt.Sprintf("%d entries recorded through agent hooks or kveritas record.", len(entries)))
		b.verifyNote(g, entries)
		return
	}

	b.section("1  Runs")
	rows := make([][]string, 0, len(ov.Runs))
	for _, r := range ov.Runs {
		exit := ""
		if r.Exit != nil {
			exit = strconv.Itoa(*r.Exit)
		}
		res := fmt.Sprintf("%.1fs CPU, %d MB", float64(r.CPUTimeMS)/1000, r.PeakMemMB)
		if r.GPUUtilPct > 0 {
			res += fmt.Sprintf(", GPU %d%%", r.GPUUtilPct)
		}
		rows = append(rows, []string{code(r.Command), shortStamp(r.StartAt), fmt.Sprintf("%.1fs", float64(r.DurationMS)/1000), exit, strconv.Itoa(r.Processes), res})
	}
	b.table([]string{"Command", "Started", "Duration", "Exit", "Commands", "Resources"}, []float64{30, 18, 10, 6, 12, 24}, rows)

	b.section("2  Flagged")
	if len(ov.Escapes) == 0 && ov.Stopped == 0 {
		b.para("Nothing was flagged: no process reached outside the session, and none was left running.")
	}
	for _, f := range ov.Escapes[:min(len(ov.Escapes), 40)] {
		b.para(fmt.Sprintf("Process %d %s.", f.PID, f.Escape))
	}
	if ov.Stopped > 0 {
		b.para(fmt.Sprintf("%d processes were still running when the agent exited and were stopped.", ov.Stopped))
	}

	b.section("3  Actions")
	b.para("Each command the agent started is one action; work inside the agent's own process is grouped by pauses of two seconds.")
	rows = rows[:0]
	for _, a := range ov.Actions[:min(len(ov.Actions), 80)] {
		name := a.Command
		if a.InProcess {
			name = "(the agent itself)"
		}
		var parts []string
		for _, op := range []string{"write", "create", "rename", "delete", "read", "connect"} {
			if n := a.Counts[op]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", op, n))
			}
		}
		exit := ""
		if a.Exit != nil {
			exit = strconv.Itoa(*a.Exit)
		}
		rows = append(rows, []string{code(name), clock(a.Start), strings.Join(parts, ", "), exit})
	}
	b.table([]string{"Action", "Started", "Effects", "Exit"}, []float64{50, 12, 32, 6}, rows)
	if n := len(ov.Actions) - 80; n > 0 {
		b.para(fmt.Sprintf("%d more actions are in the signed data.", n))
	}

	b.section("4  Files changed")
	rows = rows[:0]
	for _, f := range ov.Final[:min(len(ov.Final), 120)] {
		name := f.Subject
		if name == "" {
			name = short(f.Hash, 16)
		}
		state := short(f.After, 16)
		if f.After == "deleted" || strings.HasPrefix(f.After, "size:") || f.After == "directory" || f.After == "special" {
			state = f.After
		}
		where := "outside"
		if f.Project {
			where = "project"
		}
		rows = append(rows, []string{code(name), where, code(state)})
	}
	if len(rows) == 0 {
		b.para("No file was changed.")
	} else {
		b.table([]string{"File", "Where", "Final content (SHA-256)"}, []float64{58, 12, 30}, rows)
	}
	if n := len(ov.Final) - 120; n > 0 {
		b.para(fmt.Sprintf("%d more files are in the signed data.", n))
	}

	if ov.Labels > 0 {
		b.section("5  The agent's own account")
		b.para(fmt.Sprintf("The agent labelled %s. Labels that name a file or a command are checked against the recorded effects: %d checked.", count(ov.Labels, "action"), ov.Checked))
		if len(ov.Unmatched) == 0 {
			b.para("Every checked label matches a recorded effect.")
		} else {
			b.para(fmt.Sprintf("No recorded effect matches %s.", count(len(ov.Unmatched), "label")))
		}
		if len(ov.Unlabeled) > 0 {
			b.para(fmt.Sprintf("Without a label: %s in the project.", count(len(ov.Unlabeled), "file change")))
		}
	}
	b.verifyNote(g, entries)
}

func (b *builder) verifyNote(g harness.Genesis, entries []harness.Entry) {
	b.section("Verification")
	b.para(fmt.Sprintf("Genesis %s, %s before this report. Verify with kveritas verify <this file> or at kveritas.org/verify.", short(g.Hash, 16), count(len(entries), "entry")))
}

func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	if strings.HasSuffix(word, "y") {
		return fmt.Sprintf("%d %sies", n, word[:len(word)-1])
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func clock(at string) string {
	if len(at) >= 19 {
		return at[11:19]
	}
	return at
}

func shortStamp(at string) string {
	if len(at) >= 19 {
		return strings.Replace(at[:19], "T", " ", 1)
	}
	return at
}
