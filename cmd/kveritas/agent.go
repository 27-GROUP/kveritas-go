package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Mamadou2727/kveritas-go/internal/agenttrace"
	"github.com/Mamadou2727/kveritas-go/internal/anchor"
	"github.com/Mamadou2727/kveritas-go/internal/client"
	"github.com/Mamadou2727/kveritas-go/internal/crypto"
	"github.com/Mamadou2727/kveritas-go/internal/hardware"
	"github.com/Mamadou2727/kveritas-go/internal/harness"
	"github.com/Mamadou2727/kveritas-go/internal/provenance"
	"github.com/Mamadou2727/kveritas-go/internal/session"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	agentTracer   = "linux-ptrace-seccomp"
	agentTick     = time.Second
	maxPerEntry   = 500
	agentFlushDue = 3 * time.Second
)

var (
	agentReads      bool
	agentHooks      bool
	agentDisclosure string
	agentName       string
	agentServer     string
	agentLocal      bool
)

var cmdAgent = &cobra.Command{
	Use:   "agent -- <command> [args...]",
	Short: "Record an AI agent from outside: every process, file change and connection (Linux)",
	Long: "Runs any agent under a system-call tracer and records what it did, whatever its framework.\n" +
		"Seal the session with 'kveritas seal' when the work is done.\n" +
		"Optional labels: print 'KV agent tool=<name> [target=<file>]' lines, or use --hooks with Claude Code.",
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		code, err := runAgent(args)
		if err != nil {
			return err
		}
		if code != 0 {
			os.Exit(code)
		}
		return nil
	},
}

func init() {
	cmdAgent.Flags().SetInterspersed(false)
	cmdAgent.Flags().BoolVar(&agentReads, "reads", true, "record the names of files read in the project and home folder")
	cmdAgent.Flags().BoolVar(&agentHooks, "hooks", false, "also install Claude Code hooks, which label actions with tool names")
	cmdAgent.Flags().StringVar(&agentDisclosure, "disclosure", "redacted", "what the report shows: redacted (default), names, or open")
	cmdAgent.Flags().StringVar(&agentName, "agent", "", "agent name for the report (default: the command name)")
	cmdAgent.Flags().StringVar(&agentServer, "server", publicVerifyServer, "attestation server")
	cmdAgent.Flags().BoolVar(&agentLocal, "local", false, "sign locally (self-attested)")
}

func agentSession(args []string) (string, *session.Session, error) {
	if kvDir, err := session.Find(); err == nil {
		sess, err := session.Load(kvDir)
		if err != nil {
			return "", nil, err
		}
		if sess.Type != "harness" {
			return "", nil, fmt.Errorf("this folder has an experiment session; seal or clean it first, or start the agent in another folder")
		}
		if sess.Sealed {
			return "", nil, fmt.Errorf("the agent session here is sealed; remove .kveritas to start a new one")
		}
		return kvDir, sess, nil
	}
	kvDir := filepath.Join(".", session.DirName)
	if err := os.MkdirAll(kvDir, 0700); err != nil {
		return "", nil, err
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", nil, err
	}
	initAgent, initNoHooks, initServer, initLocal, initDisclosure = agentName, !agentHooks, agentServer, agentLocal, agentDisclosure
	if initAgent == "" {
		initAgent = filepath.Base(args[0])
	}
	if err := harnessInit(kvDir, wd, hardware.MachineID(), uuid.New().String()); err != nil {
		_ = os.RemoveAll(kvDir)
		return "", nil, err
	}
	sess, err := session.Load(kvDir)
	return kvDir, sess, err
}

type agentRec struct {
	kvDir   string
	sess    *session.Session
	level   provenance.Level
	project string

	mu      sync.Mutex
	buf     []harness.Effect
	written map[string]bool
	execs   int
	flagged int
	changed int
	conns   int
	kick    chan struct{}
}

func runAgent(args []string) (int, error) {
	kvDir, sess, err := agentSession(args)
	if err != nil {
		return -1, err
	}
	release, err := anchor.AcquireRun(kvDir)
	if err != nil {
		return -1, err
	}
	defer release()
	absKV, _ := filepath.Abs(kvDir)
	r := &agentRec{kvDir: kvDir, sess: sess, level: provenance.ParseLevel(sess.Disclosure), project: sess.ProjectDir,
		written: map[string]bool{}, kick: make(chan struct{}, 1)}

	stopFlush := r.flusher()
	stdout, labels := io.Writer(os.Stdout), (*os.File)(nil)
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		pr, pw, err := os.Pipe()
		if err != nil {
			return -1, err
		}
		stdout, labels = pw, pw
		go r.readLabels(pr)
	}

	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	var root atomic.Int32
	var sampler *hardware.Sampler
	start := time.Now().UTC()
	full := strings.Join(args, "\x00")
	summary := harness.RunSummary{Command: r.execSubject(args), CommandHash: crypto.HashBytes([]byte(full)),
		Tracer: agentTracer, Reads: agentReads, StartAt: start.Format(time.RFC3339Nano)}

	ticker := time.NewTicker(agentTick)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ticker.C:
				r.commit()
			case s := <-sigs:
				if pid := int(root.Load()); s != os.Interrupt && pid > 0 {
					if p, err := os.FindProcess(pid); err == nil {
						_ = p.Signal(s)
					}
				}
			case <-done:
				return
			}
		}
	}()

	fmt.Fprintf(os.Stderr, "[kveritas] Recording agent: %s (session %s)\n", strings.Join(args, " "), sess.ID[:8])
	code, runErr := agenttrace.Run(args, agenttrace.Config{
		Reads: agentReads, Roots: []string{sess.ProjectDir}, Skip: []string{absKV},
		Stdin: os.Stdin, Stdout: stdout, Stderr: os.Stderr,
		Env: append(os.Environ(), "KVERITAS_AGENT_SESSION="+sess.ID),
		Started: func(pid int) {
			root.Store(int32(pid))
			summary.PID = pid
			r.append(harness.Entry{Actor: "agent", Type: "agent.start", Summary: &summary})
			sampler = hardware.NewSampler(500 * time.Millisecond)
			sampler.Start()
			sampler.SetPID(pid)
		},
		OnEvent: r.event,
	})
	ticker.Stop()
	close(done)
	if labels != nil {
		labels.Close()
	}
	r.commit()
	if runErr != nil && root.Load() == 0 {
		stopFlush()
		return -1, runErr
	}

	end := time.Now().UTC()
	exit := code
	summary.EndAt, summary.DurationMS, summary.Exit = end.Format(time.RFC3339Nano), end.Sub(start).Milliseconds(), &exit
	r.mu.Lock()
	summary.Processes = r.execs
	r.mu.Unlock()
	if sampler != nil {
		telemetrySummary(&summary, sampler.Stop())
	}
	r.append(harness.Entry{Actor: "agent", Type: "agent.end", Summary: &summary, Effects: r.finals()})
	stopFlush()

	left := 0
	if sess.ServerURL != "local" {
		left, _ = anchor.FlushWithin(client.New(sess.ServerURL), kvDir, 10*time.Second)
	}
	r.mu.Lock()
	fmt.Fprintf(os.Stderr, "[kveritas] Agent exited (code %d): %s, %s, %s", code, plural(r.execs, "command"), plural(r.changed, "file change"), plural(r.conns, "connection"))
	if r.flagged > 0 {
		fmt.Fprintf(os.Stderr, ", %d flagged", r.flagged)
	}
	r.mu.Unlock()
	fmt.Fprintln(os.Stderr, ".")
	if left > 0 {
		fmt.Fprintf(os.Stderr, "[kveritas] %d entries wait for the server; they are sent before sealing.\n", left)
	}
	fmt.Fprintf(os.Stderr, "[kveritas] Seal with: kveritas seal\n")
	return code, nil
}

func (r *agentRec) flusher() func() {
	if r.sess.ServerURL == "local" {
		return func() {}
	}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		c := client.New(r.sess.ServerURL)
		c.HTTPClient.Timeout = 5 * time.Second
		for {
			select {
			case <-r.kick:
				_, _ = anchor.Flush(c, r.kvDir)
			case <-time.After(agentFlushDue):
				if len(anchor.Pending(r.kvDir)) > 0 {
					_, _ = anchor.Flush(c, r.kvDir)
				}
			case <-stop:
				return
			}
		}
	}()
	return func() {
		close(stop)
		<-finished
	}
}

func (r *agentRec) append(e harness.Entry) {
	committed, err := harness.AppendEntry(r.kvDir, e)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[kveritas] Warning: could not record agent activity: %v\n", err)
		return
	}
	if queueAnchor(r.kvDir, r.sess, committed) {
		select {
		case r.kick <- struct{}{}:
		default:
		}
	}
}

func (r *agentRec) commit() {
	for {
		r.mu.Lock()
		n := min(len(r.buf), maxPerEntry)
		batch := append([]harness.Effect(nil), r.buf[:n]...)
		r.buf = r.buf[n:]
		r.mu.Unlock()
		if n == 0 {
			return
		}
		r.append(harness.Entry{Actor: "agent", Type: "effects", Effects: batch})
	}
}

func (r *agentRec) event(ev agenttrace.Event) {
	f := harness.Effect{At: ev.At.Format(time.RFC3339Nano), PID: ev.PID, PPID: ev.PPID, Op: ev.Op, Before: ev.Before}
	switch ev.Op {
	case "exec":
		argv := ev.Argv
		if len(argv) == 0 {
			argv = []string{ev.Path}
		}
		f.Subject, f.Hash = r.execSubject(argv), crypto.HashBytes([]byte(strings.Join(argv, "\x00")))
	case "write", "create", "delete", "read":
		f.Subject, f.Hash, f.Project = r.pathSubject(ev.Path), crypto.HashBytes([]byte(ev.Path)), r.inProject(ev.Path)
	case "rename":
		f.Subject, f.Hash = r.pathSubject(ev.Path), crypto.HashBytes([]byte(ev.Path))
		f.To, f.ToHash = r.pathSubject(ev.To), crypto.HashBytes([]byte(ev.To))
		f.Project = r.inProject(ev.Path) || r.inProject(ev.To)
	case "connect":
		f.Subject, f.Hash = r.addrSubject(ev.Addr), crypto.HashBytes([]byte(ev.Addr))
		f.Escape = r.escapeText(ev.Escape)
	case "exit":
		code := ev.Exit
		f.Exit = &code
	case "escape":
		f.Escape = r.escapeText(ev.Escape)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch ev.Op {
	case "exec":
		r.execs++
	case "write", "create", "delete":
		r.changed++
		r.written[ev.Path] = true
	case "rename":
		r.changed++
		r.written[ev.Path], r.written[ev.To] = true, true
	case "connect":
		r.conns++
	}
	if f.Escape != "" {
		r.flagged++
	}
	r.buf = append(r.buf, f)
}

func (r *agentRec) finals() []harness.Effect {
	r.mu.Lock()
	paths := make([]string, 0, len(r.written))
	for p := range r.written {
		paths = append(paths, p)
	}
	r.mu.Unlock()
	sort.Strings(paths)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	out := make([]harness.Effect, 0, len(paths))
	for _, p := range paths {
		after := "deleted"
		if fi, err := os.Lstat(p); err == nil {
			after = finalHash(p, fi)
		}
		out = append(out, harness.Effect{At: now, Op: "final", Subject: r.pathSubject(p), Hash: crypto.HashBytes([]byte(p)),
			After: after, Project: r.inProject(p)})
	}
	return out
}

func finalHash(path string, fi os.FileInfo) string {
	switch {
	case fi.IsDir():
		return "directory"
	case !fi.Mode().IsRegular():
		return "special"
	case fi.Size() > 16<<20:
		return "size:" + strconv.FormatInt(fi.Size(), 10)
	}
	h, err := crypto.HashFile(path)
	if err != nil {
		return ""
	}
	return h
}

func (r *agentRec) inProject(path string) bool {
	rel, err := filepath.Rel(r.project, path)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false
	}
	top := strings.SplitN(rel, string(filepath.Separator), 2)[0]
	return top != session.DirName && top != ".claude" && top != ".git" && !strings.Contains(rel, "__pycache__")
}

func (r *agentRec) pathSubject(path string) string {
	if r.level == provenance.Redacted {
		return ""
	}
	if rel, err := filepath.Rel(r.project, path); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return path
}

func (r *agentRec) execSubject(argv []string) string {
	if r.level == provenance.Redacted {
		return filepath.Base(argv[0])
	}
	return strings.Join(argv, " ")
}

func (r *agentRec) addrSubject(addr string) string {
	if r.level != provenance.Redacted {
		return addr
	}
	if strings.HasPrefix(addr, "unix:") {
		return "unix socket"
	}
	host, port, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	if err != nil || ip == nil {
		return "network"
	}
	switch {
	case ip.IsLoopback():
		return "loopback:" + port
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		return "private network:" + port
	}
	return "internet:" + port
}

func (r *agentRec) escapeText(why string) string {
	if why == "" || r.level != provenance.Redacted {
		return why
	}
	if i := strings.Index(why, " ("); i >= 0 {
		return why[:i]
	}
	return why
}

func (r *agentRec) readLabels(pr *os.File) {
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		fmt.Fprintln(os.Stdout, line)
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "KV agent ")
		if !ok {
			continue
		}
		fields := map[string]string{}
		for _, kv := range strings.Fields(rest) {
			if k, v, ok := strings.Cut(kv, "="); ok {
				fields[k] = v
			}
		}
		tool := strings.ToLower(fields["tool"])
		if tool == "" {
			continue
		}
		e := harness.Entry{Actor: "agent", Type: "label." + tool, InputHash: crypto.HashBytes([]byte(line))}
		if t := fields["target"]; t != "" {
			if !filepath.IsAbs(t) {
				t = filepath.Join(r.project, t)
			}
			e.Target = crypto.HashBytes([]byte(filepath.Clean(t)))
		}
		r.commit()
		r.append(e)
	}
	pr.Close()
}

func telemetrySummary(s *harness.RunSummary, samples []session.HardwareSample) {
	s.Samples = len(samples)
	var gpuSum float64
	var gpuN int
	for _, x := range samples {
		c := x.Counters
		s.CPUTimeMS = max(s.CPUTimeMS, int64(c.CPUTimeSec*1000))
		s.PeakMemMB = max(s.PeakMemMB, int64(c.MemUsedGB*1000))
		s.GPUMemMB = max(s.GPUMemMB, int64(c.GPUMemUsedMB))
		if c.GPUUtilPct > 0 {
			gpuSum += c.GPUUtilPct
			gpuN++
		}
	}
	if gpuN > 0 {
		s.GPUUtilPct = int64(gpuSum / float64(gpuN))
	}
}

func renderAgentOverview(ov *harness.Overview) {
	c := ov.Counts
	fmt.Fprintf(out, "Recorded:    from outside by the system-call tracer (%s)\n", plural(len(ov.Runs), "run"))
	for i, r := range ov.Runs {
		exit := "?"
		if r.Exit != nil {
			exit = strconv.Itoa(*r.Exit)
		}
		fmt.Fprintf(out, "  Run %d:     %s, exit %s, %.1fs, %s", i+1, r.Command, exit, float64(r.DurationMS)/1000, plural(r.Processes, "command"))
		if r.CPUTimeMS > 0 {
			fmt.Fprintf(out, ", %.1fs CPU", float64(r.CPUTimeMS)/1000)
		}
		if r.GPUUtilPct > 0 {
			fmt.Fprintf(out, ", GPU %d%%", r.GPUUtilPct)
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "Activity:    %s, %s, %s, %s\n", plural(c["exec"], "command"),
		plural(c["write"]+c["create"]+c["delete"]+c["rename"], "file change"), plural(c["connect"], "connection"), plural(c["read"], "file read"))
	present, gone := 0, 0
	for _, f := range ov.Final {
		if f.After == "deleted" {
			gone++
		} else {
			present++
		}
	}
	if len(ov.Final) > 0 {
		fmt.Fprintf(out, "Files:       %d touched, %d still present, %d deleted\n", len(ov.Final), present, gone)
	}
	switch {
	case len(ov.Escapes) == 0 && ov.Stopped == 0:
		fmt.Fprintf(out, "Flagged:     none\n")
	default:
		fmt.Fprintf(out, "Flagged:     %d\n", len(ov.Escapes)+ov.Stopped)
		for _, f := range ov.Escapes[:min(len(ov.Escapes), 10)] {
			fmt.Fprintf(out, "  pid %d %s\n", f.PID, f.Escape)
		}
		if ov.Stopped > 0 {
			fmt.Fprintf(out, "  %d still running when the agent exited, stopped\n", ov.Stopped)
		}
	}
	if ov.Labels > 0 {
		fmt.Fprintf(out, "Labels:      %d from the agent, %d checked, %d with no matching effect\n", ov.Labels, ov.Checked, len(ov.Unmatched))
		for _, e := range ov.Unmatched[:min(len(ov.Unmatched), 10)] {
			fmt.Fprintf(out, "  entry %d (%s) has no matching effect\n", e.Index, e.Type)
		}
		if len(ov.Unlabeled) > 0 {
			fmt.Fprintf(out, "Unlabeled:   %s in the project with no label\n", plural(len(ov.Unlabeled), "file change"))
			for _, f := range ov.Unlabeled[:min(len(ov.Unlabeled), 10)] {
				if f.Subject != "" {
					fmt.Fprintf(out, "  %s %s\n", f.Op, f.Subject)
				}
			}
		}
	}
	fmt.Fprintf(out, "Actions:\n")
	for _, a := range ov.Actions[:min(len(ov.Actions), 15)] {
		name := a.Command
		if a.InProcess {
			name = "(the agent itself)"
		}
		if name == "" {
			name = fmt.Sprintf("pid %d", a.PID)
		}
		var parts []string
		for _, op := range []string{"exec", "write", "create", "rename", "delete", "read", "connect"} {
			if n := a.Counts[op]; n > 0 && !(op == "exec" && n == 1 && !a.InProcess) {
				parts = append(parts, fmt.Sprintf("%s %d", op, n))
			}
		}
		if a.Exit != nil {
			parts = append(parts, fmt.Sprintf("exit %d", *a.Exit))
		}
		fmt.Fprintf(out, "  %s  %s\n", fitText(name, 60), strings.Join(parts, ", "))
	}
	if n := len(ov.Actions) - 15; n > 0 {
		fmt.Fprintf(out, "  and %d more\n", n)
	}
}

func fitText(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
