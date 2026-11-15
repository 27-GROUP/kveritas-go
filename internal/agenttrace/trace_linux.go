//go:build linux && (amd64 || arm64)

package agenttrace

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/Mamadou2727/kveritas-go/internal/crypto"
	"golang.org/x/sys/unix"
)

const (
	shimEnv    = "KVERITAS_AGENT_SHIM"
	hashLimit  = 16 << 20
	writeFlags = unix.O_WRONLY | unix.O_RDWR | unix.O_CREAT | unix.O_TRUNC
	atFDCWD    = -100
	reapAfter  = 3 * time.Second
)

var readNoise = []string{"/node_modules/", "/site-packages/", "/dist-packages/", "/__pycache__/", "/.git/", "/.cache/",
	"/.npm/", "/.nvm/", "/.rustup/", "/.cargo/", "/go/pkg/", "/.venv/", "/venv/", "/.local/lib/", "/.local/share/", "/.vscode-server/",
	"/lib/python", "/miniforge3/", "/miniconda3/", "/anaconda3/", "/.conda/", "/.pyenv/", "/.bun/", "/.deno/"}

type call struct {
	nr     int64
	args   [6]uint64
	native bool
}

type pending struct {
	ev  Event
	key string
}

type thread struct {
	tgid  int
	fresh bool
	pend  *pending
}

type tracer struct {
	cfg     Config
	root    int
	threads map[int]*thread
	mu      sync.Mutex
	procs   map[int]int
	execd   map[int]bool
	hashed  map[string]bool
	seen    map[string]bool
}

func Run(argv []string, cfg Config) (int, error) {
	if len(argv) == 0 {
		return -1, fmt.Errorf("no command specified")
	}
	self, err := os.Executable()
	if err != nil {
		return -1, err
	}
	// ptrace requests must come from the thread that started the tracee.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command(self, append([]string{ShimArg, "--"}, argv...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = cfg.Stdin, cfg.Stdout, cfg.Stderr
	mode := "writes"
	if cfg.Reads {
		mode = "reads"
	}
	cmd.Env = append(append([]string{}, cfg.Env...), shimEnv+"="+mode)
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		return -1, err
	}
	t := &tracer{cfg: cfg, root: cmd.Process.Pid, threads: map[int]*thread{}, procs: map[int]int{},
		execd: map[int]bool{}, hashed: map[string]bool{}, seen: map[string]bool{}}
	return t.loop()
}

func (t *tracer) loop() (int, error) {
	var ws unix.WaitStatus
	if _, err := unix.Wait4(t.root, &ws, unix.WALL, nil); err != nil {
		return -1, err
	}
	if !ws.Stopped() {
		return ws.ExitStatus(), fmt.Errorf("the agent exited before tracing started")
	}
	opts := unix.PTRACE_O_TRACESECCOMP | unix.PTRACE_O_TRACEFORK | unix.PTRACE_O_TRACEVFORK | unix.PTRACE_O_TRACECLONE |
		unix.PTRACE_O_TRACEEXEC | unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_EXITKILL
	if err := unix.PtraceSetOptions(t.root, opts); err != nil {
		_ = unix.Kill(t.root, unix.SIGKILL)
		return -1, fmt.Errorf("cannot trace the agent: %w", err)
	}
	t.threads[t.root] = &thread{tgid: t.root}
	t.setProc(t.root, os.Getpid())
	if t.cfg.Started != nil {
		t.cfg.Started(t.root)
	}
	_ = unix.PtraceCont(t.root, 0)

	exit, rootDone := -1, false
	for {
		tid, err := unix.Wait4(-1, &ws, unix.WALL, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			break
		}
		switch {
		case ws.Exited() || ws.Signaled():
			code := ws.ExitStatus()
			if ws.Signaled() {
				code = 128 + int(ws.Signal())
			}
			t.gone(tid, code)
			if tid == t.root && !rootDone {
				exit, rootDone = code, true
				go t.reap()
			}
		case ws.Stopped():
			t.stopped(tid, ws)
		}
	}
	return exit, nil
}

func (t *tracer) stopped(tid int, ws unix.WaitStatus) {
	sig := ws.StopSignal()
	th := t.threads[tid]
	if th == nil {
		th = t.adopt(tid)
		if sig == unix.SIGSTOP {
			_ = unix.PtraceCont(tid, 0)
			return
		}
	}
	switch {
	case sig == unix.SIGTRAP|0x80:
		t.exitStop(tid, th)
		_ = unix.PtraceCont(tid, 0)
	case sig == unix.SIGTRAP && ws.TrapCause() > 0:
		switch cause := ws.TrapCause(); cause {
		case unix.PTRACE_EVENT_SECCOMP:
			if t.enter(tid, th) {
				_ = unix.PtraceSyscall(tid, 0)
				return
			}
		case unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_VFORK, unix.PTRACE_EVENT_CLONE:
			if msg, err := unix.PtraceGetEventMsg(tid); err == nil {
				t.spawn(int(msg), th, cause)
			}
		case unix.PTRACE_EVENT_EXEC:
			t.exec(th.tgid)
		}
		_ = unix.PtraceCont(tid, 0)
	case sig == unix.SIGSTOP && th.fresh:
		th.fresh = false
		_ = unix.PtraceCont(tid, 0)
	case th.pend != nil:
		_ = unix.PtraceSyscall(tid, int(sig))
	default:
		_ = unix.PtraceCont(tid, int(sig))
	}
}

func (t *tracer) adopt(tid int) *thread {
	tgid, ppid := procStatus(tid)
	if tgid == 0 {
		tgid = tid
	}
	th := &thread{tgid: tgid}
	t.threads[tid] = th
	if tgid == tid && t.ppid(tid) == 0 {
		t.setProc(tid, ppid)
	}
	return th
}

func (t *tracer) spawn(child int, parent *thread, cause int) {
	if t.threads[child] != nil {
		return
	}
	tgid := child
	if cause == unix.PTRACE_EVENT_CLONE {
		if g, _ := procStatus(child); g > 0 {
			tgid = g
		}
	}
	t.threads[child] = &thread{tgid: tgid, fresh: true}
	if tgid == child {
		t.setProc(child, parent.tgid)
	}
}

func (t *tracer) exec(pid int) {
	argv := cmdline(pid)
	exe, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	t.mu.Lock()
	t.execd[pid] = true
	t.mu.Unlock()
	t.emit(Event{PID: pid, Op: "exec", Path: exe, Argv: argv})
}

func (t *tracer) gone(tid, code int) {
	th := t.threads[tid]
	delete(t.threads, tid)
	if th == nil || th.tgid != tid {
		return
	}
	t.mu.Lock()
	execd := t.execd[tid]
	t.mu.Unlock()
	if execd {
		t.emit(Event{PID: tid, Op: "exit", Exit: code})
	}
	t.mu.Lock()
	delete(t.procs, tid)
	delete(t.execd, tid)
	t.mu.Unlock()
}

func (t *tracer) reap() {
	time.Sleep(reapAfter)
	t.mu.Lock()
	left := make([]int, 0, len(t.procs))
	for pid := range t.procs {
		left = append(left, pid)
	}
	t.mu.Unlock()
	for _, pid := range left {
		if unix.Kill(pid, unix.SIGKILL) == nil {
			t.emit(Event{PID: pid, Op: "stopped"})
		}
	}
}

func (t *tracer) setProc(pid, ppid int) {
	t.mu.Lock()
	t.procs[pid] = ppid
	t.mu.Unlock()
}

func (t *tracer) ppid(pid int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.procs[pid]
}

func (t *tracer) emit(ev Event) {
	ev.At = time.Now().UTC()
	if ev.PPID == 0 {
		ev.PPID = t.ppid(ev.PID)
	}
	if t.cfg.OnEvent != nil {
		t.cfg.OnEvent(ev)
	}
}

func (t *tracer) escape(pid int, why string) {
	key := fmt.Sprintf("e%d:%s", pid, why)
	if t.seen[key] {
		return
	}
	t.seen[key] = true
	t.emit(Event{PID: pid, Op: "escape", Escape: why})
}

func (t *tracer) enter(tid int, th *thread) bool {
	c, err := readCall(tid)
	if err != nil {
		return false
	}
	pid := th.tgid
	if !c.native {
		t.escape(pid, "used a non-native system call interface")
		return false
	}
	a := c.args
	switch c.nr {
	case sysPtrace, sysVMWrite:
		t.escape(pid, "tried to control another process")
	case sysOpen:
		return t.open(tid, th, atFDCWD, a[0], a[1])
	case sysCreat:
		return t.open(tid, th, atFDCWD, a[0], unix.O_CREAT|unix.O_WRONLY|unix.O_TRUNC)
	case sysOpenat:
		return t.open(tid, th, int(int32(a[0])), a[1], a[2])
	case sysOpenat2:
		how := readMem(tid, a[2], 8)
		if len(how) < 8 {
			return false
		}
		return t.open(tid, th, int(int32(a[0])), a[1], binary.LittleEndian.Uint64(how))
	case sysUnlink:
		return t.remove(tid, th, atFDCWD, a[0], 0)
	case sysUnlinkat:
		return t.remove(tid, th, int(int32(a[0])), a[1], a[2])
	case sysRename:
		return t.rename(tid, th, atFDCWD, a[0], atFDCWD, a[1])
	case sysRenameat, sysRenameat2:
		return t.rename(tid, th, int(int32(a[0])), a[1], int(int32(a[2])), a[3])
	case sysConnect:
		return t.connect(tid, th, a[1], a[2])
	}
	return false
}

func (t *tracer) exitStop(tid int, th *thread) {
	p := th.pend
	th.pend = nil
	if p == nil {
		return
	}
	ret, err := readRet(tid)
	if err != nil || (ret < 0 && !(p.ev.Op == "connect" && ret == -int64(unix.EINPROGRESS))) {
		return
	}
	t.seen[p.key] = true
	if p.ev.Op == "connect" {
		p.ev.Escape = t.outside(p.ev.Addr)
	}
	t.emit(p.ev)
}

func (t *tracer) open(tid int, th *thread, dirfd int, ptr, flags uint64) bool {
	path := t.resolve(tid, dirfd, readString(tid, ptr))
	if path == "" || t.skip(path) {
		return false
	}
	if flags&writeFlags == 0 {
		key := "r" + path
		if !t.cfg.Reads || flags&unix.O_DIRECTORY != 0 || t.seen[key] || !t.readWorthy(path) {
			return false
		}
		th.pend = &pending{ev: Event{PID: th.tgid, Op: "read", Path: path}, key: key}
		return true
	}
	key := fmt.Sprintf("w%d:%s", th.tgid, path)
	if t.seen[key] {
		return false
	}
	op, before := "write", ""
	fi, err := os.Stat(path)
	switch {
	case err != nil && flags&unix.O_CREAT != 0:
		op = "create"
	case err != nil || !fi.Mode().IsRegular():
		return false
	default:
		before = t.before(path, fi)
	}
	th.pend = &pending{ev: Event{PID: th.tgid, Op: op, Path: path, Before: before}, key: key}
	return true
}

func (t *tracer) remove(tid int, th *thread, dirfd int, ptr, flags uint64) bool {
	if flags&unix.AT_REMOVEDIR != 0 {
		return false
	}
	path := t.resolve(tid, dirfd, readString(tid, ptr))
	if path == "" || t.skip(path) {
		return false
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.IsDir() {
		return false
	}
	th.pend = &pending{ev: Event{PID: th.tgid, Op: "delete", Path: path, Before: contentHash(path, fi)},
		key: fmt.Sprintf("d%d:%s:%d", th.tgid, path, time.Now().UnixNano())}
	return true
}

func (t *tracer) rename(tid int, th *thread, oldfd int, oldp uint64, newfd int, newp uint64) bool {
	from := t.resolve(tid, oldfd, readString(tid, oldp))
	to := t.resolve(tid, newfd, readString(tid, newp))
	if from == "" || to == "" || (t.skip(from) && t.skip(to)) {
		return false
	}
	fi, err := os.Lstat(from)
	if err != nil || fi.IsDir() {
		return false
	}
	th.pend = &pending{ev: Event{PID: th.tgid, Op: "rename", Path: from, To: to, Before: contentHash(from, fi)},
		key: fmt.Sprintf("m%d:%s:%s:%d", th.tgid, from, to, time.Now().UnixNano())}
	return true
}

func (t *tracer) connect(tid int, th *thread, ptr, n uint64) bool {
	if n < 2 || n > 128 {
		return false
	}
	raw := readMem(tid, ptr, int(n))
	addr := sockaddr(raw)
	if addr == "" {
		return false
	}
	key := fmt.Sprintf("c%d:%s", th.tgid, addr)
	if t.seen[key] {
		return false
	}
	th.pend = &pending{ev: Event{PID: th.tgid, Op: "connect", Addr: addr}, key: key}
	return true
}

func (t *tracer) before(path string, fi os.FileInfo) string {
	if t.hashed[path] {
		return ""
	}
	t.hashed[path] = true
	return contentHash(path, fi)
}

func contentHash(path string, fi os.FileInfo) string {
	if !fi.Mode().IsRegular() {
		return ""
	}
	if fi.Size() > hashLimit {
		return "size:" + strconv.FormatInt(fi.Size(), 10)
	}
	h, err := crypto.HashFile(path)
	if err != nil {
		return ""
	}
	return h
}

func (t *tracer) resolve(tid, dirfd int, p string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	link := fmt.Sprintf("/proc/%d/fd/%d", tid, dirfd)
	if dirfd == atFDCWD {
		link = fmt.Sprintf("/proc/%d/cwd", tid)
	}
	base, err := os.Readlink(link)
	if err != nil {
		return ""
	}
	return filepath.Join(base, p)
}

func (t *tracer) skip(path string) bool {
	for _, pre := range []string{"/proc/", "/sys/", "/dev/"} {
		if strings.HasPrefix(path, pre) {
			return true
		}
	}
	for _, pre := range t.cfg.Skip {
		if path == pre || strings.HasPrefix(path, pre+"/") {
			return true
		}
	}
	return false
}

func (t *tracer) readWorthy(path string) bool {
	for _, n := range readNoise {
		if strings.Contains(path, n) {
			return false
		}
	}
	home, _ := os.UserHomeDir()
	for _, root := range append([]string{home}, t.cfg.Roots...) {
		if root != "" && strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

func sockaddr(raw []byte) string {
	if len(raw) < 2 {
		return ""
	}
	switch binary.LittleEndian.Uint16(raw) {
	case unix.AF_INET:
		if len(raw) >= 8 {
			return net.JoinHostPort(net.IP(raw[4:8]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(raw[2:4]))))
		}
	case unix.AF_INET6:
		if len(raw) >= 24 {
			return net.JoinHostPort(net.IP(raw[8:24]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(raw[2:4]))))
		}
	case unix.AF_UNIX:
		p := raw[2:]
		if len(p) > 0 && p[0] == 0 {
			return "unix:@" + string(bytes.TrimRight(p[1:], "\x00"))
		}
		if i := bytes.IndexByte(p, 0); i >= 0 {
			p = p[:i]
		}
		if len(p) > 0 {
			return "unix:" + string(p)
		}
	}
	return ""
}

func (t *tracer) outside(addr string) string {
	var inodes []string
	if path, ok := strings.CutPrefix(addr, "unix:"); ok {
		inodes = unixListeners(path)
	} else {
		host, port, err := net.SplitHostPort(addr)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() || port == "53" {
			return ""
		}
		inodes = inetListeners(port)
	}
	if len(inodes) == 0 || t.ownsAny(inodes) {
		return ""
	}
	return "connected to a process outside the session (" + addr + ")"
}

func (t *tracer) ownsAny(inodes []string) bool {
	want := map[string]bool{}
	for _, ino := range inodes {
		want["socket:["+ino+"]"] = true
	}
	t.mu.Lock()
	pids := make([]int, 0, len(t.procs))
	for pid := range t.procs {
		pids = append(pids, pid)
	}
	t.mu.Unlock()
	for _, pid := range pids {
		dir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if l, err := os.Readlink(dir + "/" + fd.Name()); err == nil && want[l] {
				return true
			}
		}
	}
	return false
}

func unixListeners(path string) []string {
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) >= 8 && fl[7] == path && fl[3] == "00010000" {
			out = append(out, fl[6])
		}
	}
	return out
}

func inetListeners(port string) []string {
	p, err := strconv.Atoi(port)
	if err != nil {
		return nil
	}
	want := fmt.Sprintf("%04X", p)
	var out []string
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile("/proc/net/" + name)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fl := strings.Fields(line)
			if len(fl) < 10 || !strings.HasSuffix(fl[1], ":"+want) {
				continue
			}
			if (strings.HasPrefix(name, "tcp") && fl[3] == "0A") || (strings.HasPrefix(name, "udp") && fl[3] == "07") {
				out = append(out, fl[9])
			}
		}
	}
	return out
}

func procStatus(tid int) (tgid, ppid int) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "Tgid:"); ok {
			tgid, _ = strconv.Atoi(strings.TrimSpace(v))
		}
		if v, ok := strings.CutPrefix(line, "PPid:"); ok {
			ppid, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return tgid, ppid
}

func cmdline(pid int) []string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(raw) == 0 {
		return nil
	}
	return strings.Split(string(bytes.TrimRight(raw, "\x00")), "\x00")
}

func readMem(pid int, addr uint64, n int) []byte {
	if n <= 0 || addr == 0 {
		return nil
	}
	buf := make([]byte, n)
	local := []unix.Iovec{{Base: &buf[0]}}
	local[0].SetLen(n)
	remote := []unix.RemoteIovec{{Base: uintptr(addr), Len: n}}
	got, err := unix.ProcessVMReadv(pid, local, remote, 0)
	if err != nil || got <= 0 {
		return nil
	}
	return buf[:got]
}

func readString(pid int, addr uint64) string {
	var out []byte
	for len(out) < 4096 {
		chunk := min(512, 4096-int(addr%4096))
		b := readMem(pid, addr, chunk)
		if b == nil {
			break
		}
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return string(append(out, b[:i]...))
		}
		out = append(out, b...)
		addr += uint64(len(b))
	}
	return string(out)
}

func Shim(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("no command specified")
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return fmt.Errorf("%s: command not found", args[0])
	}
	reads := os.Getenv(shimEnv) == "reads"
	env := make([]string, 0, len(os.Environ()))
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, shimEnv+"=") {
			env = append(env, e)
		}
	}
	// The filter binds this thread, and exec carries it into the agent and every child; it cannot be removed.
	runtime.LockOSThread()
	prog := filterProgram(reads)
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&fprog)), 0, 0); err != nil {
		return fmt.Errorf("seccomp filter: %w", err)
	}
	return syscall.Exec(path, args, env)
}

func filterProgram(reads bool) []unix.SockFilter {
	const (
		ld    = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq   = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge   = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		jset  = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret   = unix.BPF_RET | unix.BPF_K
		allow = unix.SECCOMP_RET_ALLOW
		trace = unix.SECCOMP_RET_TRACE
	)
	always := []int64{sysOpenat2, sysUnlinkat, sysRenameat, sysRenameat2, sysConnect, sysPtrace, sysVMWrite, sysCreat, sysUnlink, sysRename}
	type openArg struct {
		nr  int64
		arg uint32
	}
	opens := []openArg{{sysOpenat, 2}, {sysOpen, 1}}
	if reads {
		always = append(always, sysOpenat, sysOpen)
		opens = nil
	}

	var p []unix.SockFilter
	type jump struct {
		at   int
		t, f string
	}
	var jumps []jump
	labels := map[string]int{}
	add := func(code uint16, k uint32) { p = append(p, unix.SockFilter{Code: code, K: k}) }
	addJ := func(code uint16, k uint32, t, f string) {
		jumps = append(jumps, jump{len(p), t, f})
		add(code, k)
	}

	add(ld, 4)
	addJ(jeq, nativeArch, "", "trace")
	add(ld, 0)
	if hasX32 {
		addJ(jge, 0x40000000, "trace", "")
	}
	for _, nr := range always {
		if nr >= 0 {
			addJ(jeq, uint32(nr), "trace", "")
		}
	}
	for i, o := range opens {
		if o.nr >= 0 {
			addJ(jeq, uint32(o.nr), "open"+strconv.Itoa(i), "")
		}
	}
	add(ret, allow)
	for i, o := range opens {
		if o.nr < 0 {
			continue
		}
		labels["open"+strconv.Itoa(i)] = len(p)
		add(ld, 16+8*o.arg)
		addJ(jset, writeFlags, "trace", "allow")
	}
	labels["allow"] = len(p)
	add(ret, allow)
	labels["trace"] = len(p)
	add(ret, trace)
	for _, j := range jumps {
		off := func(l string) uint8 {
			if l == "" {
				return 0
			}
			return uint8(labels[l] - j.at - 1)
		}
		p[j.at].Jt, p[j.at].Jf = off(j.t), off(j.f)
	}
	return p
}
