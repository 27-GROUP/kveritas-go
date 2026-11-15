//go:build linux && (amd64 || arm64)

package agenttrace

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == ShimArg {
		if err := Shim(os.Args[3:]); err != nil {
			os.Exit(127)
		}
	}
	os.Exit(m.Run())
}

func TestRunRecordsEffects(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(keep, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var events []Event
	script := "cd " + dir + " && echo new > keep.txt && echo a > tmp && mv tmp moved && rm moved && cat keep.txt > /dev/null"
	code, err := Run([]string{"sh", "-c", script}, Config{
		Reads: true, Roots: []string{dir}, Stdout: os.Stderr, Stderr: os.Stderr, Env: os.Environ(),
		OnEvent: func(e Event) { mu.Lock(); events = append(events, e); mu.Unlock() },
	})
	if err != nil || code != 0 {
		t.Fatalf("run: code %d, %v", code, err)
	}
	seen := map[string]Event{}
	for _, e := range events {
		seen[e.Op+":"+filepath.Base(e.Path)] = e
	}
	for _, want := range []string{"write:keep.txt", "create:tmp", "rename:tmp", "delete:moved", "read:keep.txt"} {
		if _, ok := seen[want]; !ok {
			t.Errorf("missing %s in %v", want, events)
		}
	}
	if w := seen["write:keep.txt"]; w.Before == "" {
		t.Errorf("write has no content hash from before")
	}
	execs := 0
	for _, e := range events {
		if e.Op == "exec" {
			execs++
		}
	}
	if execs < 3 {
		t.Errorf("expected sh, mv, rm and cat to be recorded, got %d execs", execs)
	}
}

func TestFilterJumpsStayInside(t *testing.T) {
	for _, reads := range []bool{true, false} {
		p := filterProgram(reads)
		for i, ins := range p {
			if ins.Code&0x07 != unix.BPF_JMP {
				continue
			}
			if int(ins.Jt)+i+1 >= len(p) || int(ins.Jf)+i+1 >= len(p) {
				t.Fatalf("instruction %d jumps outside the program", i)
			}
		}
	}
}
