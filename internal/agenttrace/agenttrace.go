package agenttrace

import (
	"errors"
	"io"
	"time"
)

const ShimArg = "__agent-shim"

var ErrUnsupported = errors.New("kveritas agent runs on Linux (amd64, arm64) for now; macOS and Windows are planned")

type Event struct {
	At     time.Time
	PID    int
	PPID   int
	Op     string
	Path   string
	To     string
	Argv   []string
	Addr   string
	Before string
	Exit   int
	Escape string
}

type Config struct {
	Reads   bool
	Roots   []string
	Skip    []string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Env     []string
	Started func(pid int)
	OnEvent func(Event)
}
