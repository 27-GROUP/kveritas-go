//go:build !linux || !(amd64 || arm64)

package agenttrace

func Run(argv []string, cfg Config) (int, error) { return -1, ErrUnsupported }

func Shim(args []string) error { return ErrUnsupported }
