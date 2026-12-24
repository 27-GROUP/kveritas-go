package runner

import (
	"os"
	"strings"
)

func runEnv() []string {
	env := os.Environ()
	for _, e := range env {
		if strings.HasPrefix(e, "PYTHONUNBUFFERED=") {
			return env
		}
	}
	return append(env, "PYTHONUNBUFFERED=1")
}
