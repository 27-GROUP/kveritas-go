//go:build linux && amd64

package agenttrace

import (
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	nativeArch   = unix.AUDIT_ARCH_X86_64
	hasX32       = true
	sysOpen      = 2
	sysCreat     = 85
	sysUnlink    = 87
	sysRename    = 82
	sysOpenat    = 257
	sysOpenat2   = 437
	sysUnlinkat  = 263
	sysRenameat  = 264
	sysRenameat2 = 316
	sysConnect   = 42
	sysPtrace    = 101
	sysVMWrite   = 311
)

func readCall(tid int) (call, error) {
	var r syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(tid, &r); err != nil {
		return call{}, err
	}
	return call{nr: int64(r.Orig_rax), args: [6]uint64{r.Rdi, r.Rsi, r.Rdx, r.R10, r.R8, r.R9},
		native: r.Cs == 0x33 && r.Orig_rax&0x40000000 == 0}, nil
}

func readRet(tid int) (int64, error) {
	var r syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(tid, &r); err != nil {
		return 0, err
	}
	return int64(r.Rax), nil
}
