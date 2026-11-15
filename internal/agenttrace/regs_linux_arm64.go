//go:build linux && arm64

package agenttrace

import (
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	nativeArch   = unix.AUDIT_ARCH_AARCH64
	hasX32       = false
	sysOpen      = -2
	sysCreat     = -3
	sysUnlink    = -4
	sysRename    = -5
	sysOpenat    = 56
	sysOpenat2   = 437
	sysUnlinkat  = 35
	sysRenameat  = 38
	sysRenameat2 = 276
	sysConnect   = 203
	sysPtrace    = 117
	sysVMWrite   = 271
)

func readCall(tid int) (call, error) {
	var r syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(tid, &r); err != nil {
		return call{}, err
	}
	return call{nr: int64(r.Regs[8]), args: [6]uint64{r.Regs[0], r.Regs[1], r.Regs[2], r.Regs[3], r.Regs[4], r.Regs[5]},
		native: r.Pstate&0x10 == 0}, nil
}

func readRet(tid int) (int64, error) {
	var r syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(tid, &r); err != nil {
		return 0, err
	}
	return int64(r.Regs[0]), nil
}
