//go:build linux

package main

import (
	"log"
	"syscall"
)

func raiseNofileLimit() {
	var r syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &r); err != nil {
		log.Printf("[api] WARNING: Getrlimit: %v", err)
		return
	}

	want := uint64(1_048_576)
	if r.Max > 0 && r.Max < want {
		want = r.Max
	}
	r.Cur = want

	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &r); err != nil {
		log.Printf("[api] WARNING: could not raise NOFILE to %d: %v (run as root, or add LimitNOFILE=1048576 in systemd / ulimits in docker-compose)", want, err)
	} else {
		log.Printf("[api] NOFILE limit raised to %d", r.Cur)
	}
}
