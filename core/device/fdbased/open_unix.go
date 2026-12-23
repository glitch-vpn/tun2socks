//go:build unix && !linux

package fdbased

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"
)

func open(fd int, mtu uint32, offset int) (device.Device, error) {
	f := &FD{fd: fd, mtu: mtu}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("set nonblocking: %w", err)
	}
	// A failed open leaves the caller responsible for closing fd.
	rw := &struct{ *os.File }{}
	ep, err := iobased.New(rw, mtu, offset)
	if err != nil {
		return nil, fmt.Errorf("create endpoint: %w", err)
	}
	f.file = os.NewFile(uintptr(fd), f.Name())
	rw.File = f.file
	f.LinkEndpoint = ep

	return f, nil
}
