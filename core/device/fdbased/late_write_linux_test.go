package fdbased

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestLateWrite(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "tun")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "store")
	before := bytes.Repeat([]byte{0xa5}, 4096)
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("packet"))})
	defer pkt.DecRef()
	var list stack.PacketBufferList
	list.PushBack(pkt)
	for range 20 {
		fd, err := unix.Open(fifo, unix.O_RDWR|unix.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		dev, err := Open(strconv.Itoa(fd), 1500, 0)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := dev.WritePackets(list); n != 1 || err != nil {
			t.Fatalf("live write: %d, %v", n, err)
		}
		dev.Close()
		file, err := unix.Open(path, unix.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if file != fd {
			t.Fatalf("store got fd %d, want %d", file, fd)
		}
		dev.Close()
		if n, err := dev.WritePackets(list); n != 0 || err == nil {
			t.Errorf("late write: %d, %v", n, err)
		}
		if err := unix.Close(file); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("late write: % x", after[:16])
		}
	}
}

func TestCloseDuringWrites(t *testing.T) {
	dev, peer := openSocketPair(t)
	defer unix.Close(peer)
	dev.Attach(discardDispatcher{})
	var started, done sync.WaitGroup
	stop := make(chan struct{})
	for range 32 {
		started.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("packet"))})
			defer pkt.DecRef()
			var list stack.PacketBufferList
			list.PushBack(pkt)
			started.Done()
			for {
				select {
				case <-stop:
					// A syscall on the closed fd would also fail, with EBADF.
					n, err := dev.WritePackets(list)
					if _, closed := err.(*tcpip.ErrClosedForSend); n != 0 || !closed {
						t.Errorf("late write: %d, %T, want 0, *tcpip.ErrClosedForSend", n, err)
					}
					return
				default:
					dev.WritePackets(list)
				}
			}
		}()
	}
	started.Wait()
	dev.Close()
	close(stop)
	done.Wait()
}
