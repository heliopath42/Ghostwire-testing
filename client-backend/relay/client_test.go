package relay

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func TestClientFramesBidirectionalPacketsAndCloses(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	client := &Client{conn: clientSide, reader: bufio.NewReader(clientSide)}
	defer client.Close()
	packet := append([]byte{4, 0, 0, 0}, make([]byte, 32)...)
	serverDone := make(chan error, 1)
	go func() {
		var h [4]byte
		if _, err := io.ReadFull(serverSide, h[:]); err != nil {
			serverDone <- err
			return
		}
		n := binary.BigEndian.Uint32(h[:])
		got := make([]byte, n)
		if _, err := io.ReadFull(serverSide, got); err != nil {
			serverDone <- err
			return
		}
		if string(got) != string(packet) {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		serverDone <- nil
	}()
	if err := client.WritePacket(packet); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	go func() {
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(len(packet)))
		_, _ = serverSide.Write(h[:])
		_, _ = serverSide.Write(packet)
	}()
	got, err := client.ReadPacket()
	if err != nil || string(got) != string(packet) {
		t.Fatalf("ReadPacket()=%x err=%v", got, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if !client.Closed() {
		t.Fatal("client should report closed")
	}
	_ = serverSide.Close()
}

func TestClientRejectsOversizePacketBeforeSending(t *testing.T) {
	a, b := net.Pipe()
	c := &Client{conn: a, reader: bufio.NewReader(a)}
	defer b.Close()
	defer c.Close()
	if err := c.WritePacket(make([]byte, MaxPacketBytes+1)); err == nil {
		t.Fatal("accepted oversized packet")
	}
}
