package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultPort = 51234
	chunkSize   = 1400

	typHello byte = 0x00
	typData  byte = 0x01
	typFin   byte = 0x02
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: diktat <file>")
		os.Exit(1)
	}
	if err := send(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func send(path string) error {
	peer := os.Getenv("DIKTAT_PEER")
	if peer == "" {
		return fmt.Errorf("DIKTAT_PEER not set")
	}
	if !strings.Contains(peer, ":") {
		peer = fmt.Sprintf("%s:%d", peer, defaultPort)
	}

	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	conn, err := net.Dial("udp", peer)
	if err != nil {
		return err
	}
	defer conn.Close()

	name := filepath.Base(path)

	// HELLO: [type:1][name_len:2LE][name:N][file_size:8LE]
	{
		nameB := []byte(name)
		pkt := make([]byte, 1+2+len(nameB)+8)
		pkt[0] = typHello
		binary.LittleEndian.PutUint16(pkt[1:3], uint16(len(nameB)))
		copy(pkt[3:], nameB)
		binary.LittleEndian.PutUint64(pkt[3+len(nameB):], uint64(info.Size()))
		if _, err := conn.Write(pkt); err != nil {
			return fmt.Errorf("hello: %w", err)
		}
	}

	// DATA: [type:1][seq:4LE][data:N]
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha256.New()
	chunk := make([]byte, chunkSize)
	pkt := make([]byte, 1+4+chunkSize)
	pkt[0] = typData
	var seq uint32

	for {
		n, rerr := f.Read(chunk)
		if n > 0 {
			h.Write(chunk[:n])
			binary.LittleEndian.PutUint32(pkt[1:5], seq)
			copy(pkt[5:], chunk[:n])
			if _, werr := conn.Write(pkt[:5+n]); werr != nil {
				return fmt.Errorf("data: %w", werr)
			}
			seq++
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}

	// FIN: [type:1][sha256:32]
	fin := make([]byte, 1+32)
	fin[0] = typFin
	copy(fin[1:], h.Sum(nil))
	if _, err := conn.Write(fin); err != nil {
		return fmt.Errorf("fin: %w", err)
	}

	fmt.Printf("sent %s (%d bytes, %d chunks)\n", name, info.Size(), seq)
	return nil
}
