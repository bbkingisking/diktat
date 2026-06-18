package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"net"
	"os"
	"time"
)

const (
	defaultPort = 51234
	chunkSize   = 1400

	typHello byte = 0x00
	typData  byte = 0x01
	typFin   byte = 0x02

	maxOOO      = 64
	idleTimeout = 30 * time.Second
)

func main() {
	if err := receive(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func receive() error {
	port := os.Getenv("DIKTAT_PORT")
	if port == "" {
		port = fmt.Sprintf("%d", defaultPort)
	}

	addr, err := net.ResolveUDPAddr("udp", ":"+port)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	conn.SetReadBuffer(8 * 1024 * 1024)
	defer conn.Close()
	fmt.Printf("listening on :%s\n", port)

	buf := make([]byte, 2048)
	var (
		f            *os.File
		tmpName      string
		finalName    string
		fileSize     uint64
		bytesWritten uint64
		h            hash.Hash
		expectedSeq  uint32
		ooo          = make(map[uint32][]byte)
		active       bool
	)

	for {
		if active {
			conn.SetReadDeadline(time.Now().Add(idleTimeout))
		} else {
			conn.SetReadDeadline(time.Time{})
		}

		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
				if active && f != nil {
					f.Close()
					os.Remove(tmpName)
					fmt.Printf("timeout: incomplete transfer of %s removed\n", finalName)
					f = nil
					active = false
					ooo = make(map[uint32][]byte)
					continue
				}
			}
			return err
		}
		if n < 1 {
			continue
		}

		switch buf[0] {
		case typHello:
			if n < 3 {
				continue
			}
			nameLen := int(binary.LittleEndian.Uint16(buf[1:3]))
			if nameLen == 0 || n < 3+nameLen+8 {
				continue
			}
			if active && f != nil {
				f.Close()
				os.Remove(tmpName)
				fmt.Printf("discarding incomplete transfer of %s\n", finalName)
			}
			finalName = string(buf[3 : 3+nameLen])
			fileSize = binary.LittleEndian.Uint64(buf[3+nameLen : 3+nameLen+8])
			tmpName = "." + finalName + ".part"
			f, err = os.Create(tmpName)
			if err != nil {
				return fmt.Errorf("create %s: %w", tmpName, err)
			}
			h = sha256.New()
			expectedSeq = 0
			bytesWritten = 0
			ooo = make(map[uint32][]byte)
			active = true
			fmt.Printf("receiving %s (%d bytes)\n", finalName, fileSize)

		case typData:
			if !active || n < 6 {
				continue
			}
			seq := binary.LittleEndian.Uint32(buf[1:5])
			data := make([]byte, n-5)
			copy(data, buf[5:n])

			if seq == expectedSeq {
				writeChunk(f, h, data, &bytesWritten)
				expectedSeq++
				for {
					d, ok := ooo[expectedSeq]
					if !ok {
						break
					}
					delete(ooo, expectedSeq)
					writeChunk(f, h, d, &bytesWritten)
					expectedSeq++
				}
			} else if seq > expectedSeq && len(ooo) < maxOOO {
				ooo[seq] = data
			}

		case typFin:
			if !active || n < 33 {
				continue
			}
			f.Close()
			f = nil
			active = false

			got := h.Sum(nil)
			want := make([]byte, 32)
			copy(want, buf[1:33])

			if err := os.Rename(tmpName, finalName); err != nil {
				return fmt.Errorf("rename: %w", err)
			}
			if bytes.Equal(got, want) {
				fmt.Printf("received %s (%d bytes) — hash OK\n", finalName, bytesWritten)
			} else {
				fmt.Printf("received %s (%d bytes) — hash MISMATCH\n", finalName, bytesWritten)
			}
			ooo = make(map[uint32][]byte)
		}
	}
}

func writeChunk(f *os.File, h hash.Hash, data []byte, written *uint64) {
	f.Write(data)
	h.Write(data)
	*written += uint64(len(data))
}
