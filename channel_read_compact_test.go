package ssh3

// Regression tests for the R3 defect 6 (the checksum re-read dying with
// "connection lost"): compactToFront's two-step linearization clobbered the
// suffix's tail when the buffered window wrapped the physical ring end and
// ran more than `head` bytes past it. The frame parsed from the compacted
// window then carried bytes of a later frame, the sftp stream shifted, and
// pkg/sftp failed with "packet too long" / "sid not found". The replay below
// drives the ring exactly like NextData's sole consumer (the channel RWC)
// with variable fill granularity and requires every delivered byte to match
// the peer's payloads.

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	ssh3 "github.com/francoismichel/ssh3/message"
)

// chunkedSource feeds a scripted stream in variable-size reads, mimicking
// the QUIC stream's Read granularity (the live defect needed the fill to run
// ahead of the parse by more than the physical wrap offset).
type chunkedSource struct {
	data []byte
	off  int
	rng  *compactRng
}

func (s *chunkedSource) Read(p []byte) (int, error) {
	if s.off >= len(s.data) {
		return 0, io.EOF
	}
	n := len(p)
	if rest := len(s.data) - s.off; rest < n {
		n = rest
	}
	if s.rng != nil && n > 1 {
		if c := 1 + s.rng.intn(n); c < n {
			n = c
		}
	}
	copy(p, s.data[s.off:s.off+n])
	s.off += n
	return n, nil
}

// compactRng is a tiny deterministic PRNG: the replay must stay reproducible
// per seed.
type compactRng struct{ state uint64 }

func newCompactRng(seed uint64) *compactRng {
	return &compactRng{state: seed*6364136223846793005 + 1442695040888963407}
}

func (r *compactRng) intn(n int) int {
	r.state = r.state*6364136223846793005 + 1442695040888963407
	return int((r.state >> 33) % uint64(n))
}

// binaryFrame marshals one data frame carrying raw bytes.
func binaryFrame(dst []byte, payload []byte) []byte {
	msg := &ssh3.DataOrExtendedDataMessage{DataType: ssh3.SSH_EXTENDED_DATA_NONE, Data: string(payload)}
	buf := make([]byte, msg.Length())
	if _, err := msg.Write(buf); err != nil {
		panic(err)
	}
	return append(dst, buf...)
}

// nextHandedView drives the ring like channelImpl.NextData does for the
// channel RWC (the sole-consumer pattern) and returns the handed view.
func nextHandedView(ring *channelRecvRing) ([]byte, error) {
	for {
		ring.consume(0)
		if fr := ring.unhandedFrame(); fr != nil {
			fr.handed = true
			return fr.view[fr.off:], nil
		}
		done, err := ring.parseOne()
		if err != nil {
			return nil, err
		}
		if !done {
			if ring.free() == 0 {
				return nil, &errRecvRingFull{}
			}
			if err := ring.fill(); err != nil {
				return nil, err
			}
		}
	}
}

func TestReceiveRingCompactionPreservesBytes(t *testing.T) {
	// the live pattern: 29997-byte payloads (the sftp max-packet responses)
	// alternating with small ones, ring capacity 2x30000 — every compaction
	// wraps the physical end with the window far past its physical start
	const (
		ringCap      = 60000
		bigPayload   = 29997
		smallPayload = 2784
		cycles       = 6
	)
	big := make([]byte, bigPayload)
	small := make([]byte, smallPayload)
	var wire, want []byte
	for i := 0; i < cycles; i++ {
		rand.Read(big)
		rand.Read(small)
		wire = binaryFrame(wire, big)
		wire = binaryFrame(wire, small)
		want = append(want, big...)
		want = append(want, small...)
	}

	for seed := uint64(1); seed <= 200; seed++ {
		ring := newChannelRecvRing(&chunkedSource{data: wire, rng: newCompactRng(seed)}, ringCap)
		var got []byte
		for {
			view, err := nextHandedView(ring)
			if err != nil {
				if err == io.EOF {
					break
				}
				t.Fatalf("seed %d: NextData failed after %d bytes: %v", seed, len(got), err)
			}
			// the sftp recv loop reads the 4-byte packet length first, then
			// the body — consume in two steps like the real consumer
			step := 4
			if step > len(view) {
				step = len(view)
			}
			got = append(got, view[:step]...)
			ring.consume(step)
			got = append(got, view[step:]...)
			ring.consume(len(view) - step)
		}
		if !bytes.Equal(got, want) {
			i := 0
			for i < len(got) && got[i] == want[i] {
				i++
			}
			t.Fatalf("seed %d: the compacted window corrupted the stream at byte %d (delivered %d of %d bytes)",
				seed, i, len(got), len(want))
		}
	}
}
