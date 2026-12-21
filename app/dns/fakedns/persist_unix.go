//go:build unix

package fakedns

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const (
	mapsFDEnv    = "MV_FAKEDNS_MAPS_FD" // inherited file, owned by the parent process
	mapsMaxBytes = 16 << 20
)

type fdStore struct {
	mu   sync.Mutex
	once sync.Once
	fd   int
	size int64
}

var mapStore fdStore

func (s *fdStore) open() {
	s.fd = -1
	fd, err := strconv.Atoi(os.Getenv(mapsFDEnv))
	if err != nil || fd < 3 {
		return
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return
	}
	s.fd, s.size = fd, int64(st.Size)
}

// read returns the deduplicated content. Call with mu held.
func (s *fdStore) read() []mapEntry {
	buf := make([]byte, s.size)
	n := 0
	for n < len(buf) {
		r, err := syscall.Pread(s.fd, buf[n:], int64(n))
		if err != nil || r <= 0 {
			break
		}
		n += r
	}
	return latestEntries(string(buf[:n]))
}

// compact rewrites the file without superseded lines, dropping the oldest if still too big.
func (s *fdStore) compact() []mapEntry {
	entries := s.read()
	data := encodeEntries(entries)
	if len(data) > mapsMaxBytes/2 {
		cut := len(data) - mapsMaxBytes/2
		data = data[cut+strings.IndexByte(data[cut:], '\n')+1:]
		entries = latestEntries(data)
	}
	if syscall.Ftruncate(s.fd, 0) != nil {
		return entries
	}
	s.size = 0
	s.write(data)
	return entries
}

func (s *fdStore) write(data string) {
	for b := []byte(data); len(b) > 0; {
		n, err := syscall.Pwrite(s.fd, b, s.size)
		if err != nil || n <= 0 {
			return
		}
		b, s.size = b[n:], s.size+int64(n)
	}
}

func (s *fdStore) load() []mapEntry {
	s.once.Do(s.open)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fd < 0 {
		return nil
	}
	return s.compact()
}

func (s *fdStore) append(pool, domain, ip string) {
	s.once.Do(s.open)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fd < 0 || strings.ContainsAny(domain, "\t\n") {
		return
	}
	s.write(pool + "\t" + domain + "\t" + ip + "\n")
	if s.size > mapsMaxBytes {
		s.compact()
	}
}
