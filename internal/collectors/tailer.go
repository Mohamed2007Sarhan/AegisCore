package collectors

import (
	"bufio"
	"context"
	"crypto/md5"
	"fmt"
	"io"
	"io/ioutil"
	"os"
	"sync"
	"time"
)

// LineConsumer is a callback function that processes each read log line.
type LineConsumer func(line string)

// FileTailer handles stateful tailing with offset tracking and sliding window deduplication.
type FileTailer struct {
	filePath   string
	offsetPath string
	mu         sync.Mutex
	dupCache   map[string]time.Time
	cacheLimit int
}

// NewFileTailer creates a new stateful FileTailer.
func NewFileTailer(filePath string) *FileTailer {
	return &FileTailer{
		filePath:   filePath,
		offsetPath: filePath + ".offset",
		dupCache:   make(map[string]time.Time),
		cacheLimit: 5000,
	}
}

// Tail starts reading from the file, updating offsets and filtering duplicates.
func (t *FileTailer) Tail(ctx context.Context, consume LineConsumer, pollInterval time.Duration) {
	var file *os.File
	var lastSize int64
	var offset int64

	// Load offset from file if it exists
	if data, err := ioutil.ReadFile(t.offsetPath); err == nil {
		fmt.Sscanf(string(data), "%d", &offset)
	}

	openFile := func() bool {
		var err error
		file, err = os.Open(t.filePath)
		if err != nil {
			return false
		}

		info, err := file.Stat()
		if err != nil {
			file.Close()
			return false
		}

		lastSize = info.Size()

		// Seek to the saved offset or the end of the file if offset is invalid
		if offset > lastSize {
			offset = lastSize
		}
		_, err = file.Seek(offset, io.SeekStart)
		if err != nil {
			file.Close()
			return false
		}

		return true
	}

	// Wait for file presence
	for !openFile() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
	defer file.Close()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	reader := bufio.NewReader(file)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			info, err := os.Stat(t.filePath)
			if err != nil {
				continue
			}

			currSize := info.Size()

			if currSize < lastSize {
				// File was truncated or rotated
				file.Close()
				offset = 0
				if openFile() {
					reader = bufio.NewReader(file)
				}
				continue
			}

			if currSize > lastSize {
				for {
					line, err := reader.ReadString('\n')
					if len(line) > 0 {
						// Strip newline characters
						if line[len(line)-1] == '\n' {
							line = line[:len(line)-1]
						}
						if len(line) > 0 && line[len(line)-1] == '\r' {
							line = line[:len(line)-1]
						}

						if len(line) > 0 {
							// Filter duplicates
							hash := t.computeHash(line)
							if !t.isDuplicate(hash) {
								consume(line)
							}
						}
					}

					// Update current seek offset
					newOffset, seekErr := file.Seek(0, io.SeekCurrent)
					if seekErr == nil {
						offset = newOffset - int64(reader.Buffered())
						t.saveOffset(offset)
					}

					if err != nil {
						break
					}
				}
				lastSize = currSize
			}

			// Clean expired cache items
			t.cleanCache()
		}
	}
}

func (t *FileTailer) computeHash(line string) string {
	hasher := md5.New()
	hasher.Write([]byte(line))
	return fmt.Sprintf("%x", hasher.Sum(nil))
}

func (t *FileTailer) isDuplicate(hash string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, exists := t.dupCache[hash]; exists {
		return true
	}

	// Cap cache size
	if len(t.dupCache) >= t.cacheLimit {
		// Remove one item arbitrarily
		for k := range t.dupCache {
			delete(t.dupCache, k)
			break
		}
	}

	t.dupCache[hash] = time.Now()
	return false
}

func (t *FileTailer) cleanCache() {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	for k, v := range t.dupCache {
		if now.Sub(v) > 5*time.Minute {
			delete(t.dupCache, k)
		}
	}
}

func (t *FileTailer) saveOffset(offset int64) {
	_ = ioutil.WriteFile(t.offsetPath, []byte(fmt.Sprintf("%d", offset)), 0644)
}
