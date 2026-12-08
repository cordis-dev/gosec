package directload

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	usedInterval = time.Hour
	trimInterval = time.Hour
	trimStamp    = "trimmed"
	diskBlock    = 4096
)

// MarkUsed moves a cache file's modification time forward, at most once an hour, so TrimCache keeps files that runs still read.
func MarkUsed(path string, info fs.FileInfo) {
	if now := time.Now(); now.Sub(info.ModTime()) > usedInterval {
		_ = os.Chtimes(path, now, now)
	}
}

// TrimCache deletes cache files unused for maxAge, then the least recently used ones until the cache is under 80% of maxBytes, at most once an hour.
func TrimCache(dir string, maxBytes int64, maxAge time.Duration) {
	// MarkUsed refreshes a file only once it is usedInterval old, so a shorter maxAge would delete files still in use.
	maxAge = max(maxAge, 2*usedInterval)
	stamp := filepath.Join(dir, trimStamp)
	if info, err := os.Stat(stamp); err == nil && time.Since(info.ModTime()) < trimInterval {
		return
	}
	if err := os.MkdirAll(dir, 0o750); err != nil || os.WriteFile(stamp, nil, 0o600) != nil {
		return
	}

	type entry struct {
		path string
		size int64
		used time.Time
	}
	var kept []entry
	var total int64
	now := time.Now()
	for _, folder := range cacheFolders {
		_ = filepath.WalkDir(filepath.Join(dir, folder), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			age := now.Sub(info.ModTime())
			if age > maxAge || strings.HasPrefix(d.Name(), "tmp-") && age > trimInterval {
				_ = os.Remove(path)
				return nil
			}
			size := (info.Size() + diskBlock - 1) / diskBlock * diskBlock
			kept = append(kept, entry{path, size, info.ModTime()})
			total += size
			return nil
		})
	}
	if total <= maxBytes {
		return
	}
	slices.SortFunc(kept, func(a, b entry) int { return a.used.Compare(b.used) })
	for _, e := range kept {
		if total <= maxBytes/5*4 {
			break
		}
		if os.Remove(e.path) == nil {
			total -= e.size
		}
	}
}
