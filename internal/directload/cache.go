package directload

import (
	"bufio"
	"compress/flate"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const exportFormat = "gosec-directload-3"

// Folders of the cache directory; TrimCache trims each of them.
const (
	typesFolder   = "types"
	listFolder    = "list"
	ResultsFolder = "results"
)

var cacheFolders = []string{typesFolder, listFolder, ResultsFolder}

// CacheFile is the path of the file with the given hex key in a folder of the cache directory.
func CacheFile(dir, folder, key string) string {
	return filepath.Join(dir, folder, key[:2], key)
}

func (ld *loader) cachePath(key string) string {
	return CacheFile(ld.cfg.CacheDir, typesFolder, key)
}

func (ld *loader) hashKey(parts ...string) string {
	h := sha256.New()
	// GOROOT's version picks every package's files through the release tags, so it is part of every key.
	for _, part := range append([]string{exportFormat, ld.cfg.Salt, runtime.Version(), ld.resolver.gorootID, ld.depCtx.GOOS, ld.depCtx.GOARCH, strings.Join(ld.cfg.BuildTags, ",")}, parts...) {
		fmt.Fprintln(h, part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func hashFiles(files []string) string {
	h := sha256.New()
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304
		if err != nil {
			return ""
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(h, "%s %x\n", filepath.Base(file), sum)
	}
	return "content " + hex.EncodeToString(h.Sum(nil))
}

func (ld *loader) cacheExists(key string) bool {
	path := ld.cachePath(key)
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	MarkUsed(path, info)
	return true
}

func (ld *loader) readExport(key string) ([]byte, error) {
	path := ld.cachePath(key)
	f, err := os.Open(path) // #nosec G304
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	MarkUsed(path, info)
	r := flate.NewReader(bufio.NewReader(f))
	defer r.Close()
	return io.ReadAll(r)
}

var flateWriters = sync.Pool{New: func() any {
	zw, _ := flate.NewWriter(nil, flate.BestSpeed)
	return zw
}}

func (ld *loader) writeExport(key string, data []byte) {
	WriteAtomic(ld.cachePath(key), func(w io.Writer) error {
		zw := flateWriters.Get().(*flate.Writer)
		defer flateWriters.Put(zw)
		zw.Reset(w)
		if _, err := zw.Write(data); err != nil {
			return err
		}
		return zw.Close()
	})
}

// ReadCache decodes the gob-encoded cache file at path into v and marks the file used.
func ReadCache(path string, v any) bool {
	f, err := os.Open(path) // #nosec G304
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false
	}
	if gob.NewDecoder(bufio.NewReader(f)).Decode(v) != nil {
		return false
	}
	MarkUsed(path, info)
	return true
}

// WriteAtomic writes a cache file through a temporary file, so concurrent readers never see a partial one.
func WriteAtomic(path string, write func(io.Writer) error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "tmp-*")
	if err != nil {
		return
	}
	w := bufio.NewWriter(tmp)
	err = write(w)
	if err == nil {
		err = w.Flush()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
}
