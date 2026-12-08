package directload_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/securego/gosec/v2/internal/directload"
)

func writeAged(t *testing.T, path string, size int, age time.Duration) {
	t.Helper()
	writeFile(t, path, string(make([]byte, size)))
	when := time.Now().Add(-age)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestTrimCacheDeletesFilesUnusedForMaxAgeAndLeftoverTempFiles(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "types", "aa", "old")
	recent := filepath.Join(dir, "results", "bb", "recent")
	leftover := filepath.Join(dir, "list", "cc", "tmp-1")
	writing := filepath.Join(dir, "list", "cc", "tmp-2")
	writeAged(t, old, 10, 8*24*time.Hour)
	writeAged(t, recent, 10, 6*24*time.Hour)
	writeAged(t, leftover, 10, 2*time.Hour)
	writeAged(t, writing, 10, time.Minute)

	directload.TrimCache(dir, 1<<30, 7*24*time.Hour)

	if exists(old) || exists(leftover) || !exists(recent) || !exists(writing) {
		t.Fatalf("old %v, leftover %v, recent %v, writing %v", exists(old), exists(leftover), exists(recent), exists(writing))
	}
}

func TestTrimCacheDeletesLeastRecentlyUsedFilesUntilUnderEightyPercentOfTheBudget(t *testing.T) {
	dir := t.TempDir()
	var files []string
	for i, name := range []string{"a", "b", "c", "d", "e"} {
		files = append(files, filepath.Join(dir, "types", "aa", name))
		writeAged(t, files[i], 4096, time.Duration(5-i)*time.Hour)
	}

	directload.TrimCache(dir, 4*4096, 7*24*time.Hour)

	for i, file := range files {
		if exists(file) != (i >= 2) {
			t.Fatalf("expected only the 3 most recently used files to stay, %s exists: %v", filepath.Base(file), exists(file))
		}
	}
}

func TestTrimCacheRunsAtMostOnceAnHour(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "types", "aa", "old")
	directload.TrimCache(dir, 1<<30, 7*24*time.Hour)
	writeAged(t, old, 10, 8*24*time.Hour)

	directload.TrimCache(dir, 1<<30, 7*24*time.Hour)

	if !exists(old) {
		t.Fatal("expected the second trim within the hour to do nothing")
	}
}

func TestMarkUsedMovesTheTimeForwardOnlyForFilesNotUsedInTheLastHour(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "stale")
	fresh := filepath.Join(dir, "fresh")
	writeAged(t, stale, 1, 2*time.Hour)
	writeAged(t, fresh, 1, 10*time.Minute)

	for _, path := range []string{stale, fresh} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		directload.MarkUsed(path, info)
	}

	staleInfo, _ := os.Stat(stale)
	freshInfo, _ := os.Stat(fresh)
	if time.Since(staleInfo.ModTime()) > time.Minute || time.Since(freshInfo.ModTime()) < 9*time.Minute {
		t.Fatalf("stale used %v ago, fresh used %v ago", time.Since(staleInfo.ModTime()), time.Since(freshInfo.ModTime()))
	}
}
