package directload

import (
	"encoding/gob"
	"io"
	"path/filepath"
	"sync"
)

type listing struct {
	Name    string
	Files   []string
	Imports []string
	Err     string
}

// listingBundle keeps the listings of every folder of one module version, or of the standard library, in one cache file.
type listingBundle struct {
	path string
	once sync.Once

	mu      sync.Mutex
	entries map[string]listing
	added   bool
}

func (ld *loader) bundleFor(n *node) (*listingBundle, string) {
	if ld.cfg.CacheDir == "" || n.root {
		return nil, ""
	}
	id := ld.versionID(n)
	if id == "" {
		return nil, ""
	}
	base := filepath.Join(ld.resolver.goroot, "src")
	if !n.std {
		base = n.module.dir
	}
	rel, err := filepath.Rel(base, n.dir)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, ""
	}

	ld.mu.Lock()
	defer ld.mu.Unlock()
	b, ok := ld.bundles[id]
	if !ok {
		key := ld.hashKey("listings", id)
		b = &listingBundle{path: CacheFile(ld.cfg.CacheDir, listFolder, key)}
		ld.bundles[id] = b
	}
	return b, filepath.ToSlash(rel)
}

func (b *listingBundle) get(rel string) (listing, bool) {
	b.once.Do(b.read)
	b.mu.Lock()
	defer b.mu.Unlock()
	l, ok := b.entries[rel]
	return l, ok
}

func (b *listingBundle) put(rel string, l listing) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries[rel] = l
	b.added = true
}

func (b *listingBundle) read() {
	if !ReadCache(b.path, &b.entries) {
		b.entries = make(map[string]listing)
	}
}

// writeBundles saves the bundles that gained listings in this run, a few at a time.
func (ld *loader) writeBundles() {
	var wg sync.WaitGroup
	for _, b := range ld.bundles {
		if !b.added {
			continue
		}
		ld.sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-ld.sem }()
			WriteAtomic(b.path, func(w io.Writer) error { return gob.NewEncoder(w).Encode(b.entries) })
		})
	}
	wg.Wait()
}
