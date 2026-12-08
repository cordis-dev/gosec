package gosec_test

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/securego/gosec/v2"
)

var _ = Describe("ListedGoFiles", func() {
	var base, root, secret string
	logger := log.New(io.Discard, "", 0)

	write := func(path string) {
		Expect(os.MkdirAll(filepath.Dir(path), 0o750)).To(Succeed())
		Expect(os.WriteFile(path, []byte("package x\n"), 0o600)).To(Succeed())
	}
	listedGoFiles := func(tests bool, listed ...string) []string {
		pathsFile := filepath.Join(base, "paths.bin")
		Expect(os.WriteFile(pathsFile, []byte(strings.Join(listed, "\x00")+"\x00"), 0o600)).To(Succeed())
		files, err := gosec.ListedGoFiles(pathsFile, root, gosec.ExcludedDirsRegExp([]string{"vendor", `\.git/`}), tests, logger)
		Expect(err).NotTo(HaveOccurred())
		return files
	}

	BeforeEach(func() {
		base = GinkgoT().TempDir()
		root = filepath.Join(base, "repo")
		secret = filepath.Join(base, "outside", "secret.go")
		write(secret)
		for _, name := range []string{"a.go", "a_test.go", "dir/b.go", "vendor/v/c.go", ".git/d.go", "testdata/e.go", "dir/testdata/f.go", "testdata.go", "vendor.go", "notes.txt", "unlisted.go"} {
			write(filepath.Join(root, name))
		}
	})

	It("returns only listed Go files inside the root that are not excluded", func() {
		files := listedGoFiles(false,
			"a.go", "a.go", "a_test.go", filepath.Join("dir", "b.go"), filepath.Join("vendor", "v", "c.go"),
			filepath.Join(".git", "d.go"), filepath.Join("testdata", "e.go"), filepath.Join("dir", "testdata", "f.go"), "testdata.go", "vendor.go", "notes.txt", "missing.go", "dir",
			filepath.Join("..", "outside", "secret.go"), secret)

		Expect(files).To(Equal([]string{
			filepath.Join(root, "a.go"),
			filepath.Join(root, "dir", "b.go"),
			filepath.Join(root, "testdata.go"),
			filepath.Join(root, "vendor.go"),
		}))
	})

	It("keeps test files when tests are scanned", func() {
		Expect(listedGoFiles(true, "a_test.go")).To(Equal([]string{filepath.Join(root, "a_test.go")}))
	})

	It("skips links, including those leading outside the root", func() {
		if os.Symlink(secret, filepath.Join(root, "link.go")) != nil ||
			os.Symlink(filepath.Dir(secret), filepath.Join(root, "dir-link")) != nil {
			Skip("symbolic links are not available")
		}

		Expect(listedGoFiles(false, "link.go", filepath.Join("dir-link", "secret.go"))).To(BeEmpty())
	})

	It("fails when the paths file is missing", func() {
		_, err := gosec.ListedGoFiles(filepath.Join(base, "missing.bin"), root, nil, false, logger)
		Expect(err).To(HaveOccurred())
	})
})
