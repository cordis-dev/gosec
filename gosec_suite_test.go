package gosec_test

import (
	"os"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/securego/gosec/v2/testutils"
)

func TestGosec(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "gosec Suite")
}

// directLoadCache holds the dependency type data that the specs loading packages
// directly share, so the standard library is type-checked once per run.
var directLoadCache string

var _ = BeforeSuite(func() {
	var err error
	directLoadCache, err = os.MkdirTemp("", "gosec-direct-load")
	Expect(err).ShouldNot(HaveOccurred())
	testutils.DirectLoadCache = directLoadCache
})

var _ = AfterSuite(func() {
	testutils.DirectLoadCache = ""
	Expect(os.RemoveAll(directLoadCache)).Should(Succeed())
})
