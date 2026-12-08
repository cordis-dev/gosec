package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG601 - Implicit aliasing over range statement; the build tag keeps per-loop variables (pre-Go 1.22).
var SampleCodeG601 = []CodeSample{
	{[]string{`//go:build go1.21

package main

import "fmt"

var vector []*string
func appendVector(s *string) {
	vector = append(vector, s)
}

func printVector() {
	for _, item := range vector {
		fmt.Printf("%s", *item)
	}
	fmt.Println()
}

func foo() (int, **string, *string) {
	for _, item := range vector {
		return 0, &item, item
	}
	return 0, nil, nil
}

func main() {
	for _, item := range []string{"A", "B", "C"} {
		appendVector(&item)
	}

	printVector()

	zero, c_star, c := foo()
	fmt.Printf("%d %v %s", zero, c_star, c)
}
`}, 1, gosec.NewConfig()},
	{[]string{`//go:build go1.21

// see: github.com/securego/gosec/issues/475
package main

import (
	"fmt"
)

func main() {
	sampleMap := map[string]string{}
	sampleString := "A string"
	for sampleString, _ = range sampleMap {
		fmt.Println(sampleString)
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

import (
	"fmt"
)

type sampleStruct struct {
	name string
}

func main() {
	samples := []sampleStruct{
		{name: "a"},
		{name: "b"},
	}
	for _, sample := range samples {
		fmt.Println(sample.name)
	}
}
`}, 0, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

type sampleStruct struct {
	name string
}

func main() {
	samples := []*sampleStruct{
		{name: "a"},
		{name: "b"},
	}
	var kept []**sampleStruct
	for _, sample := range samples {
		kept = append(kept, &sample)
	}
	_ = kept
}
`}, 1, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

type sampleStruct struct {
	name string
}

func main() {
	samples := []*sampleStruct{
		{name: "a"},
		{name: "b"},
	}
	var kept []*string
	for _, sample := range samples {
		kept = append(kept, &sample.name)
	}
	_ = kept
}
`}, 0, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

type sampleStruct struct {
	name string
}

func main() {
	samples := []sampleStruct{
		{name: "a"},
		{name: "b"},
	}
	var kept []*string
	for _, sample := range samples {
		kept = append(kept, &sample.name)
	}
	_ = kept
}
`}, 1, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

type subStruct struct {
	name string
}

type sampleStruct struct {
	sub subStruct
}

func main() {
	samples := []sampleStruct{
		{sub: subStruct{name: "a"}},
		{sub: subStruct{name: "b"}},
	}
	byName := map[string]*string{}
	for _, sample := range samples {
		byName[sample.sub.name] = &sample.sub.name
	}
	_ = byName
}
`}, 1, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

type subStruct struct {
	name string
}

type sampleStruct struct {
	sub subStruct
}

func main() {
	samples := []*sampleStruct{
		{sub: subStruct{name: "a"}},
		{sub: subStruct{name: "b"}},
	}
	byName := map[string]*string{}
	for _, sample := range samples {
		byName[sample.sub.name] = &sample.sub.name
	}
	_ = byName
}
`}, 0, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

func main() {
	one, two := 1, 2
	samples := []*int{&one, &two}
	ch := make(chan **int, 2)
	for _, sample := range samples {
		ch <- &sample
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

import (
	"encoding/json"
	"fmt"
)

type store interface {
	Update(id int, s *stack) error
}

type stack struct {
	ID   int
	Name string
}

func describe(s *stack) string {
	copied := *s
	return fmt.Sprint(copied.Name, s.ID)
}

func save(db store, stacks []stack) error {
	for _, s := range stacks {
		if err := db.Update(s.ID, &s); err != nil {
			return err
		}
		fmt.Println(describe(&s), &s.Name)
		p := &s
		p.Name = "x"
		if _, err := json.Marshal(&s); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	_ = save(nil, nil)
}
`}, 0, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

type group struct {
	Name string
}

func find(groups []group, name string) *group {
	var found *group
	for _, g := range groups {
		if g.Name == name {
			found = &g
			break
		}
	}
	for _, g := range groups {
		if g.Name == name {
			return &g
		}
	}
	return found
}

func main() {
	_ = find(nil, "a")
}
`}, 0, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

type device struct {
	Driver string
}

func pick(devices []device) (*device, *device) {
	var match, other *device
	for _, d := range devices {
		if d.Driver == "nvidia" {
			match = &d
		}
	}
	for _, d := range devices {
		switch d.Driver {
		case "amd":
			other = &d
			break
		}
	}
	return match, other
}

func main() {
	_, _ = pick(nil)
}
`}, 2, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

import "sync"

type item struct {
	ID int
}

type holder struct {
	last *item
}

func process(i *item) {}

func run(items []item, h *holder) {
	var wg sync.WaitGroup
	for _, it := range items {
		wg.Add(1)
		go process(&it)
		h.last = &it
		ptr := &it
		go func() {
			defer wg.Done()
			process(ptr)
		}()
	}
	wg.Wait()
}

func main() {
	run(nil, &holder{})
}
`}, 3, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

type task struct {
	ID int
}

var registry []*task

func (t *task) Run()      {}
func (t *task) Register() { registry = append(registry, t) }
func (t *task) Size() int { return t.ID }
func (t task) Copy() task { return t }

func (task) keep(p *task, n int) { registry = append(registry, p) }

func addAll(ts ...*task) {
	for _, t := range ts {
		registry = append(registry, t)
	}
}

func schedule(tasks []task) {
	var fns []func()
	seen := map[*task]bool{}
	dst := make([]*task, 1)
	var last *task
	for _, t := range tasks {
		p1 := &t
		go p1.Run()
		(&t).Register()
		p2 := &t
		fns = append(fns, p2.Run)
		seen[&t] = true
		_ = map[*task]int{&t: 1}
		copy(dst, []*task{&t})
		addAll(&t)
		task.keep(task{}, &t, 1)
	inner:
		for i := 0; i < 2; i++ {
			last = &t
			break inner
		}
		p3 := &t
		_ = p3.Size()
		go p3.Copy()
	}
	_, _, _ = fns, seen, last
}

func main() {
	schedule(nil)
}
`}, 9, gosec.NewConfig()},
	{[]string{`//go:build go1.21

package main

import "sort"

type item struct {
	ID int
}

type group struct{}

func (group) Go(f func() error) {}

func use(*item) {}

func run(items []item, refs []*item) {
	var later []func()
	var last *item
	var g group
	for _, it := range items {
		sort.Slice(refs, func(i, j int) bool {
			use(&it)
			return refs[i].ID < refs[j].ID
		})
		func() { use(&it) }()
		later = append(later, func() { use(&it) })
		defer func() { use(&it) }()
		g.Go(func() error {
			use(&it)
			return nil
		})
		func() {
			last = &it
			return
		}()
	}
	_, _ = later, last
}

func main() {
	run(nil, nil)
}
`}, 4, gosec.NewConfig()},
}
