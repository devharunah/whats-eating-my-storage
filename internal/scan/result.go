package scan

import (
	"bufio"
	"compress/gzip"
	"encoding/gob"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Index builds the lookup tables that are not stored on disk.
func (r *Result) Index() {
	n := len(r.Dirs)
	r.kidStart = make([]int32, n+2)
	for i := 1; i < n; i++ {
		r.kidStart[r.Dirs[i].Parent+2]++
	}
	for i := 2; i < len(r.kidStart); i++ {
		r.kidStart[i] += r.kidStart[i-1]
	}
	r.kids = make([]int32, max(n-1, 0))
	for i := 1; i < n; i++ {
		p := r.Dirs[i].Parent + 1
		r.kids[r.kidStart[p]] = int32(i)
		r.kidStart[p]++
	}
	r.fileStart = make([]int32, n+1)
	f := 0
	for d := 0; d <= n; d++ {
		for f < len(r.Files) && int(r.Files[f].Dir) < d {
			f++
		}
		r.fileStart[d] = int32(f)
	}
}

// Children returns the folders directly inside d.
func (r *Result) Children(d int32) []int32 { return r.kids[r.kidStart[d]:r.kidStart[d+1]] }

// FilesIn returns the range of r.Files directly inside d.
func (r *Result) FilesIn(d int32) (from, to int32) { return r.fileStart[d], r.fileStart[d+1] }

// Depth is 0 for the root.
func (r *Result) Depth(d int32) int {
	n := 0
	for r.Dirs[d].Parent >= 0 {
		d = r.Dirs[d].Parent
		n++
	}
	return n
}

// Path returns the full path of folder d.
func (r *Result) Path(d int32) string {
	var parts [64]string
	names := parts[:0]
	for ; d > 0; d = r.Dirs[d].Parent {
		names = append(names, r.Dirs[d].Name)
	}
	var b strings.Builder
	b.WriteString(strings.TrimSuffix(r.Dirs[0].Name, `\`))
	for i := len(names) - 1; i >= 0; i-- {
		b.WriteByte('\\')
		b.WriteString(names[i])
	}
	if len(names) == 0 {
		return r.Dirs[0].Name
	}
	return b.String()
}

// FilePath returns the full path of file f.
func (r *Result) FilePath(f int32) string { return join(r.Path(r.Files[f].Dir), r.Files[f].Name) }

// Find returns the folder at path, or -1.
func (r *Result) Find(path string) int32 {
	root := strings.TrimSuffix(r.Dirs[0].Name, `\`)
	path = strings.TrimSuffix(path, `\`)
	if len(path) < len(root) || !strings.EqualFold(path[:len(root)], root) {
		return -1
	}
	rest := path[len(root):]
	if rest == "" {
		return 0
	}
	if rest[0] != '\\' {
		return -1
	}
	d := int32(0)
	for _, part := range strings.Split(rest[1:], `\`) {
		found := int32(-1)
		for _, k := range r.Children(d) {
			if !r.Dirs[k].Gone && strings.EqualFold(r.Dirs[k].Name, part) {
				found = k
				break
			}
		}
		if found < 0 {
			return -1
		}
		d = found
	}
	return d
}

// FindFile returns the individually kept file at path, or -1.
func (r *Result) FindFile(path string) int32 {
	d := r.Find(filepath.Dir(path))
	if d < 0 {
		return -1
	}
	from, to := r.FilesIn(d)
	for i := from; i < to; i++ {
		if !r.Files[i].Gone && strings.EqualFold(r.Files[i].Name, filepath.Base(path)) {
			return i
		}
	}
	return -1
}

// Under reports whether d is top or inside it.
func (r *Result) Under(d, top int32) bool {
	for ; d >= top; d = r.Dirs[d].Parent {
		if d == top {
			return true
		}
	}
	return false
}

// Reclaimable estimates the bytes freed by removing these folders: data that
// is also hard-linked from outside them stays on disk.
func (r *Result) Reclaimable(tops []int32) int64 {
	var sum int64
	for _, t := range tops {
		sum += r.Dirs[t].Size
	}
	inside := func(d int32) bool {
		for _, t := range tops {
			if r.Under(d, t) {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(r.Links); {
		j, all, own := i, true, int64(0)
		for ; j < len(r.Links) && r.Links[j].Set == r.Links[i].Set; j++ {
			in := inside(r.Links[j].Dir)
			all = all && in
			if r.Links[j].Owner && in {
				own = r.Links[j].Size
			}
		}
		if !all {
			sum -= own
		}
		i = j
	}
	return max(sum, 0)
}

// Remove takes a recycled folder or file out of the totals. path must have
// been found with Find or FindFile.
func (r *Result) Remove(path string) {
	if f := r.FindFile(path); f >= 0 {
		x := &r.Files[f]
		x.Gone = true
		size, shared := x.Size, int64(0)
		if x.Shared {
			size, shared = 0, x.Size
		}
		r.subtract(x.Dir, size, shared, 1)
		return
	}
	if d := r.Find(path); d > 0 {
		x := &r.Dirs[d]
		x.Gone = true
		r.subtract(x.Parent, x.Size, x.Shared, x.Files)
	}
}

func (r *Result) subtract(d int32, size, shared, files int64) {
	for ; d >= 0; d = r.Dirs[d].Parent {
		r.Dirs[d].Size -= size
		r.Dirs[d].Shared -= shared
		r.Dirs[d].Files -= files
	}
}

// IsGone reports whether folder d or any folder above it was recycled.
func (r *Result) IsGone(d int32) bool {
	for ; d >= 0; d = r.Dirs[d].Parent {
		if r.Dirs[d].Gone {
			return true
		}
	}
	return false
}

// Unreadable lists folders Windows did not let us open.
func (r *Result) Unreadable() []string {
	out := []string{}
	for i := range r.Dirs {
		if r.Dirs[i].Denied {
			out = append(out, r.Path(int32(i)))
		}
	}
	sort.Strings(out)
	return out
}

// Save writes the result to path, replacing it only once fully written.
func (r *Result) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "scan-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	z, _ := gzip.NewWriterLevel(f, gzip.BestSpeed)
	if err := gob.NewEncoder(z).Encode(r); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Load reads a result written by Save.
func Load(path string) (*Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return nil, err
	}
	r := &Result{}
	if err := gob.NewDecoder(z).Decode(r); err != nil {
		return nil, err
	}
	r.Index()
	return r, nil
}
