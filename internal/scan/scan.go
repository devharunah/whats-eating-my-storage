// Package scan reads a drive in parallel and builds a tree of folder sizes.
package scan

import (
	"context"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"storageviewer/internal/classify"
)

// MinFile is the size from which files are kept individually. Smaller ones are
// only counted in their folder, which keeps memory use reasonable.
const MinFile = 1 << 20

// Windows itself is the bottleneck: past about 8 workers they slow each other
// down (see TestWorkerCounts).
var workers = 6

// Dir is one folder. A parent always has a lower index than its children.
type Dir struct {
	Name   string
	Parent int32
	Zone   classify.Group
	Denied bool
	Gone   bool  // recycled since the scan
	Mod    int64 // unix seconds

	Size       int64 // everything below, on disk, hard links counted once
	Shared     int64 // hard-linked data below that is counted elsewhere
	Files      int64 // number of files below
	SmallSize  int64 // files directly here that are under MinFile
	SmallCount int32
}

// File is a file of at least MinFile.
type File struct {
	Name   string
	Dir    int32
	Type   classify.Group
	Shared bool // hard link whose data is counted at another path
	Gone   bool
	Size   int64 // on disk
	Mod    int64
}

// Link is one path of a file that has several (hard links).
type Link struct {
	Dir   int32
	Set   int32 // links with the same Set are the same data
	Size  int64
	Owner bool // the path the data is counted at
}

// Result is a finished scan.
type Result struct {
	Root     string
	When     time.Time
	Took     time.Duration
	Elevated bool
	Total    int64
	Free     int64

	Dirs   []Dir
	Files  []File
	Links  []Link
	Groups [classify.NumGroups]int64

	kids      []int32 // child folders, grouped by parent
	kidStart  []int32
	fileStart []int32 // Files is sorted by Dir
}

// Progress is safe to read while a scan runs.
type Progress struct {
	Files, Dirs, Bytes atomic.Int64
	Current            atomic.Value // string
}

type ref struct {
	id   uint64
	size int64
	dir  int32
	file int32 // index in the worker's files, or -1
	wk   int16
	typ  classify.Group
}

type job struct {
	path string
	dir  int32
}

type scanner struct {
	mu   sync.Mutex
	cond *sync.Cond
	todo []job
	busy int
	stop bool
	dirs []Dir
}

func (s *scanner) next() (job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if s.stop {
			return job{}, false
		}
		if n := len(s.todo); n > 0 {
			j := s.todo[n-1]
			s.todo = s.todo[:n-1]
			s.busy++
			return j, true
		}
		if s.busy == 0 {
			s.cond.Broadcast()
			return job{}, false
		}
		s.cond.Wait()
	}
}

func join(dir, name string) string {
	if strings.HasSuffix(dir, `\`) {
		return dir + name
	}
	return dir + `\` + name
}

// Run scans root, an absolute path such as C:\.
func Run(ctx context.Context, root string, p *Progress) (*Result, error) {
	start := time.Now()
	s := &scanner{}
	s.cond = sync.NewCond(&s.mu)
	s.dirs = append(s.dirs, Dir{Name: root, Parent: -1, Zone: classify.RootZone(root)})
	s.todo = append(s.todo, job{root, 0})

	unhook := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		s.stop = true
		s.mu.Unlock()
		s.cond.Broadcast()
	})
	defer unhook()

	var wg sync.WaitGroup
	refs := make([][]ref, workers)
	files := make([][]File, workers)
	var rootErr error
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]uint64, bufSize/8)
			var subs []Dir
			var paths []string
			for {
				j, ok := s.next()
				if !ok {
					return
				}
				s.mu.Lock()
				zone := s.dirs[j.dir].Zone
				s.mu.Unlock()
				p.Current.Store(j.path)
				subs, paths = subs[:0], paths[:0]
				var small, bytes, count int64
				var smallN int32
				err := listDir(j.path, buf, func(e *entry) {
					if e.isLink() {
						return
					}
					if e.isDir() {
						full := join(j.path, e.name)
						subs = append(subs, Dir{Name: e.name, Parent: j.dir, Mod: e.mod, Zone: classify.Zone(zone, full)})
						paths = append(paths, full)
						return
					}
					count++
					bytes += e.alloc
					typ := classify.FileGroup(zone, e.name)
					idx := int32(-1)
					if e.alloc >= MinFile {
						idx = int32(len(files[w]))
						files[w] = append(files[w], File{Name: e.name, Dir: j.dir, Type: classify.FileType(e.name), Size: e.alloc, Mod: e.mod})
					} else {
						small += e.alloc
						smallN++
					}
					refs[w] = append(refs[w], ref{e.id, e.alloc, j.dir, idx, int16(w), typ})
				})
				p.Files.Add(count)
				p.Bytes.Add(bytes)
				p.Dirs.Add(1)

				s.mu.Lock()
				d := &s.dirs[j.dir]
				d.SmallSize, d.SmallCount, d.Files = small, smallN, count
				if err != nil {
					d.Denied = true
					if j.dir == 0 {
						rootErr = err
					}
				}
				for i := range subs {
					s.todo = append(s.todo, job{paths[i], int32(len(s.dirs))})
					s.dirs = append(s.dirs, subs[i])
				}
				s.busy--
				idle := s.busy == 0 && len(s.todo) == 0
				s.mu.Unlock()
				if idle {
					s.cond.Broadcast()
				}
				for range len(subs) - 1 { // this worker takes one itself
					s.cond.Signal()
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rootErr != nil {
		return nil, rootErr
	}

	r := &Result{Root: root, Dirs: s.dirs}
	r.resolveLinks(refs, files)
	for i := range files {
		r.Files = append(r.Files, files[i]...)
	}
	sort.Slice(r.Files, func(a, b int) bool {
		x, y := &r.Files[a], &r.Files[b]
		if x.Dir != y.Dir {
			return x.Dir < y.Dir
		}
		return x.Size > y.Size
	})
	for i := range r.Files {
		if f := &r.Files[i]; !f.Shared {
			r.Dirs[f.Dir].Size += f.Size
		}
	}
	for i := range r.Dirs {
		r.Dirs[i].Size += r.Dirs[i].SmallSize
	}
	for i := len(r.Dirs) - 1; i > 0; i-- {
		d := &r.Dirs[i]
		up := &r.Dirs[d.Parent]
		up.Size += d.Size
		up.Shared += d.Shared
		up.Files += d.Files
	}
	r.Index()
	r.When = time.Now()
	r.Took = time.Since(start)
	r.Total, r.Free, _ = Usage(root)
	return r, nil
}

// resolveLinks finds paths that share the same data and counts each only once,
// at the shallowest path (then alphabetically), so results do not vary by run.
func (r *Result) resolveLinks(refs [][]ref, files [][]File) {
	n := 0
	for _, x := range refs {
		n += len(x)
	}
	all := make([]ref, 0, n)
	for i := range refs {
		all = append(all, refs[i]...)
		refs[i] = nil
	}
	sort.Slice(all, func(a, b int) bool { return all[a].id < all[b].id })
	set := int32(0)
	for i := 0; i < len(all); {
		j := i + 1
		for j < len(all) && all[j].id == all[i].id && all[i].id != 0 {
			j++
		}
		own := i
		if j-i > 1 {
			bestDepth, bestPath := r.Depth(all[i].dir), r.Path(all[i].dir)
			for k := i + 1; k < j; k++ {
				d := r.Depth(all[k].dir)
				if d > bestDepth {
					continue
				}
				if q := r.Path(all[k].dir); d < bestDepth || q < bestPath {
					own, bestDepth, bestPath = k, d, q
				}
			}
			for k := i; k < j; k++ {
				x := all[k]
				if x.size == 0 {
					continue
				}
				r.Links = append(r.Links, Link{x.dir, set, x.size, k == own})
				if k == own {
					continue
				}
				d := &r.Dirs[x.dir]
				d.Shared += x.size
				if x.file >= 0 {
					files[x.wk][x.file].Shared = true
				} else {
					d.SmallSize -= x.size
				}
			}
			set++
		}
		r.Groups[all[own].typ] += all[own].size
		i = j
	}
}
