package scan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// mapFile maps path into this process and closes the descriptor, so only
// the mapping is left.
func mapFile(t *testing.T, path string, prot int) {
	t.Helper()
	if err := os.WriteFile(path, make([]byte, 3*os.Getpagesize()), 0o644); err != nil {
		t.Fatal(err)
	}
	f := openFile(t, path, os.O_RDWR)
	mem, err := unix.Mmap(int(f.Fd()), 0, 3*os.Getpagesize(), prot, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Munmap(mem) })
	f.Close()
}

func TestScanFindsMappingWithoutDescriptor(t *testing.T) {
	path := emptyFile(t)
	mapFile(t, path, unix.PROT_READ|unix.PROT_WRITE)

	m, ok := find(mustScan(t, path, Options{WritersOnly: true}), os.Getpid())
	if !ok {
		t.Fatal("own mapping not found")
	}
	want := Mapped{Regions: 1, Bytes: int64(3 * os.Getpagesize()), Writable: true}
	if len(m.Handles) != 0 || m.Mapped == nil || *m.Mapped != want || !m.Writes() {
		t.Errorf("match = %+v, mapped %+v; want no handles and %+v", m, m.Mapped, want)
	}
}

func TestScanReadOnlyMappingIsNoWriter(t *testing.T) {
	path := emptyFile(t)
	mapFile(t, path, unix.PROT_READ)

	m, ok := find(mustScan(t, path, Options{}), os.Getpid())
	if !ok || m.Mapped == nil || m.Mapped.Writable || m.Writes() {
		t.Errorf("match = %+v, found %v; want a read-only mapping", m, ok)
	}
	if _, ok := find(mustScan(t, path, Options{WritersOnly: true}), os.Getpid()); ok {
		t.Error("read-only mapping counted as a writer")
	}
}

func TestScanMergesMappingAndDescriptor(t *testing.T) {
	path := emptyFile(t)
	mapFile(t, path, unix.PROT_READ|unix.PROT_WRITE)
	f := openFile(t, path, os.O_WRONLY)

	m, ok := find(mustScan(t, path, Options{}), os.Getpid())
	if !ok || m.Mapped == nil || !slices.ContainsFunc(m.Handles, func(h Handle) bool { return h.FD == int(f.Fd()) }) {
		t.Errorf("match = %+v; want the descriptor and the mapping together", m)
	}
}

func TestDirectoryFindsMappedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data")
	mapFile(t, path, unix.PROT_READ|unix.PROT_WRITE)

	res, err := Directory(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Held) != 1 || res.Held[0].Target.Path != path {
		t.Fatalf("held = %+v; want %s", res.Held, path)
	}
	if m, ok := find(res.Held[0], os.Getpid()); !ok || m.Mapped == nil {
		t.Errorf("match = %+v; want the mapping", m)
	}
}

func TestDeletedAddsMappings(t *testing.T) {
	path := emptyFile(t)
	mapFile(t, path, unix.PROT_READ|unix.PROT_WRITE)
	f := openFile(t, path, os.O_RDONLY)
	startHolder(t, f)
	f.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	r, ok := findDeleted(t, Options{}, path)
	if !ok {
		t.Fatalf("%s not reported as deleted", path)
	}
	if m, ok := find(r, os.Getpid()); !ok || m.Mapped == nil || len(m.Handles) != 0 {
		t.Errorf("own match = %+v, found %v; want the mapping alone", m, ok)
	}
}

func TestDeletedSkipsFilesOnlyMapped(t *testing.T) {
	path := emptyFile(t)
	mapFile(t, path, unix.PROT_READ)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if r, ok := findDeleted(t, Options{}, path); ok {
		t.Errorf("only mapped, but reported: %+v", r)
	}
}

// On btrfs, stat reports a subvolume's own device, not the one in maps.
func TestMappingMatchesByInodeAndNameWhenDeviceDiffers(t *testing.T) {
	path := emptyFile(t)
	mapFile(t, path, unix.PROT_READ|unix.PROT_WRITE)
	target, err := Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	target.Dev++
	key := fileKey{target.Dev, target.Ino}

	found := map[fileKey][]Match{}
	if err := addMappings(found, map[fileKey]Target{key: target}, Options{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := find(Result{Matches: found[key]}, os.Getpid()); !ok {
		t.Errorf("mapping not matched by inode and name: %+v", found)
	}
}
