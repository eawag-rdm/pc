package sevenzip

import (
	"math/rand"
	"testing"
)

// fileFolderAndSizeWalk is upstream's FileFolderAndSize, the reference for
// the binary search.
func fileFolderAndSizeWalk(si *streamsInfo, file int) (int, uint64) {
	total := uint64(0)

	var (
		folder  int
		streams uint64 = 1
	)

	if si.subStreamsInfo != nil {
		for folder, streams = range si.subStreamsInfo.streams {
			total += streams
			if uint64(file) < total { //nolint:gosec
				break
			}
		}
	}

	if streams == 1 {
		return folder, si.unpackInfo.folder[folder].size[len(si.unpackInfo.folder[folder].coder)-1]
	}

	return folder, si.subStreamsInfo.size[file]
}

type folderAndSize struct {
	folder   int
	size     uint64
	panicked bool
}

func callFolderAndSize(f func(*streamsInfo, int) (int, uint64), si *streamsInfo, file int) (r folderAndSize) {
	defer func() {
		if recover() != nil {
			r = folderAndSize{panicked: true}
		}
	}()

	r.folder, r.size = f(si, file)

	return r
}

func TestPCFileFolderAndSize(t *testing.T) {
	rng := rand.New(rand.NewSource(1)) //nolint:gosec

	check := func(si *streamsInfo, total uint64) {
		t.Helper()

		for file := 0; uint64(file) <= total+2; file++ { //nolint:gosec
			want := callFolderAndSize(fileFolderAndSizeWalk, si, file)
			got := callFolderAndSize((*streamsInfo).FileFolderAndSize, si, file)

			if got != want {
				t.Fatalf("streams %v, file %d: got %+v, want %+v", si.subStreamsInfo, file, got, want)
			}
		}
	}

	// One folder per size value, so a wrong folder shows in the size.
	folders := func(n int) []*folder {
		fs := make([]*folder, n)
		for i := range fs {
			fs[i] = &folder{coder: []*coder{{}}, size: []uint64{uint64(1000 + i)}} //nolint:gosec
		}

		return fs
	}

	check(&streamsInfo{unpackInfo: &unpackInfo{folder: folders(1)}}, 3)
	check(&streamsInfo{unpackInfo: &unpackInfo{folder: folders(1)}, subStreamsInfo: &subStreamsInfo{}}, 3)

	for k := 0; k < 5000; k++ {
		n := 1 + rng.Intn(12)
		ss := &subStreamsInfo{streams: make([]uint64, n)}
		total := uint64(0)

		for i := range ss.streams {
			switch rng.Intn(3) {
			case 0:
				ss.streams[i] = 0
			case 1:
				ss.streams[i] = 1
			default:
				ss.streams[i] = uint64(2 + rng.Intn(4)) //nolint:gosec
			}

			total += ss.streams[i]
			ss.cumStreams = append(ss.cumStreams, total)
		}

		ss.size = make([]uint64, total)
		for i := range ss.size {
			ss.size[i] = uint64(i) //nolint:gosec
		}

		check(&streamsInfo{unpackInfo: &unpackInfo{folder: folders(n)}, subStreamsInfo: ss}, total)
	}
}
