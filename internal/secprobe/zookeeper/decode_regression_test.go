package zookeeper

import (
	"encoding/binary"
	"runtime"
	"testing"
)

func TestStringArrayRejectsImpossibleCountBeforeAllocation(t *testing.T) {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, 1<<20)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := decodeStringArray(payload)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("accepted count without elements")
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Fatalf("four-byte body allocated %d bytes before rejection", allocated)
	}
}

func TestStringArrayBounds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload []byte
		wantErr bool
		wantLen int
	}{
		{"empty", []byte{0, 0, 0, 0}, false, 0},
		{"null", []byte{255, 255, 255, 255}, false, 0},
		{"invalid negative", []byte{255, 255, 255, 254}, true, 0},
		{"missing count", []byte{0}, true, 0},
		{"max count", []byte{127, 255, 255, 255}, true, 0},
		{"truncated element", []byte{0, 0, 0, 1, 0, 0, 0, 2, 'a'}, true, 0},
		{"negative length", []byte{0, 0, 0, 1, 255, 255, 255, 255}, true, 0},
		{"large length", []byte{0, 0, 0, 1, 127, 255, 255, 255}, true, 0},
		{"empty element", []byte{0, 0, 0, 1, 0, 0, 0, 0}, false, 1},
		{"valid", []byte{0, 0, 0, 1, 0, 0, 0, 1, 'a'}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeStringArray(tc.payload)
			if (err != nil) != tc.wantErr || (!tc.wantErr && len(got) != tc.wantLen) {
				t.Fatalf("got=%q err=%v", got, err)
			}
		})
	}
}
