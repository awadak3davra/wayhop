package qr

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math"
	"math/rand"
	"strconv"
	"strings"
	"testing"
)

// The data codewords of every version and level, from the capacity table of ISO/IEC 18004 (table 7),
// typed in apart from the block tables read.go works with: a slip in either shows here.
var dataWords = map[int][]int{ // by format bits
	1: {19, 34, 55, 80, 108, 136, 156, 194, 232, 274, 324, 370, 428, 461, 523, 589, 647, 721, 795, 861, 932, 1006, 1094, 1174, 1276, 1370, 1468, 1531, 1631, 1735, 1843, 1955, 2071, 2191, 2306, 2434, 2566, 2702, 2812, 2956},
	0: {16, 28, 44, 64, 86, 108, 124, 154, 182, 216, 254, 290, 334, 365, 415, 453, 507, 563, 627, 669, 714, 782, 860, 914, 1000, 1062, 1128, 1193, 1267, 1373, 1455, 1541, 1631, 1725, 1812, 1914, 1992, 2102, 2216, 2334},
	3: {13, 22, 34, 48, 62, 76, 88, 110, 132, 154, 180, 206, 244, 261, 295, 325, 367, 397, 445, 485, 512, 568, 614, 664, 718, 754, 808, 871, 911, 985, 1033, 1115, 1171, 1231, 1286, 1354, 1426, 1502, 1582, 1666},
	2: {9, 16, 26, 36, 46, 60, 66, 86, 100, 122, 140, 158, 180, 197, 223, 253, 283, 313, 341, 385, 406, 442, 464, 514, 538, 596, 628, 661, 701, 745, 793, 845, 901, 961, 986, 1054, 1096, 1142, 1222, 1276},
}

func rawWords(v int) int {
	n := 0
	for _, row := range functionMap(v) {
		for _, f := range row {
			if !f {
				n++
			}
		}
	}
	return n / 8
}

func TestBlockTables(t *testing.T) {
	for level, words := range dataWords {
		for i, want := range words {
			v := i + 1
			if got := rawWords(v) - ecPerBlock[level][v]*ecBlocks[level][v]; got != want {
				t.Errorf("version %d level %d: %d data codewords, want %d", v, level, got, want)
			}
		}
	}
}

// draw makes a symbol of any version, level and mask: byte mode, no choice made for the caller.
func draw(t *testing.T, text string, v, level, mask int) [][]bool {
	t.Helper()
	capacity := dataWords[level][v-1]
	w := &bitWriter{}
	w.put(0b0100, 4)
	if v >= 10 {
		w.put(uint(len(text)), 16)
	} else {
		w.put(uint(len(text)), 8)
	}
	for i := 0; i < len(text); i++ {
		w.put(uint(text[i]), 8)
	}
	if room := capacity*8 - w.n; room < 0 {
		t.Fatalf("version %d level %d does not hold %d bytes", v, level, len(text))
	} else {
		w.put(0, min(4, room))
	}
	if w.n%8 != 0 {
		w.put(0, 8-w.n%8)
	}
	for pad := byte(0xEC); len(w.buf) < capacity; pad ^= 0xEC ^ 0x11 {
		w.buf = append(w.buf, pad)
	}
	ec, blocks := ecPerBlock[level][v], ecBlocks[level][v]
	short, long := capacity/blocks, capacity%blocks
	var data, ecs [][]byte
	at := 0
	for b := 0; b < blocks; b++ {
		n := short
		if b >= blocks-long {
			n++
		}
		data = append(data, w.buf[at:at+n])
		ecs = append(ecs, rsRemainder(w.buf[at:at+n], ec))
		at += n
	}
	var words []byte
	for k := 0; k <= short; k++ {
		for _, d := range data {
			if k < len(d) {
				words = append(words, d[k])
			}
		}
	}
	for k := 0; k < ec; k++ {
		for _, e := range ecs {
			words = append(words, e[k])
		}
	}
	n := 17 + 4*v
	s := &symbol{size: n, version: v, modules: grid(n), function: grid(n)}
	s.drawFinder(3, 3)
	s.drawFinder(n-4, 3)
	s.drawFinder(3, n-4)
	for i := 0; i < n; i++ {
		if !s.function[6][i] {
			s.set(i, 6, i%2 == 0)
		}
		if !s.function[i][6] {
			s.set(6, i, i%2 == 0)
		}
	}
	c := alignments(v)
	for i, y := range c {
		for j, x := range c {
			if i == 0 && j == 0 || i == 0 && j == len(c)-1 || i == len(c)-1 && j == 0 {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					s.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	s.function = functionMap(v)
	s.drawCodewords(words)
	s.applyMask(mask)
	word := formatWord(level, mask)
	bit := func(i int) bool { return word>>uint(i)&1 == 1 }
	for i := 0; i <= 5; i++ {
		s.set(8, i, bit(i))
	}
	s.set(8, 7, bit(6))
	s.set(8, 8, bit(7))
	s.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		s.set(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		s.set(n-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		s.set(8, n-15+i, bit(i))
	}
	s.set(8, n-8, true)
	return s.modules
}

// picture draws a symbol into an image through a perspective: p gives, for a place in the symbol in
// modules, the pixel it lands on.
func picture(m [][]bool, w, h int, corners [4]point, shade func(x, y int, dark bool) uint8) *image.Gray {
	n := float64(len(m))
	back := warp(corners, [4]point{{0, 0}, {n, 0}, {n, n}, {0, n}})
	img := image.NewGray(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			p := at(back, float64(x)+0.5, float64(y)+0.5)
			mx, my := int(math.Floor(p.x)), int(math.Floor(p.y))
			dark := mx >= 0 && my >= 0 && mx < len(m) && my < len(m) && m[my][mx]
			img.SetGray(x, y, color.Gray{Y: shade(x, y, dark)})
		}
	}
	return img
}

func plain(_, _ int, dark bool) uint8 {
	if dark {
		return 20
	}
	return 240
}

func pngOf(t *testing.T, img image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func jpegOf(t *testing.T, img image.Image, quality int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: quality}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func square(x, y, side float64) [4]point {
	return [4]point{{x, y}, {x + side, y}, {x + side, y + side}, {x, y + side}}
}

// config is the size of a real AmneziaWG file: what these pictures are sent for.
func sampleConfig() string {
	return "[Interface]\nPrivateKey = " + strings.Repeat("A", 43) + "=\nAddress = 10.8.0.2/32\nDNS = 9.9.9.9\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 30\nS2 = 40\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\n" +
		"[Peer]\nPublicKey = " + strings.Repeat("B", 43) + "=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.net:51820\nPersistentKeepalive = 25\n"
}

func TestDecodeEveryVersionAndLevel(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for v := 1; v <= 40; v++ {
		level := v % 4
		if testing.Short() && v%5 != 0 {
			continue
		}
		room := dataWords[level][v-1] - 3
		text := make([]byte, room)
		for i := range text {
			text[i] = byte('!' + r.Intn(90))
		}
		m := draw(t, string(text), v, level, v%8)
		side := float64(len(m) * 4)
		img := picture(m, int(side)+40, int(side)+40, square(20, 20, side), plain)
		got, err := Decode(context.Background(), pngOf(t, img))
		if err != nil || got != string(text) {
			t.Fatalf("version %d level %d: %v, %d bytes of %d", v, level, err, len(got), len(text))
		}
	}
}

func TestDecodeOwnCodes(t *testing.T) {
	c, err := Encode("vless://00000000-0000-4000-8000-000000000001@vpn.example.net:443?x=1#Home")
	if err != nil {
		t.Fatal(err)
	}
	img := picture(c.Modules, 300, 300, square(40, 40, 220), plain)
	got, err := Decode(context.Background(), pngOf(t, img))
	if err != nil || !strings.HasPrefix(got, "vless://") {
		t.Fatalf("%q %v", got, err)
	}
}

// A photo of a screen: turned, seen from the side, with a shadow over it, noisy, and compressed the
// way Telegram compresses.
func TestDecodePhoto(t *testing.T) {
	want := sampleConfig()
	m := draw(t, want, 17, 1, 3)
	for name, corners := range map[string][4]point{
		"straight":    square(120, 90, 700),
		"turned":      {{300, 60}, {900, 280}, {690, 880}, {90, 660}},
		"upside down": {{820, 830}, {120, 830}, {120, 130}, {820, 130}},
		"from a side": {{150, 120}, {830, 170}, {800, 800}, {130, 860}},
		"on its side": {{850, 100}, {850, 800}, {150, 800}, {150, 100}},
		"from below":  {{180, 150}, {780, 145}, {825, 800}, {135, 815}},
	} {
		// Every run checks the same pictures. The grain of 9, 11 and 16 was not read without softening it.
		for _, seed := range []int64{2, 9, 11, 16} {
			t.Run(fmt.Sprintf("%s/%d", name, seed), func(t *testing.T) {
				t.Parallel()
				r := rand.New(rand.NewSource(seed))
				img := picture(m, 960, 960, corners, func(x, y int, dark bool) uint8 {
					v := 210.0 - 90*float64(x)/960 // a shadow falls from one side
					if dark {
						v *= 0.3
					}
					return uint8(math.Max(0, math.Min(255, v+r.NormFloat64()*8)))
				})
				if got, err := Decode(context.Background(), jpegOf(t, img, 80)); err != nil || got != want {
					t.Errorf("not read: %v", err)
				}
			})
		}
	}
}

// A code with a logo over a tenth of it, or a smear, is what error correction is for.
func TestDecodeRepairsDamage(t *testing.T) {
	want := "wireguard://" + strings.Repeat("k", 100)
	m := draw(t, want, 11, 2, 5)
	for y := 24; y < 33; y++ {
		for x := 24; x < 33; x++ {
			m[y][x] = false
		}
	}
	got, err := Decode(context.Background(), pngOf(t, picture(m, 500, 500, square(30, 30, 440), plain)))
	if err != nil || got != want {
		t.Fatalf("%q %v", got, err)
	}
}

func TestDecodeSegments(t *testing.T) {
	w := &bitWriter{}
	w.put(1, 4) // numeric "01234567", the worked example of the standard
	w.put(8, 10)
	w.put(12, 10)
	w.put(345, 10)
	w.put(67, 7)
	w.put(2, 4) // alphanumeric "AC-42"
	w.put(5, 9)
	w.put(462, 11)
	w.put(1849, 11)
	w.put(2, 6)
	w.put(7, 4) // UTF-8 by name, then two bytes
	w.put(26, 8)
	w.put(4, 4)
	w.put(2, 8)
	w.put(0xD0, 8)
	w.put(0x96, 8)
	w.put(0, 4)
	if got, ok := segments(w.buf, 1); !ok || got != "01234567AC-42Ж" {
		t.Fatalf("%q %v", got, ok)
	}
	if _, ok := segments([]byte{0x4F, 0xF0, 0x00}, 1); ok {
		t.Fatal("a count past the end was read")
	}
}

// What is not a code, or not a picture, is refused quickly and without a panic.
func TestDecodeRefuses(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	noise := image.NewGray(image.Rect(0, 0, 400, 400))
	for i := range noise.Pix {
		noise.Pix[i] = uint8(r.Intn(256))
	}
	blank := image.NewGray(image.Rect(0, 0, 400, 300))
	for name, data := range map[string][]byte{
		"noise": pngOf(t, noise), "blank": pngOf(t, blank), "tiny": pngOf(t, image.NewGray(image.Rect(0, 0, 1, 1))),
		"text": []byte("[Interface]"), "empty": nil, "cut short": pngOf(t, noise)[:200],
	} {
		if got, err := Decode(context.Background(), data); err == nil {
			t.Errorf("%s: read as %q", name, got)
		}
	}
	// A header that promises a picture of a gigabyte: refused by the header.
	big := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x80\x00\x00\x00\x80\x00\x08\x00\x00\x00\x00")
	crc := pngCRC(big[12:])
	big = append(big, byte(crc>>24), byte(crc>>16), byte(crc>>8), byte(crc))
	// Where an int has 32 bits, the PNG reader refuses such sides by itself, in words of its own.
	if _, err := Decode(context.Background(), big); err == nil || (strconv.IntSize == 64 && err != ErrTooLarge) {
		t.Fatalf("a picture of 32768 by 32768: %v", err)
	}
	// Within the pixels, but sixteen bits a colour take twice the memory.
	if _, err := Decode(context.Background(), pngOf(t, image.NewNRGBA64(image.Rect(0, 0, 2048, 1200)))); err != ErrTooLarge {
		t.Fatalf("a picture of eight bytes a pixel: %v", err)
	}
}

func pngCRC(b []byte) uint32 {
	c := ^uint32(0)
	for _, x := range b {
		c ^= uint32(x)
		for k := 0; k < 8; k++ {
			if c&1 == 1 {
				c = c>>1 ^ 0xEDB88320
			} else {
				c >>= 1
			}
		}
	}
	return ^c
}

func FuzzReadGrid(f *testing.F) {
	f.Add([]byte("seed"), 1)
	f.Fuzz(func(_ *testing.T, data []byte, v int) {
		v = 1 + abs(v%40)
		n := 17 + 4*v
		m := grid(n)
		for i := range data {
			for b := 0; b < 8; b++ {
				k := i*8 + b
				if k < n*n {
					m[k/n][k%n] = data[i]>>uint(b)&1 == 1
				}
			}
		}
		readGrid(m)
		segments(data, v)
	})
}

func BenchmarkDecode(b *testing.B) {
	t := &testing.T{}
	m := draw(t, sampleConfig(), 17, 1, 3)
	var buf bytes.Buffer
	_ = jpeg.Encode(&buf, picture(m, 1280, 1280, square(200, 200, 900), plain), nil)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Decode(context.Background(), buf.Bytes()); err != nil {
			b.Fatal(fmt.Sprint(err))
		}
	}
}

// jpegHead is a JPEG that ends after its frame header: enough for the size, colours and kind.
func jpegHead(sof byte, w, h, colours int, more ...byte) []byte {
	b := []byte{0xff, 0xd8}
	if len(more) > 0 {
		b = append(append(b, 0xff, 0xfe, byte((len(more)+2)>>8), byte(len(more)+2)), more...)
	}
	b = append(b, 0xff, sof, 0, byte(8+3*colours), 8, byte(h>>8), byte(h), byte(w>>8), byte(w), byte(colours))
	for i := range colours {
		b = append(b, byte(i+1), 0x11, 0)
	}
	return append(b, 0xff, 0xda, 0, 2) // where the reader of the header stops
}

// What a small file can cost while it is decoded is bounded before it is: a progressive picture is held
// as coefficients, and each of its scans goes over all of it.
func TestDecodeBoundsWhatAPictureCosts(t *testing.T) {
	ctx := context.Background()
	if _, err := Decode(ctx, jpegHead(0xc2, 2048, 2048, 3)); err != ErrTooLarge {
		t.Errorf("a progressive picture of 60 MB: %v", err)
	}
	if _, err := Decode(ctx, jpegHead(0xc2, 1280, 1280, 3)); err == nil || err == ErrTooLarge || err == errKind {
		t.Errorf("a progressive photo as Telegram makes it is refused for its size: %v", err)
	}
	if _, err := Decode(ctx, jpegHead(0xc0, 2048, 2048, 3)); err == nil || err == ErrTooLarge {
		t.Errorf("a plain one: %v", err)
	}
	if _, err := Decode(ctx, jpegHead(0xc0, 100, 100, 4)); err != errKind {
		t.Errorf("four colours: %v", err)
	}
	if _, err := Decode(ctx, jpegHead(0xc0, 100, 100, 3, bytes.Repeat([]byte{0xff, 0xda}, maxScans+1)...)); err != errKind {
		t.Errorf("many scans: %v", err)
	}
}

// A search that takes too long is ended.
func TestDecodeStops(t *testing.T) {
	code, err := Encode("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	n := code.Size
	img := image.NewGray(image.Rect(0, 0, (n+8)*4, (n+8)*4))
	for i := range img.Pix {
		x, y := i%img.Stride/4-4, i/img.Stride/4-4
		if img.Pix[i] = 255; x >= 0 && y >= 0 && x < n && y < n && code.Modules[y][x] {
			img.Pix[i] = 0
		}
	}
	data := pngOf(t, img)
	if _, err := Decode(context.Background(), data); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Decode(ctx, data); err != ErrNoCode {
		t.Errorf("went on after the stop: %v", err)
	}
}

// The local threshold of a large picture. A router counts in 32 bits, and a white pixel times a wide window
// is past them: run with GOARCH=386 this fails when the sums are kept in an int.
func TestLocalThresholdOfALargePicture(t *testing.T) {
	const side = 1200
	g := &gray{w: side, h: side, px: bytes.Repeat([]byte{255}, side*side)}
	for y := 500; y < 540; y++ {
		for x := 500; x < 540; x++ {
			g.px[y*side+x] = 20
		}
	}
	b := g.local(3, 5)
	for _, p := range []struct {
		x, y int
		dark bool
	}{{520, 520, true}, {600, 520, false}, {100, 100, false}, {1100, 1100, false}} {
		if b.at(p.x, p.y) != p.dark {
			t.Errorf("%d,%d: dark = %v", p.x, p.y, !p.dark)
		}
	}
}
