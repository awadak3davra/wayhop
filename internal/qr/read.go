package qr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg" // the two formats a photo or a screenshot comes in
	_ "image/png"
	"math"
	"sort"
	"strings"
	"unicode/utf8"
)

// Reading a code out of a picture: a screenshot or a photo of a screen, as people send a VPN server's
// code. Every version and level of ISO/IEC 18004, one code per picture. It runs on a router, so the
// picture is bounded in pixels before it is decoded, and held as one byte a pixel afterwards.

// MaxPixels bounds the picture Decode takes, and maxDecoded the memory it is decoded into: four bytes a
// pixel at most, which leaves out the PNG with sixteen bits a colour that no camera or screen makes.
const (
	MaxPixels  = 4 << 20
	maxDecoded = 4 * MaxPixels
)

// A progressive JPEG, the kind Telegram makes of a photo, is held whole as coefficients until its last
// scan: four bytes for each of three colours on top of the picture. MaxPhotoPixels is what then fits. Every
// scan goes over the whole picture again and may be a dozen bytes long, so their number is bounded too.
const (
	progressiveBytes = 3*4 + 3
	maxProgressive   = 24 << 20
	MaxPhotoPixels   = maxProgressive / progressiveBytes
	maxScans         = 64
)

// Refusals of Decode.
var (
	ErrNoCode   = errors.New("qr: no readable code in the picture")
	ErrTooLarge = errors.New("qr: the picture has too many pixels")
	errKind     = errors.New("qr: not a photo or a screenshot")
)

// Decode reads the code in a JPEG or PNG picture and returns its text. A router without a floating-point
// unit can search a picture that only looks like a code for minutes: ctx ends that.
func Decode(ctx context.Context, picture []byte) (string, error) {
	g, err := open(picture)
	if err != nil {
		return "", err
	}
	planes := []func() *bitmap{func() *bitmap { return g.local(8, 0) }, func() *bitmap { return g.local(3, 5) }, g.global}
	for _, soft := range []bool{false, true} { // softened only when it did not read: small modules run together
		if soft {
			g.soften()
		}
		for _, plane := range planes {
			if ctx.Err() != nil {
				return "", ErrNoCode
			}
			if text, ok := plane().read(ctx); ok {
				return text, nil
			}
		}
	}
	return "", ErrNoCode
}

// open decodes a picture within the bounds into its brightness. The picture itself is let go here, before
// the bitmaps are made.
func open(picture []byte) (*gray, error) {
	conf, kind, err := image.DecodeConfig(bytes.NewReader(picture))
	if err != nil {
		return nil, fmt.Errorf("qr: %w", err)
	}
	if kind != "jpeg" && kind != "png" || conf.ColorModel == color.CMYKModel { // a picture for print has a fourth colour
		return nil, errKind
	}
	// In 64 bits: two sides may multiply to nothing in the 32 of a router.
	pixels := int64(conf.Width) * int64(conf.Height)
	if conf.Width <= 0 || conf.Height <= 0 || pixels > MaxPixels || pixels*pixelBytes(conf.ColorModel) > maxDecoded {
		return nil, ErrTooLarge
	}
	if kind == "jpeg" {
		// The markers are counted wherever they stand, a comment or a thumbnail included: the decoder cannot
		// meet one that is not counted here, and picture data never holds these two bytes.
		if bytes.Count(picture, []byte{0xff, 0xda}) > maxScans {
			return nil, errKind
		}
		if bytes.Contains(picture, []byte{0xff, 0xc2}) && pixels > MaxPhotoPixels {
			return nil, ErrTooLarge
		}
	}
	img, _, err := image.Decode(bytes.NewReader(picture))
	if err != nil {
		return nil, fmt.Errorf("qr: %w", err)
	}
	return grayOf(img), nil
}

// pixelBytes is what a decoded pixel of a colour model takes.
func pixelBytes(m color.Model) int64 {
	switch m {
	case color.RGBA64Model, color.NRGBA64Model:
		return 8
	}
	return 4
}

// gray is a picture as brightness, one byte a pixel.
type gray struct {
	w, h int
	px   []byte
}

func grayOf(img image.Image) *gray {
	r := img.Bounds()
	g := &gray{w: r.Dx(), h: r.Dy(), px: make([]byte, r.Dx()*r.Dy())}
	if y, ok := img.(*image.YCbCr); ok { // a JPEG: the brightness is there already
		for row := 0; row < g.h; row++ {
			copy(g.px[row*g.w:(row+1)*g.w], y.Y[y.YOffset(r.Min.X, r.Min.Y+row):])
		}
		return g
	}
	for row := 0; row < g.h; row++ {
		for col := 0; col < g.w; col++ {
			cr, cg, cb, ca := img.At(r.Min.X+col, r.Min.Y+row).RGBA()
			// What is transparent shows the chat behind it: taken as white.
			white := 0xffff - ca
			g.px[row*g.w+col] = byte((299*(cr+white) + 587*(cg+white) + 114*(cb+white)) / 1000 >> 8)
		}
	}
	return g
}

// soften gives every pixel the mean of its square of nine, which takes the grain of a dim photo away. It
// works in place, with two rows beside the picture.
func (g *gray) soften() {
	above, here := make([]byte, g.w), make([]byte, g.w)
	for y := 0; y < g.h; y++ {
		row := g.px[y*g.w : (y+1)*g.w]
		copy(here, row)
		below := here
		if y+1 < g.h {
			below = g.px[(y+1)*g.w : (y+2)*g.w]
		}
		if y == 0 {
			copy(above, here)
		}
		for x := range row {
			l, r := max(x-1, 0), min(x+1, g.w-1)
			sum := int(above[l]) + int(above[x]) + int(above[r]) + int(here[l]) + int(here[x]) + int(here[r]) +
				int(below[l]) + int(below[x]) + int(below[r])
			row[x] = byte(sum / 9)
		}
		above, here = here, above
	}
}

// bitmap is a picture in black and white, true = dark.
type bitmap struct {
	w, h int
	dark []bool
}

func (b *bitmap) at(x, y int) bool {
	return x >= 0 && y >= 0 && x < b.w && y < b.h && b.dark[y*b.w+x]
}

// local calls a pixel dark when it is darker than its surroundings, a square of a parts-th of the
// picture, which evens out a shadow or a glare. bias is how much darker it has to be, in percent.
func (g *gray) local(parts, bias int) *bitmap {
	half := max(g.w, g.h) / parts / 2
	half = max(half, 4)
	out := &bitmap{w: g.w, h: g.h, dark: make([]bool, len(g.px))}
	cols := make([]int, g.w) // sum of each column over the rows of the square
	top, bottom := 0, -1
	for y := 0; y < g.h; y++ {
		for bottom < min(g.h-1, y+half) {
			bottom++
			for x := 0; x < g.w; x++ {
				cols[x] += int(g.px[bottom*g.w+x])
			}
		}
		for top < y-half {
			for x := 0; x < g.w; x++ {
				cols[x] -= int(g.px[top*g.w+x])
			}
			top++
		}
		sum, left, right := 0, 0, -1
		for x := 0; x < g.w; x++ {
			for right < min(g.w-1, x+half) {
				right++
				sum += cols[right]
			}
			for left < x-half {
				sum -= cols[left]
				left++
			}
			n := (right - left + 1) * (bottom - top + 1)
			// In 64 bits: a white pixel times a wide window is past the 32 of a router.
			out.dark[y*g.w+x] = int64(g.px[y*g.w+x])*int64(n)*100 < int64(sum)*int64(100-bias)
		}
	}
	return out
}

// global splits the picture at the one brightness that separates it best (Otsu).
func (g *gray) global() *bitmap {
	var hist [256]int
	total := 0
	for _, p := range g.px {
		hist[p]++
		total += int(p)
	}
	best, cut := -1.0, 128
	n, sum := 0, 0
	for t := 0; t < 256; t++ {
		n += hist[t]
		sum += t * hist[t]
		if n == 0 || n == len(g.px) {
			continue
		}
		a := float64(sum) / float64(n)
		b := float64(total-sum) / float64(len(g.px)-n)
		if v := float64(n) * float64(len(g.px)-n) * (a - b) * (a - b); v > best {
			best, cut = v, t
		}
	}
	out := &bitmap{w: g.w, h: g.h, dark: make([]bool, len(g.px))}
	for i, p := range g.px {
		out.dark[i] = int(p) <= cut
	}
	return out
}

type point struct{ x, y float64 }

func (p point) to(q point) float64 { return math.Hypot(p.x-q.x, p.y-q.y) }

// finder is a candidate for one of the three corner squares.
type finder struct {
	point
	module float64 // size of a module there
	seen   int     // how many rows agreed on it
}

// cross measures the five runs dark-light-dark-light-dark through (x, y) along (dx, dy), and says
// whether they are the 1:1:3:1:1 of a corner square, where its middle is, and how large a module is.
func (b *bitmap) cross(x, y, dx, dy, limit int) (mid, module float64, ok bool) {
	if !b.at(x, y) {
		return 0, 0, false
	}
	var run [5]int
	walk := func(sign int) bool {
		i, k := 2, 0
		if sign < 0 {
			k = 1 // the middle pixel is counted once
		}
		want := true
		for {
			px, py := x+sign*dx*k, y+sign*dy*k
			if px < 0 || py < 0 || px >= b.w || py >= b.h {
				return i == 2+2*sign && run[i] > 0
			}
			if b.at(px, py) != want {
				if i == 2+2*sign {
					return true
				}
				i += sign
				want = !want
			}
			run[i]++
			if run[i] > limit {
				return false
			}
			k++
		}
	}
	if !walk(-1) {
		return 0, 0, false
	}
	first := run[2] // dark pixels of the middle run on the near side
	if !walk(1) {
		return 0, 0, false
	}
	if module, ok = ratio(run); !ok {
		return 0, 0, false
	}
	return float64(-first) + float64(run[2])/2, module, true
}

// ratio checks five runs against 1:1:3:1:1.
func ratio(run [5]int) (module float64, ok bool) {
	total := 0
	for _, r := range run {
		if r == 0 {
			return 0, false
		}
		total += r
	}
	if total < 7 {
		return 0, false
	}
	module = float64(total) / 7
	slack := module * 0.7
	for i, r := range run {
		want := module
		tol := slack
		if i == 2 {
			want, tol = 3*module, 3*slack
		}
		if math.Abs(float64(r)-want) >= tol {
			return 0, false
		}
	}
	return module, true
}

// finders looks for corner squares, the likeliest first.
func (b *bitmap) finders() []finder {
	var found []finder
	for y := 0; y < b.h; y++ {
		var run [5]int
		i := 0
		note := func(end int) {
			if _, ok := ratio(run); !ok {
				return
			}
			x := end - run[4] - run[3] - run[2]/2 - 1
			limit := (run[0] + run[1] + run[2] + run[3] + run[4]) * 2
			dy, vm, ok := b.cross(x, y, 0, 1, limit)
			if !ok {
				return
			}
			cy := float64(y) + dy
			dx, hm, ok := b.cross(x, int(cy), 1, 0, limit)
			if !ok || vm > 2*hm || hm > 2*vm {
				return
			}
			p := point{float64(x) + dx, cy}
			m := (vm + hm) / 2
			for k := range found {
				f := &found[k]
				if math.Abs(f.x-p.x) <= f.module*1.5 && math.Abs(f.y-p.y) <= f.module*1.5 && f.module < 2*m && m < 2*f.module {
					n := float64(f.seen)
					f.x, f.y, f.module = (f.x*n+p.x)/(n+1), (f.y*n+p.y)/(n+1), (f.module*n+m)/(n+1)
					f.seen++
					return
				}
			}
			if len(found) < 200 {
				found = append(found, finder{point: p, module: m, seen: 1})
			}
		}
		for x := 0; x < b.w; x++ {
			dark := b.dark[y*b.w+x]
			if dark == (i%2 == 0) {
				run[i]++
				continue
			}
			if i == 0 && run[0] == 0 {
				continue // light before the first dark run
			}
			if i < 4 {
				i++
				run[i]++
				continue
			}
			note(x)
			run = [5]int{run[2], run[3], run[4], 1, 0}
			i = 3
		}
		if i == 4 {
			note(b.w)
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].seen > found[j].seen })
	return found
}

// read finds a code in the bitmap and reads it.
func (b *bitmap) read(ctx context.Context) (string, bool) {
	all := b.finders()
	all = all[:min(len(all), 12)]
	type triple struct {
		a, r, d finder // the corner, the one right of it, the one below it
		score   float64
	}
	var tries []triple
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			for k := j + 1; k < len(all); k++ {
				t := [3]finder{all[i], all[j], all[k]}
				for c := 0; c < 3; c++ {
					a, r, d := t[c], t[(c+1)%3], t[(c+2)%3]
					// Seen from the corner, "below" is a quarter turn clockwise from "right" (y grows down).
					if (r.x-a.x)*(d.y-a.y)-(r.y-a.y)*(d.x-a.x) < 0 {
						r, d = d, r
					}
					u, w := a.to(r.point), a.to(d.point)
					m := (a.module + r.module + d.module) / 3
					if u < 10*m || w < 10*m {
						continue
					}
					cos := math.Abs(((r.x-a.x)*(d.x-a.x) + (r.y-a.y)*(d.y-a.y)) / (u * w))
					size := (math.Abs(a.module-m) + math.Abs(r.module-m) + math.Abs(d.module-m)) / m
					score := cos*2 + math.Abs(u-w)/max(u, w)*2 + size
					if cos > 0.5 || score > 2 {
						continue
					}
					tries = append(tries, triple{a, r, d, score})
				}
			}
		}
	}
	sort.SliceStable(tries, func(i, j int) bool { return tries[i].score < tries[j].score })
	for _, t := range tries[:min(len(tries), 20)] {
		m := (t.a.module + t.r.module + t.d.module) / 3
		guess := ((t.a.to(t.r.point)+t.a.to(t.d.point))/2/m + 7 - 17) / 4
		base := int(math.Round(guess))
		for _, off := range []int{0, 1, -1, 2, -2, 3, -3} {
			if ctx.Err() != nil {
				return "", false
			}
			if v := base + off; v >= 1 && v <= 40 {
				if text, ok := b.sample(t.a.point, t.r.point, t.d.point, v); ok {
					return text, true
				}
			}
		}
	}
	return "", false
}

// sample reads the modules of a version-v code whose corner squares are at a, r and d.
func (b *bitmap) sample(a, r, d point, v int) (string, bool) {
	n := 17 + 4*v
	far := float64(n) - 3.5
	// The fourth corner as if the picture were taken square on, then as the alignment pattern says.
	flat := point{r.x + d.x - a.x, r.y + d.y - a.y}
	corners := [][8]float64{warp([4]point{{3.5, 3.5}, {far, 3.5}, {far, far}, {3.5, far}}, [4]point{a, r, flat, d})}
	if v >= 2 {
		c, side := float64(n)-6.5, float64(n)-7
		u := point{(r.x - a.x) / side, (r.y - a.y) / side}
		w := point{(d.x - a.x) / side, (d.y - a.y) / side}
		for _, p := range b.alignment(at(corners[0], c, c), u, w) {
			corners = append(corners, warp([4]point{{3.5, 3.5}, {far, 3.5}, {c, c}, {3.5, far}}, [4]point{a, r, p, d}))
		}
	}
	for _, w := range corners {
		grid := make([][]bool, n)
		for y := range grid {
			grid[y] = make([]bool, n)
			for x := range grid[y] {
				p := at(w, float64(x)+0.5, float64(y)+0.5)
				grid[y][x] = b.at(int(p.x), int(p.y))
			}
		}
		if text, ok := readGrid(grid); ok {
			return text, true
		}
	}
	return "", false
}

// alignment looks for the small square near where it should be: a dark module in a light ring in a
// dark one. u and w are one module to the right and one down, as the picture is turned. In a picture
// taken from a side it is several modules off, and data looks like one now and then, so the likeliest
// few are returned, the best first.
func (b *bitmap) alignment(near, u, w point) []point {
	score := func(c point) int {
		n := 0
		for y := -2; y <= 2; y++ {
			for x := -2; x <= 2; x++ {
				fx, fy := float64(x), float64(y)
				if b.at(int(c.x+fx*u.x+fy*w.x), int(c.y+fx*u.y+fy*w.y)) == (max(abs(x), abs(y)) != 1) {
					n++
				}
			}
		}
		return n
	}
	move := func(c point, x, y float64) point { return point{c.x + x*u.x + y*w.x, c.y + x*u.y + y*w.y} }
	type hit struct {
		point
		score int
		away  float64
	}
	const reach, step, enough = 14.0, 0.25, 22
	var hits []hit
	for y := -reach; y <= reach; y += step {
		for x := -reach; x <= reach; x += step {
			c := move(near, x, y)
			if n := score(c); n >= enough {
				hits = append(hits, hit{c, n, math.Hypot(x, y)})
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].away < hits[j].away
	})
	var out []point
	module := math.Hypot(u.x, u.y)
next:
	for _, h := range hits {
		for _, o := range out {
			if o.to(h.point) < 2*module {
				continue next
			}
		}
		// The middle of all the places around that match as well: a match is as wide as a module.
		var sum point
		k := 0.0
		for y := -1.0; y <= 1; y += step / 2 {
			for x := -1.0; x <= 1; x += step / 2 {
				if c := move(h.point, x, y); score(c) >= h.score {
					sum.x, sum.y, k = sum.x+c.x, sum.y+c.y, k+1
				}
			}
		}
		if out = append(out, point{sum.x / k, sum.y / k}); len(out) == 6 {
			break
		}
	}
	return out
}

// warp is the perspective that takes four points to four others: x' = (ax+by+c)/(gx+hy+1) and
// y' = (dx+ey+f)/(gx+hy+1).
func warp(from, to [4]point) [8]float64 {
	var m [8][9]float64
	for i := range from {
		x, y, u, v := from[i].x, from[i].y, to[i].x, to[i].y
		m[2*i] = [9]float64{x, y, 1, 0, 0, 0, -u * x, -u * y, u}
		m[2*i+1] = [9]float64{0, 0, 0, x, y, 1, -v * x, -v * y, v}
	}
	for c := 0; c < 8; c++ { // Gauss-Jordan with the largest pivot
		p := c
		for r := c + 1; r < 8; r++ {
			if math.Abs(m[r][c]) > math.Abs(m[p][c]) {
				p = r
			}
		}
		m[c], m[p] = m[p], m[c]
		if m[c][c] == 0 {
			return [8]float64{}
		}
		for r := 0; r < 8; r++ {
			if r == c {
				continue
			}
			f := m[r][c] / m[c][c]
			for k := c; k < 9; k++ {
				m[r][k] -= f * m[c][k]
			}
		}
	}
	var out [8]float64
	for i := range out {
		out[i] = m[i][8] / m[i][i]
	}
	return out
}

func at(w [8]float64, x, y float64) point {
	k := w[6]*x + w[7]*y + 1
	if k == 0 {
		return point{-1, -1}
	}
	return point{(w[0]*x + w[1]*y + w[2]) / k, (w[3]*x + w[4]*y + w[5]) / k}
}

// ISO/IEC 18004 table 9 for every version: error-correction codewords per block, and blocks. The
// levels are in the order of their format bits: M, L, H, Q.
var (
	ecPerBlock = [4][41]int{
		{0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
		{0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
		{0, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
		{0, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	}
	ecBlocks = [4][41]int{
		{0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
		{0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
		{0, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81},
		{0, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},
	}
)

// alignments are the centres of the alignment patterns along one side.
func alignments(v int) []int {
	if v == 1 {
		return nil
	}
	n := v/7 + 2
	step := (v*8 + n*3 + 5) / (n*4 - 4) * 2
	out := make([]int, n)
	out[0] = 6
	for i, c := n-1, 17+4*v-7; i > 0; i, c = i-1, c-step {
		out[i] = c
	}
	return out
}

// functionMap marks the modules that carry no data.
func functionMap(v int) [][]bool {
	n := 17 + 4*v
	f := grid(n)
	fill := func(x0, y0, w, h int) {
		for y := y0; y < y0+h; y++ {
			for x := x0; x < x0+w; x++ {
				f[y][x] = true
			}
		}
	}
	fill(0, 0, 9, 9)
	fill(n-8, 0, 8, 9)
	fill(0, n-8, 9, 8)
	fill(6, 0, 1, n)
	fill(0, 6, n, 1)
	c := alignments(v)
	for i, y := range c {
		for j, x := range c {
			if i == 0 && j == 0 || i == 0 && j == len(c)-1 || i == len(c)-1 && j == 0 {
				continue
			}
			fill(x-2, y-2, 5, 5)
		}
	}
	if v >= 7 {
		fill(n-11, 0, 3, 6)
		fill(0, n-11, 6, 3)
	}
	return f
}

// formatWord is the BCH(15,5) word for a level's two bits and a mask.
func formatWord(level, mask int) int {
	data := level<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	return (data<<10 | rem) ^ 0x5412
}

// readFormat takes the nearest format word to either copy, up to three wrong bits.
func readFormat(m [][]bool) (level, mask int, ok bool) {
	n := len(m)
	var one, two int
	put := func(w *int, i int, dark bool) {
		if dark {
			*w |= 1 << uint(i)
		}
	}
	for i := 0; i <= 5; i++ {
		put(&one, i, m[i][8])
	}
	put(&one, 6, m[7][8])
	put(&one, 7, m[8][8])
	put(&one, 8, m[8][7])
	for i := 9; i < 15; i++ {
		put(&one, i, m[8][14-i])
	}
	for i := 0; i < 8; i++ {
		put(&two, i, m[8][n-1-i])
	}
	for i := 8; i < 15; i++ {
		put(&two, i, m[n-15+i][8])
	}
	best := 4
	for l := 0; l < 4; l++ {
		for k := 0; k < 8; k++ {
			w := formatWord(l, k)
			for _, got := range []int{one, two} {
				if d := ones(got ^ w); d < best {
					best, level, mask = d, l, k
				}
			}
		}
	}
	return level, mask, best < 4
}

func ones(v int) int {
	n := 0
	for ; v != 0; v &= v - 1 {
		n++
	}
	return n
}

// readGrid decodes a sampled symbol.
func readGrid(m [][]bool) (string, bool) {
	n := len(m)
	v := (n - 17) / 4
	level, mask, ok := readFormat(m)
	if !ok {
		return "", false
	}
	fn := functionMap(v)
	raw := make([]byte, 0, n*n/8)
	cur, bits := byte(0), 0
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		up := (right+1)&2 == 0
		for k := 0; k < n; k++ {
			y := k
			if up {
				y = n - 1 - k
			}
			for x := right; x > right-2; x-- {
				if fn[y][x] {
					continue
				}
				cur <<= 1
				if m[y][x] != maskBit(mask, x, y) {
					cur |= 1
				}
				if bits++; bits == 8 {
					raw = append(raw, cur)
					cur, bits = 0, 0
				}
			}
		}
	}
	data, ok := correct(raw, ecPerBlock[level][v], ecBlocks[level][v])
	if !ok {
		return "", false
	}
	return segments(data, v)
}

// correct takes the interleaved codewords apart into blocks and corrects each.
func correct(raw []byte, ec, blocks int) ([]byte, bool) {
	short := len(raw)/blocks - ec // data codewords of a short block; the later blocks have one more
	long := len(raw) % blocks
	all := make([][]byte, blocks)
	i := 0
	for k := 0; k <= short; k++ {
		for b := range all {
			if k == short && b < blocks-long {
				continue
			}
			all[b] = append(all[b], raw[i])
			i++
		}
	}
	for k := 0; k < ec; k++ {
		for b := range all {
			all[b] = append(all[b], raw[i])
			i++
		}
	}
	var out []byte
	for _, b := range all {
		if !rsCorrect(b, ec) {
			return nil, false
		}
		out = append(out, b[:len(b)-ec]...)
	}
	return out, true
}

func gfInv(a byte) byte { return gfExp[255-int(gfLog[a])] }

// rsCorrect repairs a block in place: up to ec/2 wrong codewords (Berlekamp-Massey, then Forney).
func rsCorrect(block []byte, ec int) bool {
	syn := make([]byte, ec)
	clean := true
	for i := range syn {
		var s byte
		for _, c := range block {
			s = gfMul(s, gfExp[i]) ^ c
		}
		syn[i] = s
		clean = clean && s == 0
	}
	if clean {
		return true
	}
	// The locator polynomial, lowest power first.
	loc, old := []byte{1}, []byte{1}
	errs, gap, last := 0, 1, byte(1)
	for i := 0; i < ec; i++ {
		d := syn[i]
		for j := 1; j <= errs && j < len(loc); j++ {
			d ^= gfMul(loc[j], syn[i-j])
		}
		if d == 0 {
			gap++
			continue
		}
		next := append([]byte(nil), loc...)
		k := gfMul(d, gfInv(last))
		for len(next) < len(old)+gap {
			next = append(next, 0)
		}
		for j, c := range old {
			next[j+gap] ^= gfMul(k, c)
		}
		if 2*errs <= i {
			errs, old, last, gap = i+1-errs, loc, d, 1
		} else {
			gap++
		}
		loc = next
	}
	if errs == 0 || 2*errs > ec {
		return false
	}
	eval := make([]byte, ec) // syndrome times locator, without the powers from ec up
	for i := range eval {
		for j := 0; j <= i && j < len(loc); j++ {
			eval[i] ^= gfMul(loc[j], syn[i-j])
		}
	}
	poly := func(p []byte, x byte) byte {
		var s byte
		for i := len(p) - 1; i >= 0; i-- {
			s = gfMul(s, x) ^ p[i]
		}
		return s
	}
	found := 0
	for pos := range block {
		e := len(block) - 1 - pos
		inv := gfExp[(255-e%255)%255]
		if poly(loc, inv) != 0 {
			continue
		}
		found++
		var slope byte // the formal derivative of the locator at inv
		for i := 1; i < len(loc); i += 2 {
			p := byte(1)
			for k := 0; k < i-1; k++ {
				p = gfMul(p, inv)
			}
			slope ^= gfMul(loc[i], p)
		}
		if slope == 0 {
			return false
		}
		block[pos] ^= gfMul(gfExp[e%255], gfMul(poly(eval, inv), gfInv(slope)))
	}
	if found != errs {
		return false
	}
	for i := range syn { // what was repaired must be a valid block
		var s byte
		for _, c := range block {
			s = gfMul(s, gfExp[i]) ^ c
		}
		if s != 0 {
			return false
		}
	}
	return true
}

const alphanumeric = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

// segments reads the text out of the data codewords.
func segments(data []byte, v int) (string, bool) {
	pos := 0
	bits := func(n int) (int, bool) {
		if pos+n > len(data)*8 {
			return 0, false
		}
		out := 0
		for i := 0; i < n; i++ {
			out = out<<1 | int(data[pos/8]>>uint(7-pos%8)&1)
			pos++
		}
		return out, true
	}
	size := 0 // which of the three widths of a count
	if v >= 10 {
		size++
	}
	if v >= 27 {
		size++
	}
	var out strings.Builder
	for {
		mode, ok := bits(4)
		if !ok || mode == 0 {
			break
		}
		switch mode {
		case 1:
			n, ok := bits([3]int{10, 12, 14}[size])
			for ok && n > 0 {
				k := min(n, 3)
				var d int
				if d, ok = bits([4]int{0, 4, 7, 10}[k]); ok {
					fmt.Fprintf(&out, "%0*d", k, d)
				}
				n -= k
			}
			if !ok {
				return "", false
			}
		case 2:
			n, ok := bits([3]int{9, 11, 13}[size])
			for ok && n > 0 {
				k := min(n, 2)
				var d int
				d, ok = bits([3]int{0, 6, 11}[k])
				if !ok || d >= 45*45 || k == 1 && d >= 45 {
					return "", false
				}
				if k == 2 {
					out.WriteByte(alphanumeric[d/45])
				}
				out.WriteByte(alphanumeric[d%45])
				n -= k
			}
			if !ok {
				return "", false
			}
		case 4:
			n, ok := bits([3]int{8, 16, 16}[size])
			for ; ok && n > 0; n-- {
				var d int
				if d, ok = bits(8); ok {
					out.WriteByte(byte(d))
				}
			}
			if !ok {
				return "", false
			}
		case 7: // the character set, named and then assumed to be UTF-8
			d, ok := bits(8)
			switch {
			case ok && d&0xC0 == 0x80:
				_, ok = bits(8)
			case ok && d&0xE0 == 0xC0:
				_, ok = bits(16)
			}
			if !ok {
				return "", false
			}
		default:
			return "", false
		}
	}
	s := out.String()
	return s, s != "" && utf8.ValidString(s)
}
