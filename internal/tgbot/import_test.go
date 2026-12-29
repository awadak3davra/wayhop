package tgbot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"strings"
	"testing"
	"time"

	"wayhop/internal/qr"
)

const (
	secretKey  = "TESTONLYprivateKeyTESTONLYprivateKeyTEST00="
	secretUUID = "00000000-aaaa-4bbb-8ccc-000000000000"
)

var confFile = "[Interface]\nPrivateKey = " + secretKey + "\nAddress = 10.0.0.2/32\n\n[Peer]\nEndpoint = nl.example.net:51820\n"

// configHarness is an owner's chat on a router that is set up; every line logged is kept.
func configHarness(t *testing.T) (*harness, *strings.Builder) {
	h := newHarness(t, owner)
	h.be.conf = sampleConfig()
	h.be.imp = ImportPreview{Ticket: "t1", Total: 1, Items: []ImportItem{{Name: "Travel", Kind: "wireguard", Server: "nl.example.net:51820"}}}
	log := &strings.Builder{}
	h.bot.logf = func(f string, a ...any) {
		t.Logf(f, a...)
		log.WriteString(strings.TrimSpace(fmt.Sprintf(f, a...)) + "\n")
	}
	return h, log
}

func (h *harness) noSecret(log *strings.Builder) {
	h.t.Helper()
	for _, s := range []string{secretKey, secretUUID, testToken} {
		if strings.Contains(h.said(), s) || strings.Contains(log.String(), s) {
			h.t.Fatalf("a secret left the router: %q", s)
		}
	}
}

func TestAFileBecomesAConnection(t *testing.T) {
	h, log := configHarness(t)
	h.sendFile(500, "travel.conf", []byte(confFile))
	if len(h.be.read) != 1 || h.be.readRaw[0] != confFile || h.be.read[0].Name != "travel.conf" {
		t.Fatalf("read %+v", h.be.read)
	}
	if bytes.Contains(h.be.read[0].Data, []byte("PrivateKey")) {
		t.Fatal("the file's bytes were not wiped after reading")
	}
	d := h.api.callsTo("deleteMessage")
	if len(d) != 1 || d[0].Params["message_id"] != float64(7000) {
		t.Fatalf("the message with the keys was not deleted: %v", d)
	}
	text, _, _ := h.shown()
	for _, want := range []string{"Connections found: 1", "Travel", "WireGuard", "nl.example.net:51820", "is deleted from the chat"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the preview lacks %q:\n%s", want, text)
		}
	}
	if len(h.be.saved) != 0 {
		t.Fatal("saved without a yes")
	}
	h.tap(500, "✅ Add")
	if len(h.be.saved) != 1 || h.be.saved[0] != "t1/" {
		t.Fatalf("saved %v", h.be.saved)
	}
	if text, _, _ = h.shown(); !strings.Contains(text, "Added: 1 (Travel)") || !strings.Contains(text, "Setting up WayHop") {
		t.Fatalf("after saving: %s", text)
	}
	h.noSecret(log)
	if j := h.be.Journal(1); len(j) != 1 || j[0].Op != "import" || j[0].What != "Travel" || j[0].Who != "Sam" {
		t.Fatalf("journal %+v", j)
	}
}

func TestTheOwnerIsToldWhenTheirMessageStays(t *testing.T) {
	h, _ := configHarness(t)
	h.api.on("deleteMessage", func(map[string]any) (int, string) {
		return 400, `{"ok":false,"error_code":400,"description":"Bad Request: message can't be deleted"}`
	})
	h.sendText(500, "vless://"+secretUUID+"@de.example.net:443#Work")
	if text, _, _ := h.shown(); !strings.Contains(text, "did not let me delete your message") {
		t.Fatalf("the preview hides that the key is still in the chat: %s", text)
	}
}

// Nobody can be answered, so nothing is read; the keys leave the chat all the same.
func TestAFileThatCannotBeAnsweredIsDeleted(t *testing.T) {
	h, _ := configHarness(t)
	h.api.on("sendMessage", func(map[string]any) (int, string) {
		return 400, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`
	})
	h.sendFile(500, "a.conf", []byte(confFile))
	if len(h.be.read) != 0 || len(h.api.callsTo("deleteMessage")) != 1 {
		t.Fatalf("read %d, deleted %v", len(h.be.read), h.api.callsTo("deleteMessage"))
	}
}

// A subscription's address is a key. One that comes hours late is asked about like any other, and the
// notice about late messages never repeats an address.
func TestALateAddressIsNotRepeated(t *testing.T) {
	h, log := configHarness(t)
	late := func(text string) {
		h.send(&Message{Chat: Chat{ID: 500}, Text: text, Date: testNow.Add(-3 * time.Hour).Unix()})
	}
	late("https://sub.example.net/s/" + secretUUID)
	h.tap(500, "subscription")
	if len(h.be.read) != 1 || len(h.api.callsTo("deleteMessage")) != 1 {
		t.Fatalf("read %+v, deleted %v", h.be.read, h.api.callsTo("deleteMessage"))
	}
	late("look at https://sub.example.net/s/" + secretUUID)
	h.noSecret(log)
}

// What a button carried is gone once it is pressed, and once its time is over.
func TestAButtonForgetsTheAddress(t *testing.T) {
	h, _ := configHarness(t)
	h.be.imp.Sub = "Provider"
	kept := func() (n int) {
		h.bot.acts.mu.Lock()
		defer h.bot.acts.mu.Unlock()
		for _, a := range h.bot.acts.m {
			if strings.Contains(a.arg, secretUUID) {
				n++
			}
		}
		return n
	}
	h.sendText(500, "https://sub.example.net/s/"+secretUUID)
	if kept() != 1 {
		t.Fatalf("%d buttons with the address", kept())
	}
	h.tap(500, "subscription")
	if kept() != 0 {
		t.Fatal("the pressed button still has the address")
	}
	h.sendText(500, "https://sub.example.net/s/"+secretUUID)
	h.bot.acts.prune(h.bot.now().Add(24 * time.Hour))
	if kept() != 0 {
		t.Fatal("a button nobody pressed keeps the address")
	}
}

// An album of files is read one at a time, and only so many wait.
func TestFilesAreReadOneAtATime(t *testing.T) {
	h, _ := configHarness(t)
	ctx := context.Background()
	done, err := h.bot.oneRead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h.bot.reads.Store(maxReads)
	if _, err := h.bot.oneRead(ctx); err == nil {
		t.Fatal("no bound on the files that wait")
	}
	h.bot.reads.Store(1)
	second := make(chan struct{})
	go func() {
		if d, err := h.bot.oneRead(ctx); err == nil {
			d()
		}
		close(second)
	}()
	select {
	case <-second:
		t.Fatal("two files are read at once")
	case <-time.After(30 * time.Millisecond):
	}
	done()
	<-second
	if n := h.bot.reads.Load(); n != 0 {
		t.Fatalf("%d reads are never given back", n)
	}
}

func TestALinkIsTakenFromTheText(t *testing.T) {
	h, log := configHarness(t)
	for _, text := range []string{"vless://" + secretUUID + "@de.example.net:443#Work", "here:\nss://" + secretUUID + "@192.0.2.1:8388", confFile, "/add trojan://" + secretUUID + "@de.example.net:443"} {
		n := len(h.be.read)
		h.sendText(500, text)
		if len(h.be.read) != n+1 {
			t.Fatalf("not read: %.20q", text)
		}
	}
	if n := len(h.api.callsTo("deleteMessage")); n != 4 {
		t.Fatalf("deleted %d messages of 4", n)
	}
	h.noSecret(log)
}

func TestAPhotoOfAQRCode(t *testing.T) {
	h, log := configHarness(t)
	link := "vless://" + secretUUID + "@de.example.net:443#Work"
	h.api.files = map[string][]byte{"big": qrPicture(t, link), "small": []byte("x")}
	h.send(&Message{Chat: Chat{ID: 500}, Photo: []PhotoSize{{FileID: "small", Width: 90, Height: 90, FileSize: 1}, {FileID: "big", Width: 800, Height: 800, FileSize: 9000}}})
	if len(h.be.readRaw) != 1 || h.be.readRaw[0] != link {
		t.Fatalf("read %q", h.be.readRaw)
	}
	h.noSecret(log)
	// A picture with no code says what to do, and is deleted all the same.
	var blank bytes.Buffer
	if err := png.Encode(&blank, image.NewGray(image.Rect(0, 0, 200, 200))); err != nil {
		t.Fatal(err)
	}
	h.api.files["big"] = blank.Bytes()
	h.send(&Message{Chat: Chat{ID: 500}, Photo: []PhotoSize{{FileID: "big", Width: 200, Height: 200, FileSize: 100}}})
	if text, _, _ := h.shown(); !strings.Contains(text, "No QR code could be read") || len(h.api.callsTo("deleteMessage")) != 2 {
		t.Fatalf("got %s", text)
	}
}

// What is not a connection file is refused before it costs anything: by its size in the message
// without a download, by the size that really arrives, by its bytes.
func TestFilesThatAreRefused(t *testing.T) {
	h, _ := configHarness(t)
	h.send(&Message{Chat: Chat{ID: 500}, Document: &Document{FileID: "f1", FileName: "a.conf", FileSize: maxFile + 1}})
	if n := len(h.api.callsTo("getFile")) + len(h.api.callsTo("download")); n != 0 {
		t.Fatalf("a file too large by its own word was asked for (%d calls)", n)
	}
	if text, _, _ := h.shown(); !strings.Contains(text, "too large") {
		t.Fatalf("got %s", text)
	}
	h.api.files = map[string][]byte{"f1": bytes.Repeat([]byte("a"), maxFile+100)}
	h.send(&Message{Chat: Chat{ID: 500}, Document: &Document{FileID: "f1", FileName: "a.conf", FileSize: 10}}) // a lie
	if text, _, _ := h.shown(); !strings.Contains(text, "too large") {
		t.Fatalf("got %s", text)
	}
	h.sendFile(500, "a.conf", []byte("MZ\x00\x01"))
	if text, _, _ := h.shown(); !strings.Contains(text, "not text") {
		t.Fatalf("got %s", text)
	}
	h.send(&Message{Chat: Chat{ID: 500}, Photo: []PhotoSize{{FileID: "f1", Width: 9000, Height: 9000, FileSize: 100}}}) // a decompression bomb
	if text, _, _ := h.shown(); !strings.Contains(text, "too large") {
		t.Fatalf("got %s", text)
	}
	if len(h.be.read) != 0 {
		t.Fatalf("read %+v", h.be.read)
	}
}

func TestDownloadRefusesAPathOfItsOwn(t *testing.T) {
	c := NewClient("http://192.0.2.1", testToken, nil)
	for _, p := range []string{"", "/etc/passwd", "../x", "a/../../b", "a?b", "a#b", `a\b`, "a%2e%2e/b", "http://x/y"} {
		if _, err := c.Download(context.Background(), p, 10); err == nil || strings.Contains(err.Error(), testToken) {
			t.Fatalf("%q: %v", p, err)
		}
	}
}

func TestADownloadErrorHidesTheToken(t *testing.T) {
	h, log := configHarness(t)
	h.api.on("getFile", func(map[string]any) (int, string) {
		h.api.srv.CloseClientConnections()
		return 200, `{"ok":true,"result":{"file_path":"files/none"}}`
	})
	h.sendFile(500, "a.conf", []byte(confFile))
	h.noSecret(log)
}

// A web address may be a subscription or a site: the person says which, and only then is it fetched.
func TestAWebAddressIsAskedAbout(t *testing.T) {
	h, log := configHarness(t)
	h.be.imp.Sub = "Provider"
	h.sendText(500, "https://sub.example.net/s/"+secretUUID)
	if len(h.be.read) != 0 {
		t.Fatal("an address was fetched before anybody said it was a subscription")
	}
	h.tap(500, "subscription")
	if len(h.be.read) != 1 || h.be.read[0].URL != "https://sub.example.net/s/"+secretUUID {
		t.Fatalf("read %+v", h.be.read)
	}
	if d := h.api.callsTo("deleteMessage"); len(d) != 1 || d[0].Params["message_id"] != float64(7000) {
		t.Fatalf("the message with the address stays: %v", d)
	}
	h.noSecret(log)
	h.sendText(500, "https://example.com/watch?v=1")
	h.tap(500, "A site")
	if len(h.be.traced) != 1 || h.be.traced[0] != "example.com" {
		t.Fatalf("traced %v", h.be.traced)
	}
}

func TestSeveralConnectionsBecomeAGroup(t *testing.T) {
	h, _ := configHarness(t)
	h.be.imp = ImportPreview{Ticket: "t2", Total: 12, Skipped: []string{"line 3: bad port"}, SameHost: "nl", SameName: "NL"}
	for i := 0; i < 12; i++ {
		h.be.imp.Items = append(h.be.imp.Items, ImportItem{Name: "N" + itoa(i), Kind: "vless", Server: "192.0.2.9:443"})
	}
	h.be.imp.Items[0].Have = "NL"
	h.sendText(500, "vless://"+secretUUID+"@de.example.net:443")
	text, _, _ := h.shown()
	for _, want := range []string{"already here as «NL»", "Could not be read: 1", "bad port", "4 more"} {
		if !strings.Contains(text, want) {
			t.Fatalf("lacks %q:\n%s", want, text)
		}
	}
	if _, ok := h.find("Replace «NL»"); !ok {
		t.Fatal("no replacement offered for the same server")
	}
	h.tap(500, "the fastest works")
	if len(h.be.saved) != 1 || h.be.saved[0] != "t2/Fastest" {
		t.Fatalf("saved %v", h.be.saved)
	}
}

func TestCancelForgetsTheFile(t *testing.T) {
	h, _ := configHarness(t)
	h.sendFile(500, "travel.conf", []byte(confFile))
	h.tap(500, "Cancel")
	if len(h.be.dropped) != 1 || h.be.dropped[0] != "t1" || len(h.be.saved) != 0 {
		t.Fatalf("dropped %v saved %v", h.be.dropped, h.be.saved)
	}
}

// Replacing a connection's file keeps the connection: the new file is asked for from its page, the
// difference is shown without keys, and the yes carries the version the preview was made from.
func TestAConnectionGetsANewFile(t *testing.T) {
	h, log := configHarness(t)
	h.sendText(500, "/connections")
	h.tap(500, "NL")
	h.tap(500, "New file")
	h.sendFile(500, "new.conf", []byte(confFile))
	text, _, _ := h.shown()
	if !strings.Contains(text, "nl.example.net:51820") || !strings.Contains(text, "new.example.net:443") || !strings.Contains(text, "the keys change") || !strings.Contains(text, "is deleted from the chat") {
		t.Fatalf("preview %s", text)
	}
	h.tap(500, "Replace")
	if len(h.be.swapped) != 1 || h.be.swapped[0] != "t1/nl/r1" || len(h.be.saved) != 0 {
		t.Fatalf("swapped %v, saved %v", h.be.swapped, h.be.saved)
	}
	h.noSecret(log)
}

func TestAFileFromSomebodyElseIsNotRead(t *testing.T) {
	h, _ := configHarness(t)
	h.st.t.Chats = append(h.st.t.Chats, viewerChat, viewerGroup)
	h.sendFile(viewerChat.ID, "a.conf", []byte(confFile))
	h.sendFile(31337, "a.conf", []byte(confFile))
	h.bot.handle(context.Background(), Update{Message: &Message{MessageID: 5, Date: testNow.Unix(), Chat: Chat{ID: viewerGroup.ID, Type: "group"},
		From: &User{ID: owner.ID, FirstName: "Sam"}, Document: &Document{FileID: "f1", FileName: "a.conf"}}})
	h.settle()
	if n := len(h.api.callsTo("getFile")); n != 0 || len(h.be.read) != 0 {
		t.Fatalf("a file was downloaded for somebody who may not add one (%d)", n)
	}
}

func TestARefusedFileSaysWhyInTheChatsLanguage(t *testing.T) {
	h, _ := configHarness(t)
	h.be.readErr = errors.New("no connection in this file")
	h.sendFile(500, "a.conf", []byte(confFile))
	if text, _, _ := h.shown(); !strings.Contains(text, "no connection in this file") || !strings.Contains(text, "is deleted from the chat") {
		t.Fatalf("got %s", text)
	}
	h.be.readErr = ErrTicket
	h.sendFile(500, "a.conf", []byte(confFile))
	if text, _, _ := h.shown(); !strings.Contains(text, "no longer kept in memory") {
		t.Fatalf("got %s", text)
	}
}

// The backup's message is deleted by itself, by the clock kept in the settings.
func TestABackupMessageGoesAway(t *testing.T) {
	h, _ := configHarness(t)
	now := testNow
	h.bot.now = func() time.Time { return now }
	h.be.pin = "4711"
	h.press(500, cbAsk+actBackup)
	h.tap(500, "Send the backup")
	h.typePIN(500, "4711")
	docs := h.api.callsTo("sendDocument")
	if len(docs) != 1 || len(h.st.Telegram().Expire) != 1 {
		t.Fatalf("documents %d, expiry %+v", len(docs), h.st.Telegram().Expire)
	}
	h.bot.expireOnce(context.Background())
	if len(h.api.callsTo("deleteMessage")) != 0 {
		t.Fatal("deleted before its time")
	}
	now = now.Add(backupStays + time.Second)
	h.bot.expireOnce(context.Background())
	d := h.api.callsTo("deleteMessage")
	if len(d) != 1 || d[0].Params["message_id"] != float64(docs[0].ID) || len(h.st.Telegram().Expire) != 0 {
		t.Fatalf("deleted %v, left %+v", d, h.st.Telegram().Expire)
	}
}

func qrPicture(t *testing.T, text string) []byte {
	t.Helper()
	code, err := qr.Encode(text)
	if err != nil {
		t.Fatal(err)
	}
	const module, quiet = 6, 4
	n := code.Size
	img := image.NewGray(image.Rect(0, 0, (n+2*quiet)*module, (n+2*quiet)*module))
	for i := range img.Pix {
		x, y := i%img.Stride/module-quiet, i/img.Stride/module-quiet
		if x < 0 || y < 0 || x >= n || y >= n || !code.Modules[y][x] {
			img.Pix[i] = 255
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
