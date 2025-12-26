package pkcs11

import (
	"testing"

	mpkcs11 "github.com/miekg/pkcs11"
)

func TestPKCS11URI_IDBytesPercentEncoded(t *testing.T) {
	uri, err := parsePKCS11URI("pkcs11:id=%01%02%FF")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	got := uri.idBytes()
	want := []byte{0x01, 0x02, 0xFF}
	if len(got) != len(want) {
		t.Fatalf("length mismatch: got %d want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("byte %d mismatch: got %02X want %02X", i, got[i], want[i])
		}
	}
}

func TestPKCS11URI_IDBytesHex(t *testing.T) {
	uri, err := parsePKCS11URI("pkcs11:id=0A0B0C")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	got := uri.idBytes()
	want := []byte{0x0A, 0x0B, 0x0C}
	if len(got) != len(want) {
		t.Fatalf("length mismatch: got %d want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("byte %d mismatch: got %02X want %02X", i, got[i], want[i])
		}
	}
}

func TestBuildPKCS11URI_PercentEncodeID(t *testing.T) {
	uri := buildPKCS11URI("tok", "ser", "lbl", []byte{0x01, 0xFF}, "cert")
	const expected = "pkcs11:token=tok;serial=ser;object=lbl;id=%01%FF;type=cert"
	if uri != expected {
		t.Fatalf("uri mismatch: got %q want %q", uri, expected)
	}
}

func TestParsePKCS11URI_InvalidComponent(t *testing.T) {
	if _, err := parsePKCS11URI("pkcs11:token"); err == nil {
		t.Fatalf("expected error for invalid component")
	}
}

func TestParsePKCS11URI_ErrorsAndEmptyTokens(t *testing.T) {
	// empty
	if _, err := parsePKCS11URI(""); err == nil {
		t.Fatalf("expected error for empty URI")
	}
	// wrong prefix
	if _, err := parsePKCS11URI("http:token=tok"); err == nil {
		t.Fatalf("expected error for wrong prefix")
	}
	// invalid percent-encoding
	if _, err := parsePKCS11URI("pkcs11:id=%ZZ"); err == nil {
		t.Fatalf("expected error for invalid percent-encoding")
	}
	// multiple semicolons should be skipped
	u, err := parsePKCS11URI("pkcs11:;;token=tok;;id=61")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if u.attr("token") != "tok" {
		t.Fatalf("unexpected token: %q", u.attr("token"))
	}
}

func TestIDBytes_ASCII(t *testing.T) {
	u, err := parsePKCS11URI("pkcs11:id=abc")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	got := u.idBytes()
	want := []byte("abc")
	if string(got) != string(want) {
		t.Fatalf("ascii id mismatch: got %v want %v", got, want)
	}
}

func TestSlotID_ObjectLabel_MatchesSlot(t *testing.T) {
	u, err := parsePKCS11URI("pkcs11:slot-id=42;object=myobj;token=TokA;serial=S1;model=M;manufacturer=MF")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if sid, ok, err := u.slotID(); err != nil || !ok || sid != 42 {
		t.Fatalf("slotID parse wrong: sid=%d ok=%v err=%v", sid, ok, err)
	}
	if u.objectLabel() != "myobj" {
		t.Fatalf("objectLabel wrong: %q", u.objectLabel())
	}

	// build a tokenInfo that matches after trimming
	ti := mpkcs11.TokenInfo{Label: "TokA\x00\x00", SerialNumber: "S1\x00", Model: "M\x00", ManufacturerID: "MF\x00"}
	if !u.matchesSlot(42, ti) {
		t.Fatalf("expected matchesSlot to be true")
	}

	// mismatch slot
	if u.matchesSlot(7, ti) {
		t.Fatalf("expected matchesSlot false for wrong slot")
	}
	// mismatch token
	ti2 := ti
	ti2.Label = "Other"
	if u.matchesSlot(42, ti2) {
		t.Fatalf("expected matchesSlot false for wrong token label")
	}
}

func TestIDBytes_EmptyAndSlotIDErrors(t *testing.T) {
	// no id attribute -> nil
	u, err := parsePKCS11URI("pkcs11:token=tok")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if got := u.idBytes(); got != nil {
		t.Fatalf("expected nil idBytes for missing id, got %v", got)
	}

	// invalid slot-id: create normal then override to invalid value
	u2, _ := parsePKCS11URI("pkcs11:slot-id=123")
	// manually set bad value
	u2.attrs["slot-id"] = "bad"
	if _, _, err := u2.slotID(); err == nil {
		t.Fatalf("expected error for invalid slot-id value")
	}
}

func TestIDBytes_EdgeCases(t *testing.T) {
	// directly construct pkcs11URI to bypass PathUnescape validation
	u := &pkcs11URI{raw: "", attrs: map[string]string{"id": "%A"}}
	got := u.idBytes()
	if string(got) != "%A" {
		t.Fatalf("expected %%A -> %%A, got %v", got)
	}

	// hex decode failure (even length but invalid hex) should fall back to ascii
	u2 := &pkcs11URI{raw: "", attrs: map[string]string{"id": "GG"}}
	got2 := u2.idBytes()
	if string(got2) != "GG" {
		t.Fatalf("expected GG -> GG, got %v", got2)
	}

	// percent branch with invalid hex nibble should return nil (hex.DecodeString error)
	u3 := &pkcs11URI{raw: "", attrs: map[string]string{"id": "%G1"}}
	if got3 := u3.idBytes(); got3 != nil {
		t.Fatalf("expected nil for invalid percent hex, got %v", got3)
	}
}

func TestSlotIDMissingAndMatchesSlotVariants(t *testing.T) {
	// missing slot-id
	u, err := parsePKCS11URI("pkcs11:token=tok")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if sid, ok, err := u.slotID(); err != nil || ok || sid != 0 {
		t.Fatalf("expected empty slot-id -> (0,false,nil), got sid=%d ok=%v err=%v", sid, ok, err)
	}

	// serial mismatch
	u2, _ := parsePKCS11URI("pkcs11:token=Tok;serial=S1")
	ti := mpkcs11.TokenInfo{Label: "Tok", SerialNumber: "S2"}
	if u2.matchesSlot(0, ti) {
		t.Fatalf("expected serial mismatch to return false")
	}

	// model mismatch
	u3, _ := parsePKCS11URI("pkcs11:model=M1")
	ti2 := mpkcs11.TokenInfo{Label: "", SerialNumber: "", Model: "M2"}
	if u3.matchesSlot(0, ti2) {
		t.Fatalf("expected model mismatch to return false")
	}

	// manufacturer mismatch
	u4, _ := parsePKCS11URI("pkcs11:manufacturer=MF1")
	ti3 := mpkcs11.TokenInfo{ManufacturerID: "MF2"}
	if u4.matchesSlot(0, ti3) {
		t.Fatalf("expected manufacturer mismatch to return false")
	}
}

func TestIDBytes_LowerHex(t *testing.T) {
	u, err := parsePKCS11URI("pkcs11:id=0a0b0c")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	got := u.idBytes()
	want := []byte{0x0a, 0x0b, 0x0c}
	if len(got) != len(want) {
		t.Fatalf("length mismatch: got %d want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("byte %d mismatch: got %02X want %02X", i, got[i], want[i])
		}
	}
}

func TestIDBytes_MixedPercentAndAscii(t *testing.T) {
	u := &pkcs11URI{raw: "", attrs: map[string]string{"id": "a%01b"}}
	got := u.idBytes()
	want := []byte{'a', 0x01, 'b'}
	if len(got) != len(want) {
		t.Fatalf("length mismatch: got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("byte %d mismatch: got %02X want %02X", i, got[i], want[i])
		}
	}
}
