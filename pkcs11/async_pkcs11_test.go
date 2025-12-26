package pkcs11

import (
	"os"
	"strings"
	"sync"
	"testing"

	mpkcs11 "github.com/miekg/pkcs11"
	"github.com/miekg/pkcs11/p11"
)

// simple in-test mock implementing PKCS11 interface
type mockPKCS11 struct {
	mu             sync.Mutex
	slots          []uint
	tokenInfos     map[uint]mpkcs11.TokenInfo
	nextSession    mpkcs11.SessionHandle
	sessions       map[mpkcs11.SessionHandle]uint
	sessionObjects map[mpkcs11.SessionHandle]map[mpkcs11.ObjectHandle][]*mpkcs11.Attribute
	findCursor     map[mpkcs11.SessionHandle][]mpkcs11.ObjectHandle
}

func (m *mockPKCS11) Initialize() error                             { return nil }
func (m *mockPKCS11) Finalize() error                               { return nil }
func (m *mockPKCS11) GetSlotList(tokenPresent bool) ([]uint, error) { return m.slots, nil }
func (m *mockPKCS11) GetSlotInfo(slot uint) (mpkcs11.SlotInfo, error) {
	return mpkcs11.SlotInfo{}, nil
}
func (m *mockPKCS11) GetTokenInfo(slot uint) (mpkcs11.TokenInfo, error) {
	if ti, ok := m.tokenInfos[slot]; ok {
		return ti, nil
	}
	return mpkcs11.TokenInfo{}, nil
}
func (m *mockPKCS11) OpenSession(slot uint, flags uint) (mpkcs11.SessionHandle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.nextSession
	m.nextSession++
	m.sessions[s] = slot
	m.sessionObjects[s] = map[mpkcs11.ObjectHandle][]*mpkcs11.Attribute{}
	return s, nil
}
func (m *mockPKCS11) CloseSession(session mpkcs11.SessionHandle) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, session)
	delete(m.sessionObjects, session)
	return nil
}
func (m *mockPKCS11) Login(session mpkcs11.SessionHandle, userType uint, pin string) error {
	return nil
}
func (m *mockPKCS11) Logout(session mpkcs11.SessionHandle) error { return nil }
func (m *mockPKCS11) FindObjectsInit(session mpkcs11.SessionHandle, template []*mpkcs11.Attribute) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	objs := []mpkcs11.ObjectHandle{}
	for obj, attrs := range m.sessionObjects[session] {
		match := true
		for _, t := range template {
			if t.Value == nil {
				found := false
				for _, a := range attrs {
					if a.Type == t.Type {
						found = true
						break
					}
				}
				if !found {
					match = false
					break
				}
			} else {
				found := false
				for _, a := range attrs {
					if a.Type == t.Type && string(a.Value) == string(t.Value) {
						found = true
						break
					}
				}
				if !found {
					match = false
					break
				}
			}
		}
		if match {
			objs = append(objs, obj)
		}
	}
	m.findCursor[session] = objs
	return nil
}
func (m *mockPKCS11) FindObjects(session mpkcs11.SessionHandle, max int) ([]mpkcs11.ObjectHandle, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.findCursor[session]
	if len(list) == 0 {
		return nil, false, nil
	}
	if max >= len(list) {
		r := list
		m.findCursor[session] = nil
		return r, true, nil
	}
	r := list[:max]
	m.findCursor[session] = list[max:]
	return r, true, nil
}
func (m *mockPKCS11) FindObjectsFinal(session mpkcs11.SessionHandle) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.findCursor[session] = nil
	return nil
}
func (m *mockPKCS11) GetAttributeValue(session mpkcs11.SessionHandle, obj mpkcs11.ObjectHandle, attrs []*mpkcs11.Attribute) ([]*mpkcs11.Attribute, error) {
	stored, ok := m.sessionObjects[session][obj]
	if !ok {
		return nil, nil
	}
	out := make([]*mpkcs11.Attribute, len(attrs))
	for i, req := range attrs {
		found := false
		for _, s := range stored {
			if s.Type == req.Type {
				out[i] = &mpkcs11.Attribute{Type: s.Type, Value: s.Value}
				found = true
				break
			}
		}
		if !found {
			out[i] = &mpkcs11.Attribute{Type: req.Type, Value: nil}
		}
	}
	return out, nil
}
func (m *mockPKCS11) DecryptInit(session mpkcs11.SessionHandle, mechanisms []*mpkcs11.Mechanism, key mpkcs11.ObjectHandle) error {
	return nil
}
func (m *mockPKCS11) Decrypt(session mpkcs11.SessionHandle, cipher []byte) ([]byte, error) {
	return cipher, nil // mock just returns the input
}

func TestTrimPaddedString(t *testing.T) {
	got := trimPaddedString(" test\t\x00\x00")
	if got != "test" {
		t.Fatalf("unexpected trim result: %q", got)
	}
}

func TestWithPKCS11Context_NoModule(t *testing.T) {
	// Ensure environment variable is not set
	original := os.Getenv(PKCS11ProviderModuleEnv)
	defer func() {
		if original != "" {
			os.Setenv(PKCS11ProviderModuleEnv, original)
		} else {
			os.Unsetenv(PKCS11ProviderModuleEnv)
		}
	}()
	os.Unsetenv(PKCS11ProviderModuleEnv)

	err := WithPKCS11Context(func(module p11.Module) error {
		return nil
	})
	if err == nil {
		t.Fatalf("Expected error when PKCS11_PROVIDER_MODULE is not set")
	}
	if !strings.Contains(err.Error(), "environment variable PKCS11_PROVIDER_MODULE not set") {
		t.Fatalf("Unexpected error message: %v", err)
	}
}
