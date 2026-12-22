// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package help lets a person show one blocked call to someone they trust and
// get an opinion back (docs/ask-a-contact.md). Reports travel as sealed files
// the person sends themselves: no server of ours carries or sees them.
package help

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	context   = "aiaiowe-help-v0\n"
	cardType  = "AIAIOWE CONTACT CARD"
	keyType   = "AIAIOWE CONTACT PRIVATE KEY"
	sealSize  = 1216 // ML-KEM-768 + X25519 public key
	plainSize = 8192 // every message is padded to this, so its size says nothing
	headSize  = 4 + ed25519.PublicKeySize + ed25519.SignatureSize
	// MaxFile bounds what is read from a file someone sent.
	MaxFile = 16 << 10
)

var (
	kem  = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA256()
	aead = hpke.ChaCha20Poly1305()
)

// Card is the public half of a person's contact key.
type Card struct {
	Sign ed25519.PublicKey `json:"sign"`
	Seal []byte            `json:"seal"`
}

func (c Card) bytes() []byte { return append(slices.Clone([]byte(c.Sign)), c.Seal...) }

func (c Card) valid() error {
	if len(c.Sign) != ed25519.PublicKeySize || len(c.Seal) != sealSize {
		return errors.New("contact card: wrong key size")
	}
	_, err := kem.NewPublicKey(c.Seal)
	return err
}

// Armor is the card as text that survives mail and chat.
func (c Card) Armor() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: cardType, Bytes: c.bytes()}))
}

// ParseCard reads the first card in text.
func ParseCard(text []byte) (Card, error) {
	b, _ := pem.Decode(bytes.ReplaceAll(text, []byte("\r\n"), []byte("\n")))
	if b == nil || b.Type != cardType || len(b.Bytes) != ed25519.PublicKeySize+sealSize {
		return Card{}, errors.New("this is not a contact card")
	}
	c := Card{Sign: b.Bytes[:ed25519.PublicKeySize], Seal: b.Bytes[ed25519.PublicKeySize:]}
	return c, c.valid()
}

// Fingerprint is 30 digits (about 100 bits) to read aloud, the length Signal
// uses for one person's half of a safety number.
func (c Card) Fingerprint() string {
	h := sha256.Sum256(append([]byte(context+"card\n"), c.bytes()...))
	var g []string
	for i := range 6 {
		n := uint64(h[5*i])<<32 | uint64(binary.BigEndian.Uint32(h[5*i+1:]))
		g = append(g, fmt.Sprintf("%05d", n%100000))
	}
	return strings.Join(g, " ")
}

// SameFingerprint compares what a person typed, ignoring spaces and dashes.
func (c Card) SameFingerprint(typed string) bool {
	strip := strings.NewReplacer(" ", "", "-", "", "\t", "")
	return strip.Replace(typed) == strip.Replace(c.Fingerprint())
}

// Key is this person's own contact key.
type Key struct {
	sign ed25519.PrivateKey
	seal hpke.PrivateKey
}

// Card returns the public half.
func (k *Key) Card() Card {
	return Card{Sign: k.sign.Public().(ed25519.PublicKey), Seal: k.seal.PublicKey().Bytes()}
}

// NewKey makes a contact key.
func NewKey() (*Key, error) {
	_, s, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	e, err := kem.GenerateKey()
	return &Key{s, e}, err
}

// Dir is the folder beside the sensor config that holds the contact key,
// the contact list and the questions asked. Agents are denied it.
type Dir string

func (d Dir) file(name string) string { return filepath.Join(string(d), name) }

// Key loads the contact key, making one the first time.
func (d Dir) Key() (*Key, error) {
	b, err := os.ReadFile(d.file("contact.key"))
	if errors.Is(err, os.ErrNotExist) {
		return d.newKey()
	}
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil || p.Type != keyType || len(p.Bytes) <= ed25519.SeedSize {
		return nil, fmt.Errorf("%s is damaged", d.file("contact.key"))
	}
	e, err := kem.NewPrivateKey(p.Bytes[ed25519.SeedSize:])
	if err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", d.file("contact.key"), err)
	}
	return &Key{ed25519.NewKeyFromSeed(p.Bytes[:ed25519.SeedSize]), e}, nil
}

func (d Dir) newKey() (*Key, error) {
	k, err := NewKey()
	if err != nil {
		return nil, err
	}
	e, err := k.seal.Bytes()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return nil, err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: keyType, Bytes: append(slices.Clone(k.sign.Seed()), e...)})
	return k, WriteNew(d.file("contact.key"), b)
}

// WriteNew creates a private file and never replaces one.
func WriteNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

// Contact is someone whose card this person has checked.
type Contact struct {
	Name string `json:"name"`
	Card
	Added time.Time `json:"added"`
}

var reName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

// Contacts lists the contacts by name. A damaged file is an error, never an
// empty list: silently losing a contact would hide a changed key.
func (d Dir) Contacts() ([]Contact, error) {
	var cs []Contact
	if err := d.load("contacts.json", &cs); err != nil {
		return nil, err
	}
	for _, c := range cs {
		if err := c.valid(); err != nil || !reName.MatchString(c.Name) {
			return nil, fmt.Errorf("%s is damaged", d.file("contacts.json"))
		}
	}
	return cs, nil
}

// CheckNew reports why a card cannot be added under name.
func (d Dir) CheckNew(name string, card Card) error {
	if !reName.MatchString(name) {
		return errors.New("a contact name is 1 to 32 letters, digits, - or _")
	}
	k, err := d.Key()
	if err != nil {
		return err
	}
	if k.Card().Sign.Equal(card.Sign) {
		return errors.New("that is your own card")
	}
	cs, err := d.Contacts()
	if err != nil {
		return err
	}
	for _, c := range cs {
		switch {
		case strings.EqualFold(c.Name, name):
			return fmt.Errorf("you already have a contact called %s. If their key changed, find out why, then run: aiaiowe-sensor contact remove %s", c.Name, c.Name)
		case c.Sign.Equal(card.Sign) || bytes.Equal(c.Seal, card.Seal):
			return fmt.Errorf("you already have this card, as %s", c.Name)
		}
	}
	return nil
}

// Add stores a card the person has checked.
func (d Dir) Add(name string, card Card) error {
	if err := d.CheckNew(name, card); err != nil {
		return err
	}
	cs, err := d.Contacts()
	if err != nil {
		return err
	}
	cs = append(cs, Contact{Name: name, Card: card, Added: time.Now().UTC()})
	slices.SortFunc(cs, func(a, b Contact) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return d.save("contacts.json", cs)
}

// Remove forgets a contact. It reports whether there was one.
func (d Dir) Remove(name string) (bool, error) {
	cs, err := d.Contacts()
	if err != nil {
		return false, err
	}
	n := len(cs)
	cs = slices.DeleteFunc(cs, func(c Contact) bool { return strings.EqualFold(c.Name, name) })
	if len(cs) == n {
		return false, nil
	}
	return true, d.save("contacts.json", cs)
}

func (d Dir) load(name string, v any) error {
	b, err := os.ReadFile(d.file(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s is damaged: %w", d.file(name), err)
	}
	return nil
}

func (d Dir) save(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return err
	}
	tmp := d.file(name + ".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.file(name))
}

// signed binds a message to its one recipient, so that a report passed on to
// someone else does not verify there.
func signed(to Card, body []byte) []byte {
	h := sha256.Sum256(to.bytes())
	return slices.Concat([]byte(context), h[:], body)
}

// Seal signs body, pads it and encrypts it to one person.
func (k *Key) Seal(to Card, body []byte) ([]byte, error) { return k.sealAs(to, to, body) }

// sealAs signs for one card and encrypts to another. Only a test, playing a
// recipient who passes a report on, gives two different ones.
func (k *Key) sealAs(signFor, to Card, body []byte) ([]byte, error) {
	if len(body) > plainSize-headSize {
		return nil, errors.New("the message is too long: shorten the question, or leave the command out")
	}
	pk, err := kem.NewPublicKey(to.Seal)
	if err != nil {
		return nil, err
	}
	p := make([]byte, plainSize)
	binary.BigEndian.PutUint32(p, uint32(len(body)))
	copy(p[4:], k.sign.Public().(ed25519.PublicKey))
	copy(p[4+ed25519.PublicKeySize:], ed25519.Sign(k.sign, signed(signFor, body)))
	copy(p[headSize:], body)
	ct, err := hpke.Seal(pk, kdf, aead, []byte(context), p)
	return append([]byte(context), ct...), err
}

// Open decrypts a file and returns the contact who signed it.
func (k *Key) Open(file []byte, contacts []Contact) (Contact, []byte, error) {
	ct, ok := bytes.CutPrefix(file, []byte(context))
	if !ok {
		return Contact{}, nil, errors.New("this is not an AIAIOWE help file")
	}
	p, err := hpke.Open(k.seal, kdf, aead, []byte(context), ct)
	if err != nil || len(p) != plainSize {
		return Contact{}, nil, errors.New("this file was not made for you, or it was damaged on the way")
	}
	n := int(binary.BigEndian.Uint32(p))
	if n > plainSize-headSize {
		return Contact{}, nil, errors.New("this file is damaged")
	}
	from := ed25519.PublicKey(p[4 : 4+ed25519.PublicKeySize])
	body := p[headSize : headSize+n]
	i := slices.IndexFunc(contacts, func(c Contact) bool { return c.Sign.Equal(from) })
	if i < 0 {
		return Contact{}, nil, errors.New("the sender is not one of your contacts, so nothing is shown")
	}
	if !ed25519.Verify(from, signed(k.Card(), body), p[4+ed25519.PublicKeySize:headSize]) {
		return Contact{}, nil, fmt.Errorf("%s did not write this for you, so nothing is shown", contacts[i].Name)
	}
	return contacts[i], body, nil
}
