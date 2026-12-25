// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"
)

func tlsExpectDerError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected DerError %q, got nil", want)
	}
	var derErr *DerError
	if !errors.As(err, &derErr) {
		t.Fatalf("expected DerError, got %T %v", err, err)
	}
	if derErr.Message != want {
		t.Fatalf("DerError = %q, want %q", derErr.Message, want)
	}
}

func TestTLSDEREncodeDecodeRoundTrip(t *testing.T) {
	integerZero, err := derEncodeInteger(big.NewInt(0))
	if err != nil {
		t.Fatalf("encode 0: %v", err)
	}
	if got := hex.EncodeToString(integerZero); got != "020100" {
		t.Fatalf("integer 0 = %s", got)
	}
	integerHigh, err := derEncodeInteger(big.NewInt(128))
	if err != nil {
		t.Fatalf("encode 128: %v", err)
	}
	if got := hex.EncodeToString(integerHigh); got != "02020080" {
		t.Fatalf("integer 128 = %s", got)
	}
	if _, err := derEncodeInteger(big.NewInt(-1)); err == nil {
		t.Fatal("expected negative integer refusal")
	} else {
		tlsExpectDerError(t, err, "negative DER integer unsupported")
	}
	oid, err := derEncodeOID("1.2.840.113549.1.1.11")
	if err != nil {
		t.Fatalf("encode oid: %v", err)
	}
	if got := hex.EncodeToString(oid); got != "06092a864886f70d01010b" {
		t.Fatalf("oid = %s", got)
	}
	if _, err := derEncodeOID("1"); err == nil {
		tlsExpectDerError(t, err, "bad OID")
	}
	if _, err := derEncodeOID("1.x.2"); err == nil {
		tlsExpectDerError(t, err, "bad OID")
	}

	encoded := derEncodeSequence(
		integerZero,
		integerHigh,
		oid,
		derEncodeOctetString([]byte("abc")),
		derEncodeBitString([]byte{1, 2, 3}, 0),
	)
	root, err := derReadNode(encoded, 0, len(encoded))
	if err != nil {
		t.Fatalf("read root: %v", err)
	}
	if root.tag != 0x30 || root.end != len(encoded) {
		t.Fatalf("unexpected root: %+v", root)
	}
	children, err := derChildren(encoded, root)
	if err != nil {
		t.Fatalf("children: %v", err)
	}
	if len(children) != 5 {
		t.Fatalf("children = %d", len(children))
	}
	zero, err := derDecodeInteger(encoded, children[0])
	if err != nil || zero.Sign() != 0 {
		t.Fatalf("decode 0: %v %v", zero, err)
	}
	high, err := derDecodeInteger(encoded, children[1])
	if err != nil || high.Int64() != 128 {
		t.Fatalf("decode 128: %v %v", high, err)
	}
	decodedOID, err := derDecodeOID(encoded, children[2])
	if err != nil || decodedOID != "1.2.840.113549.1.1.11" {
		t.Fatalf("decode oid: %q %v", decodedOID, err)
	}
	if got := string(derContentOf(encoded, children[3])); got != "abc" {
		t.Fatalf("octet content = %q", got)
	}
	bits, err := derDecodeBitString(encoded, children[4])
	if err != nil || !bytes.Equal(bits, []byte{1, 2, 3}) {
		t.Fatalf("bit string = %v %v", bits, err)
	}
	if raw := derRawNode(encoded, children[0]); !bytes.Equal(raw, integerZero) {
		t.Fatalf("raw node mismatch: %x", raw)
	}
	if got := hex.EncodeToString(derEncodeTLV(0x04, bytes.Repeat([]byte{0xaa}, 128))[:3]); got != "048180" {
		t.Fatalf("long length encoding = %s", got)
	}
}

func TestTLSDERRefusesMalformedInput(t *testing.T) {
	_, err := derReadNode([]byte{0x30}, 0, 1)
	tlsExpectDerError(t, err, "truncated DER header")

	_, err = derReadNode([]byte{0x1f, 0x01}, 0, 2)
	tlsExpectDerError(t, err, "high-tag-number DER unsupported")

	_, err = derReadNode([]byte{0x30, 0x80}, 0, 2)
	tlsExpectDerError(t, err, "indefinite DER length")

	_, err = derReadNode([]byte{0x30, 0x85, 0x01}, 0, 3)
	tlsExpectDerError(t, err, "DER length too large")

	_, err = derReadNode([]byte{0x30, 0x82, 0x01}, 0, 3)
	tlsExpectDerError(t, err, "truncated DER length")

	_, err = derReadNode([]byte{0x30, 0x03, 0x01, 0x02}, 0, 4)
	tlsExpectDerError(t, err, "DER value past end of buffer")

	primitive, err := derReadNode([]byte{0x02, 0x01, 0x00}, 0, 3)
	if err != nil {
		t.Fatalf("read primitive: %v", err)
	}
	_, err = derChildren([]byte{0x02, 0x01, 0x00}, primitive)
	tlsExpectDerError(t, err, "primitive DER node has no children")

	_, err = derDecodeInteger([]byte{0x02, 0x00}, mustDERNode(t, []byte{0x02, 0x00}))
	tlsExpectDerError(t, err, "bad DER integer")

	_, err = derDecodeInteger([]byte{0x02, 0x01, 0x80}, mustDERNode(t, []byte{0x02, 0x01, 0x80}))
	tlsExpectDerError(t, err, "negative DER integer")

	_, err = derDecodeOID([]byte{0x04, 0x01, 0x00}, mustDERNode(t, []byte{0x04, 0x01, 0x00}))
	tlsExpectDerError(t, err, "bad DER OID")

	_, err = derDecodeBitString([]byte{0x03, 0x00}, mustDERNode(t, []byte{0x03, 0x00}))
	tlsExpectDerError(t, err, "bad BIT STRING")

	_, err = derDecodeBitString([]byte{0x03, 0x02, 0x08, 0x00}, mustDERNode(t, []byte{0x03, 0x02, 0x08, 0x00}))
	tlsExpectDerError(t, err, "bad BIT STRING padding")

	// Trailing content is detected when a constructed node's children do not
	// exhaust the content.
	badSeq := []byte{0x30, 0x03, 0x05, 0x00, 0x05}
	_, err = derChildren(badSeq, mustDERNode(t, badSeq))
	if err == nil {
		t.Fatal("expected trailing DER content refusal")
	}
}

func mustDERNode(t *testing.T, raw []byte) derNode {
	t.Helper()
	node, err := derReadNode(raw, 0, len(raw))
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	return node
}

func tlsTimeNode(t *testing.T, tag byte, text string) ([]byte, derNode) {
	t.Helper()
	raw := derEncodeTLV(tag, []byte(text))
	return raw, mustDERNode(t, raw)
}

func TestTLSParseTime(t *testing.T) {
	cases := []struct {
		tag  byte
		text string
		want time.Time
	}{
		{0x17, "231123123456Z", time.Date(2023, 11, 23, 12, 34, 56, 0, time.UTC)},
		{0x17, "991231235959Z", time.Date(1999, 12, 31, 23, 59, 59, 0, time.UTC)},
		{0x17, "500101000000Z", time.Date(1950, 1, 1, 0, 0, 0, 0, time.UTC)},
		{0x17, "491231000000Z", time.Date(2049, 12, 31, 0, 0, 0, 0, time.UTC)},
		{0x17, "2311231234Z", time.Date(2023, 11, 23, 12, 34, 0, 0, time.UTC)},
		{0x18, "20231123123456Z", time.Date(2023, 11, 23, 12, 34, 56, 0, time.UTC)},
		{0x18, "20231123123456.789Z", time.Date(2023, 11, 23, 12, 34, 56, 789_000_000, time.UTC)},
		{0x18, "20231123123456.7Z", time.Date(2023, 11, 23, 12, 34, 56, 700_000_000, time.UTC)},
		{0x18, "20231123123456+0200", time.Date(2023, 11, 23, 10, 34, 56, 0, time.UTC)},
		{0x18, "20231123123456-0130", time.Date(2023, 11, 23, 14, 4, 56, 0, time.UTC)},
	}
	for _, c := range cases {
		raw, node := tlsTimeNode(t, c.tag, c.text)
		got, err := derParseTime(raw, node)
		if err != nil {
			t.Fatalf("parseTime(%q): %v", c.text, err)
		}
		if !got.Equal(c.want) {
			t.Fatalf("parseTime(%q) = %s, want %s", c.text, got, c.want)
		}
	}

	badCases := []struct {
		tag  byte
		text string
		want string
	}{
		{0x17, "20231123123456", "bad UTCTime"},
		{0x17, "231123123456", "bad UTCTime"},
		{0x18, "not-a-time", "bad GeneralizedTime"},
		{0x18, "20260231000000Z", "time out of range"},
		{0x18, "20231301000000Z", "time out of range"},
		{0x16, "20231123123456Z", "bad time tag"},
	}
	for _, c := range badCases {
		raw, node := tlsTimeNode(t, c.tag, c.text)
		_, err := derParseTime(raw, node)
		tlsExpectDerError(t, err, c.want)
	}
}
