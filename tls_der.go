// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// Minimal DER reader/writer used by the revocation checks and OCSP requests.
//
// Port of tls_der.ts / the helpers in tls_revocation.py. The accepted profile is
// the definite-length DER subset the revocation layer needs: TLV walking,
// INTEGER/OID/time codecs and the BIT STRING/OCTET STRING wrappers.

import (
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DerError reports malformed or unsupported DER input.
type DerError struct{ Message string }

func (e *DerError) Error() string { return e.Message }

func derError(message string) error { return &DerError{Message: message} }

type derNode struct {
	tag          byte
	start        int
	headerLen    int
	contentStart int
	contentLen   int
	end          int
}

func derReadNode(buf []byte, offset int, limit int) (derNode, error) {
	if offset < 0 || offset+2 > limit {
		return derNode{}, derError("truncated DER header")
	}
	tag := buf[offset]
	if tag&0x1f == 0x1f {
		return derNode{}, derError("high-tag-number DER unsupported")
	}
	lenByte := buf[offset+1]
	headerLen := 2
	contentLen := 0
	if lenByte < 0x80 {
		contentLen = int(lenByte)
	} else if lenByte == 0x80 {
		return derNode{}, derError("indefinite DER length")
	} else {
		count := int(lenByte & 0x7f)
		if count > 4 {
			return derNode{}, derError("DER length too large")
		}
		if offset+2+count > limit {
			return derNode{}, derError("truncated DER length")
		}
		for i := 0; i < count; i++ {
			contentLen = contentLen*256 + int(buf[offset+2+i])
		}
		headerLen = 2 + count
	}
	contentStart := offset + headerLen
	end := contentStart + contentLen
	if end > limit || end < contentStart {
		return derNode{}, derError("DER value past end of buffer")
	}
	return derNode{
		tag:          tag,
		start:        offset,
		headerLen:    headerLen,
		contentStart: contentStart,
		contentLen:   contentLen,
		end:          end,
	}, nil
}

func derChildren(buf []byte, node derNode) ([]derNode, error) {
	if node.tag&0x20 == 0 {
		return nil, derError("primitive DER node has no children")
	}
	result := make([]derNode, 0)
	offset := node.contentStart
	for offset < node.end {
		child, err := derReadNode(buf, offset, node.end)
		if err != nil {
			return nil, err
		}
		result = append(result, child)
		offset = child.end
	}
	if offset != node.end {
		return nil, derError("trailing DER content")
	}
	return result, nil
}

func derRawNode(buf []byte, node derNode) []byte {
	out := make([]byte, node.end-node.start)
	copy(out, buf[node.start:node.end])
	return out
}

func derContentOf(buf []byte, node derNode) []byte {
	out := make([]byte, node.end-node.contentStart)
	copy(out, buf[node.contentStart:node.end])
	return out
}

func derEncodeLength(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length)}
	}
	bytes := make([]byte, 0, 4)
	remaining := length
	for remaining > 0 {
		bytes = append([]byte{byte(remaining % 256)}, bytes...)
		remaining /= 256
	}
	out := make([]byte, 0, 1+len(bytes))
	out = append(out, byte(0x80|len(bytes)))
	out = append(out, bytes...)
	return out
}

func derEncodeTLV(tag byte, content []byte) []byte {
	length := derEncodeLength(len(content))
	out := make([]byte, 0, 1+len(length)+len(content))
	out = append(out, tag)
	out = append(out, length...)
	out = append(out, content...)
	return out
}

func derConcat(parts ...[]byte) []byte {
	total := 0
	for _, part := range parts {
		total += len(part)
	}
	out := make([]byte, 0, total)
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func derEncodeInteger(value *big.Int) ([]byte, error) {
	if value == nil {
		return nil, derError("negative DER integer unsupported")
	}
	if value.Sign() < 0 {
		return nil, derError("negative DER integer unsupported")
	}
	if value.Sign() == 0 {
		return derEncodeTLV(0x02, []byte{0}), nil
	}
	bytes := value.Bytes()
	if len(bytes) == 0 {
		return derEncodeTLV(0x02, []byte{0}), nil
	}
	if bytes[0]&0x80 != 0 {
		bytes = append([]byte{0}, bytes...)
	}
	return derEncodeTLV(0x02, bytes), nil
}

func derDecodeInteger(buf []byte, node derNode) (*big.Int, error) {
	if (node.tag != 0x02 && node.tag != 0x0a) || node.contentLen == 0 {
		return nil, derError("bad DER integer")
	}
	if buf[node.contentStart]&0x80 != 0 {
		return nil, derError("negative DER integer")
	}
	value := new(big.Int).SetBytes(buf[node.contentStart:node.end])
	return value, nil
}

func derEncodeOID(oid string) ([]byte, error) {
	parts := strings.Split(oid, ".")
	if len(parts) < 2 {
		return nil, derError("bad OID")
	}
	numbers := make([]uint64, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return nil, derError("bad OID")
		}
		value, err := strconv.ParseUint(part, 10, 63)
		if err != nil {
			return nil, derError("bad OID")
		}
		numbers = append(numbers, value)
	}
	bytes := []byte{byte(numbers[0]*40 + numbers[1])}
	for _, part := range numbers[2:] {
		if part == 0 {
			bytes = append(bytes, 0)
			continue
		}
		chunk := make([]byte, 0, 10)
		value := part
		for value > 0 {
			chunk = append([]byte{byte(value & 0x7f)}, chunk...)
			value >>= 7
		}
		for i := 0; i < len(chunk)-1; i++ {
			chunk[i] |= 0x80
		}
		bytes = append(bytes, chunk...)
	}
	return derEncodeTLV(0x06, bytes), nil
}

func derDecodeOID(buf []byte, node derNode) (string, error) {
	if node.tag != 0x06 || node.contentLen == 0 {
		return "", derError("bad DER OID")
	}
	first := buf[node.contentStart]
	parts := []string{strconv.FormatUint(uint64(first/40), 10), strconv.FormatUint(uint64(first%40), 10)}
	var value uint64
	for i := node.contentStart + 1; i < node.end; i++ {
		b := buf[i]
		value = (value << 7) | uint64(b&0x7f)
		if b&0x80 == 0 {
			parts = append(parts, strconv.FormatUint(value, 10))
			value = 0
		}
	}
	return strings.Join(parts, "."), nil
}

func derEncodeOctetString(bytes []byte) []byte {
	return derEncodeTLV(0x04, bytes)
}

func derEncodeBitString(bytes []byte, unusedBits byte) []byte {
	content := make([]byte, 0, 1+len(bytes))
	content = append(content, unusedBits)
	content = append(content, bytes...)
	return derEncodeTLV(0x03, content)
}

func derEncodeSequence(items ...[]byte) []byte {
	return derEncodeTLV(0x30, derConcat(items...))
}

var (
	derUTCTimeRe         = regexp.MustCompile(`^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})$`)
	derGeneralizedTimeRe = regexp.MustCompile(`^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.(\d+))?(Z|[+-]\d{4})$`)
)

func derParseTime(buf []byte, node derNode) (time.Time, error) {
	text := string(buf[node.contentStart:node.end])
	var matches []string
	var year int
	if node.tag == 0x17 {
		rest := derUTCTimeRe.FindStringSubmatch(text)
		if rest == nil {
			return time.Time{}, derError("bad UTCTime")
		}
		matches = rest
		yy, _ := strconv.Atoi(rest[1])
		if yy >= 50 {
			year = 1900 + yy
		} else {
			year = 2000 + yy
		}
	} else if node.tag == 0x18 {
		rest := derGeneralizedTimeRe.FindStringSubmatch(text)
		if rest == nil {
			return time.Time{}, derError("bad GeneralizedTime")
		}
		matches = rest
		year, _ = strconv.Atoi(rest[1])
	}
	if matches == nil {
		return time.Time{}, derError("bad time tag")
	}
	month, _ := strconv.Atoi(matches[2])
	day, _ := strconv.Atoi(matches[3])
	hour, _ := strconv.Atoi(matches[4])
	minute, _ := strconv.Atoi(matches[5])
	second := 0
	if matches[6] != "" {
		second, _ = strconv.Atoi(matches[6])
	}
	fractionMillis := 0
	if node.tag == 0x18 && matches[7] != "" {
		digits := matches[7]
		if len(digits) > 3 {
			digits = digits[:3]
		}
		for len(digits) < 3 {
			digits += "0"
		}
		fractionMillis, _ = strconv.Atoi(digits)
	}
	zone := matches[len(matches)-1]
	parsed := time.Date(year, time.Month(month), day, hour, minute, second, 0, time.UTC)
	if parsed.Year() != year ||
		int(parsed.Month()) != month ||
		parsed.Day() != day ||
		parsed.Hour() != hour ||
		parsed.Minute() != minute ||
		parsed.Second() != second {
		return time.Time{}, derError("time out of range")
	}
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60 {
		return time.Time{}, derError("time out of range")
	}
	parsed = parsed.Add(time.Duration(fractionMillis) * time.Millisecond)
	if zone != "Z" {
		sign := -1
		if zone[0] == '+' {
			sign = 1
		}
		zoneHours, _ := strconv.Atoi(zone[1:3])
		zoneMinutes, _ := strconv.Atoi(zone[3:5])
		offset := time.Duration(zoneHours*60+zoneMinutes) * time.Minute
		parsed = parsed.Add(-time.Duration(sign) * offset)
	}
	return parsed.UTC(), nil
}

func derDecodeBitString(buf []byte, node derNode) ([]byte, error) {
	if node.tag != 0x03 || node.contentLen == 0 {
		return nil, derError("bad BIT STRING")
	}
	unused := buf[node.contentStart]
	if unused > 7 {
		return nil, derError("bad BIT STRING padding")
	}
	out := make([]byte, node.end-(node.contentStart+1))
	copy(out, buf[node.contentStart+1:node.end])
	return out, nil
}
