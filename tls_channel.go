// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// Shared TLS 1.3 mutual-authentication channel used by the witness and broker
// transports.
//
// Port of tls_channel.ts. Go's TLS stack is synchronous, so `TLSExchange`
// performs the exchange in-process for every caller (the TypeScript port only
// needed the helper process for its synchronous API). TLS 1.3 mutual
// authentication, hostname verification and the revocation policy mirror the
// reference: the peer certificate is checked by the revocation policy after
// the handshake and before any payload is written.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// TLSChannelError reports TLS channel configuration or exchange failure.
type TLSChannelError struct{ Message string }

func (e *TLSChannelError) Error() string { return e.Message }

func tlsChannelErr(message string) error { return &TLSChannelError{Message: message} }

// TLSClientChannelConfig configures one bounded TLS exchange.
type TLSClientChannelConfig struct {
	Host             string
	Port             int
	ServerName       string
	CAFile           string
	CertFile         string
	KeyFile          string
	Timeout          float64
	MaxResponseBytes int
	StopAtNewline    bool
}

// AssertCertKeyMatch verifies that the private key matches the certificate.
// Go's tls.X509KeyPair performs this check eagerly; the helper keeps the
// reference's failure message for callers that validate configuration first.
func AssertCertKeyMatch(certPEM, keyPEM []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return &TLSChannelError{Message: "private key does not match certificate"}
	}
	return nil
}

func tlsChannelRemaining(deadline time.Time) (time.Duration, error) {
	left := time.Until(deadline)
	if left <= 0 {
		return 0, tlsChannelErr("TLS deadline exceeded")
	}
	return left, nil
}

func tlsChannelConfig(config TLSClientChannelConfig) (*tls.Config, error) {
	caPEM, err := os.ReadFile(config.CAFile)
	if err != nil {
		return nil, tlsChannelErr("TLS client configuration failed")
	}
	certPEM, err := os.ReadFile(config.CertFile)
	if err != nil {
		return nil, tlsChannelErr("TLS client configuration failed")
	}
	keyPEM, err := os.ReadFile(config.KeyFile)
	if err != nil {
		return nil, tlsChannelErr("TLS client configuration failed")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, tlsChannelErr("TLS client configuration failed")
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, tlsChannelErr("TLS client configuration failed")
	}
	return &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{certificate},
		ServerName:   config.ServerName,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}, nil
}

func tlsIsTimeout(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, os.ErrDeadlineExceeded)
}

// TLSExchange opens a TLS 1.3 mutual-auth connection, checks the peer
// certificate against revocation, writes payload and returns the bounded
// response bytes.
func TLSExchange(config TLSClientChannelConfig, payload []byte, revocation WitnessRevocationChecker) ([]byte, error) {
	if revocation == nil || csIsNilValue(revocation) {
		return nil, tlsChannelErr("TLS client configuration failed")
	}
	tlsConfig, err := tlsChannelConfig(config)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(time.Duration(config.Timeout * float64(time.Second)))
	left, err := tlsChannelRemaining(deadline)
	if err != nil {
		return nil, err
	}
	address := net.JoinHostPort(config.Host, strconv.Itoa(config.Port))
	dialer := &net.Dialer{Timeout: left, Deadline: deadline}
	rawConn, err := dialer.Dial("tcp", address)
	if err != nil {
		if tlsIsTimeout(err) {
			return nil, tlsChannelErr("TLS deadline exceeded")
		}
		return nil, tlsChannelErr("TLS handshake failed")
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(deadline)
	conn := tls.Client(rawConn, tlsConfig)
	if err := conn.Handshake(); err != nil {
		if tlsIsTimeout(err) {
			return nil, tlsChannelErr("TLS deadline exceeded")
		}
		return nil, tlsChannelErr("TLS handshake failed")
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, tlsChannelErr("TLS peer certificate is missing")
	}
	left, err = tlsChannelRemaining(deadline)
	if err != nil {
		return nil, err
	}
	if err := revocation.CheckPeerCertificate(state.PeerCertificates[0].Raw, left); err != nil {
		return nil, tlsChannelErr("TLS exchange failed")
	}
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			if tlsIsTimeout(err) {
				return nil, tlsChannelErr("TLS deadline exceeded")
			}
			return nil, tlsChannelErr("TLS exchange failed")
		}
	}
	var response []byte
	total := 0
	buf := make([]byte, 4096)
	for {
		left, err := tlsChannelRemaining(deadline)
		if err != nil {
			return nil, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(left))
		n, readErr := conn.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			response = append(response, chunk...)
			total += n
			if config.StopAtNewline && bytes.IndexByte(chunk, 0x0a) >= 0 {
				break
			}
			if total > config.MaxResponseBytes {
				break
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			if tlsIsTimeout(readErr) {
				return nil, tlsChannelErr("TLS deadline exceeded")
			}
			if tlsChannelRemainingErr(deadline) {
				return nil, tlsChannelErr("TLS deadline exceeded")
			}
			return nil, tlsChannelErr("TLS exchange failed")
		}
	}
	return response, nil
}

func tlsChannelRemainingErr(deadline time.Time) bool {
	return time.Until(deadline) <= 0
}

func tlsDecodeDirectoryString(tag byte, raw []byte) (string, bool) {
	switch tag {
	case 0x0c, 0x13, 0x16: // UTF8String, PrintableString, IA5String
		return string(raw), true
	case 0x14: // TeletexString
		var builder strings.Builder
		for _, b := range raw {
			builder.WriteRune(rune(b))
		}
		return builder.String(), true
	case 0x1e: // BMPString (UTF-16BE)
		if len(raw)%2 != 0 {
			return "", false
		}
		units := make([]uint16, 0, len(raw)/2)
		for i := 0; i < len(raw); i += 2 {
			units = append(units, uint16(raw[i])<<8|uint16(raw[i+1]))
		}
		return string(utf16.Decode(units)), true
	case 0x1c: // UniversalString (UTF-32BE)
		if len(raw)%4 != 0 {
			return "", false
		}
		var builder strings.Builder
		for i := 0; i < len(raw); i += 4 {
			code := uint32(raw[i])<<24 | uint32(raw[i+1])<<16 | uint32(raw[i+2])<<8 | uint32(raw[i+3])
			if code > 0x10ffff {
				return "", false
			}
			builder.WriteRune(rune(code))
		}
		return builder.String(), true
	default:
		return "", false
	}
}

// CommonNameFromDER returns the single commonName of a DER certificate, or
// false when the subject has zero or several commonName attributes. Matches
// the reference `_peer_common_name`, which rejects ambiguous subjects.
func CommonNameFromDER(der []byte) (string, bool) {
	info, err := TLSParseCertificate(der)
	if err != nil {
		return "", false
	}
	subjectDER := info.SubjectDER
	root, err := derReadNode(subjectDER, 0, len(subjectDER))
	if err != nil || root.tag != 0x30 {
		return "", false
	}
	rdns, err := derChildren(subjectDER, root)
	if err != nil {
		return "", false
	}
	names := make([]string, 0)
	for _, rdn := range rdns {
		if rdn.tag != 0x31 {
			return "", false
		}
		atvs, err := derChildren(subjectDER, rdn)
		if err != nil {
			return "", false
		}
		for _, atv := range atvs {
			if atv.tag != 0x30 {
				return "", false
			}
			fields, err := derChildren(subjectDER, atv)
			if err != nil || len(fields) != 2 {
				return "", false
			}
			oid, err := derDecodeOID(subjectDER, fields[0])
			if err != nil {
				return "", false
			}
			if oid != "2.5.4.3" {
				continue
			}
			value := fields[1]
			text, ok := tlsDecodeDirectoryString(value.tag, subjectDER[value.contentStart:value.end])
			if !ok {
				return "", false
			}
			names = append(names, text)
		}
	}
	if len(names) != 1 || names[0] == "" {
		return "", false
	}
	return names[0], true
}
