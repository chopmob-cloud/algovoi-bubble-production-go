// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// CRL and optional OCSP revocation checks for the TLS transports.
//
// Port of tls_revocation.ts / tls_revocation.py (algovoi-bubble-production
// 0.1.0). Revocation checking is mandatory on every TLS handshake in the
// broker and witness transports. A caller may pass an explicit policy or let
// the transport derive one from the trusted CA file: the CRL is then read from
// the sibling path `<ca-file>.crl`. Missing, unreadable, expired, wrong-issuer
// or signature-invalid CRL data fails closed, and an OCSP failure never falls
// back to the CRL result.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Bounds and tolerances for the revocation layer.
const (
	MaxTLSCertBytes         = 1_048_576
	MaxTLSCRLBytes          = 4_194_304
	MaxTLSOCSPResponseBytes = 65_536
	MaxTLSClockSkewSeconds  = 60.0
)

const tlsOIDBasicOCSP = "1.3.6.1.5.5.7.48.1.1"

var tlsSigHashOIDs = map[string]string{
	"1.2.840.113549.1.1.5":  "sha1",
	"1.2.840.113549.1.1.14": "sha224",
	"1.2.840.113549.1.1.11": "sha256",
	"1.2.840.113549.1.1.12": "sha384",
	"1.2.840.113549.1.1.13": "sha512",
	"1.2.840.10045.4.1":     "sha1",
	"1.2.840.10045.4.3.1":   "sha224",
	"1.2.840.10045.4.3.2":   "sha256",
	"1.2.840.10045.4.3.3":   "sha384",
	"1.2.840.10045.4.3.4":   "sha512",
}

var tlsCertPEMBlockRe = regexp.MustCompile(`(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----`)

// TLSRevocationError reports revocation policy configuration or peer refusal.
type TLSRevocationError struct{ Message string }

func (e *TLSRevocationError) Error() string { return e.Message }

func tlsRevocationErr(message string) error { return &TLSRevocationError{Message: message} }

func tlsRequirePath(value any, name string) (string, error) {
	pathValue, ok := value.(string)
	if !ok || pathValue == "" {
		return "", tlsRevocationErr(name + " must name an existing file")
	}
	info, err := os.Stat(pathValue)
	if err != nil || !info.Mode().IsRegular() {
		return "", tlsRevocationErr(name + " must name an existing file")
	}
	return pathValue, nil
}

func tlsRequireTimeout(value any, name string) (float64, error) {
	timeout, ok := bpFiniteNumber(value)
	if !ok || timeout <= 0 {
		return 0, tlsRevocationErr(name + " must be a positive finite number")
	}
	return timeout, nil
}

func tlsRequireSize(value any, name string, upper int) (int, error) {
	size, ok := bpIntFromAny(value)
	if !ok || size < 1 || size > upper {
		return 0, tlsRevocationErr(name + " is out of range")
	}
	return size, nil
}

func tlsRequireOCSPURL(value any) (string, error) {
	raw, ok := value.(string)
	if !ok || raw == "" || len(raw) > 2048 {
		return "", tlsRevocationErr("ocsp_url must be a bounded HTTP(S) URL")
	}
	for i := 0; i < len(raw); i++ {
		code := raw[i]
		if code <= 0x20 || code == 0x7f {
			return "", tlsRevocationErr("ocsp_url must be a bounded HTTP(S) URL")
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", tlsRevocationErr("ocsp_url must be a bounded HTTP(S) URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", tlsRevocationErr("ocsp_url must be a bounded HTTP(S) URL")
	}
	if parsed.Hostname() == "" {
		return "", tlsRevocationErr("ocsp_url must be a bounded HTTP(S) URL")
	}
	if parsed.User != nil {
		return "", tlsRevocationErr("ocsp_url must not contain credentials")
	}
	if portText := parsed.Port(); portText != "" {
		port, portErr := strconv.Atoi(portText)
		if portErr != nil || port < 1 || port > 65535 {
			return "", tlsRevocationErr("ocsp_url must be a bounded HTTP(S) URL")
		}
	}
	return raw, nil
}

// ---------------------------------------------------------------------------
// DER-backed certificate, CRL and OCSP profiles
// ---------------------------------------------------------------------------

// TLSCertificateInfo is the subset of a DER certificate the revocation layer
// consumes.
type TLSCertificateInfo struct {
	DER        []byte
	Serial     *big.Int
	IssuerDER  []byte
	SubjectDER []byte
	KeyBytes   []byte
	PublicKey  any
}

// TLSParseCertificate parses a DER certificate into the fields used by the
// revocation policy.
func TLSParseCertificate(der []byte) (*TLSCertificateInfo, error) {
	root, err := derReadNode(der, 0, len(der))
	if err != nil {
		return nil, err
	}
	if root.tag != 0x30 || root.end != len(der) {
		return nil, derError("certificate is not a single SEQUENCE")
	}
	top, err := derChildren(der, root)
	if err != nil {
		return nil, err
	}
	if len(top) != 3 {
		return nil, derError("certificate shape")
	}
	tbs := top[0]
	if tbs.tag != 0x30 {
		return nil, derError("tbsCertificate shape")
	}
	fields, err := derChildren(der, tbs)
	if err != nil {
		return nil, err
	}
	index := 0
	if len(fields) > 0 && fields[0].tag == 0xa0 {
		index = 1
	}
	if index+5 >= len(fields) {
		return nil, derError("tbsCertificate fields")
	}
	serialNode := fields[index]
	issuerNode := fields[index+2]
	subjectNode := fields[index+4]
	spkiNode := fields[index+5]
	if serialNode.tag != 0x02 || issuerNode.tag != 0x30 || subjectNode.tag != 0x30 || spkiNode.tag != 0x30 {
		return nil, derError("tbsCertificate field tags")
	}
	spkiChildren, err := derChildren(der, spkiNode)
	if err != nil {
		return nil, err
	}
	if len(spkiChildren) != 2 || spkiChildren[1].tag != 0x03 {
		return nil, derError("subjectPublicKeyInfo shape")
	}
	keyBytes, err := derDecodeBitString(der, spkiChildren[1])
	if err != nil {
		return nil, err
	}
	spkiDER := derRawNode(der, spkiNode)
	publicKey, err := x509.ParsePKIXPublicKey(spkiDER)
	if err != nil {
		return nil, err
	}
	serial, err := derDecodeInteger(der, serialNode)
	if err != nil {
		return nil, err
	}
	certDER := make([]byte, len(der))
	copy(certDER, der)
	return &TLSCertificateInfo{
		DER:        certDER,
		Serial:     serial,
		IssuerDER:  derRawNode(der, issuerNode),
		SubjectDER: derRawNode(der, subjectNode),
		KeyBytes:   keyBytes,
		PublicKey:  publicKey,
	}, nil
}

type tlsCRLInfo struct {
	issuerDER    []byte
	thisUpdate   time.Time
	nextUpdate   *time.Time
	revoked      []*big.Int
	tbsDER       []byte
	signature    []byte
	signatureOID string
}

func tlsParseCRL(der []byte) (*tlsCRLInfo, error) {
	root, err := derReadNode(der, 0, len(der))
	if err != nil {
		return nil, err
	}
	if root.tag != 0x30 || root.end != len(der) {
		return nil, derError("CRL is not a single SEQUENCE")
	}
	top, err := derChildren(der, root)
	if err != nil {
		return nil, err
	}
	if len(top) != 3 {
		return nil, derError("CRL shape")
	}
	tbs := top[0]
	if tbs.tag != 0x30 {
		return nil, derError("tbsCertList shape")
	}
	tbsFields, err := derChildren(der, tbs)
	if err != nil {
		return nil, err
	}
	index := 0
	if len(tbsFields) > 0 && tbsFields[0].tag == 0x02 {
		index = 1
	}
	if index+2 >= len(tbsFields) {
		return nil, derError("tbsCertList fields")
	}
	issuerNode := tbsFields[index+1]
	thisUpdateNode := tbsFields[index+2]
	if issuerNode.tag != 0x30 {
		return nil, derError("CRL issuer")
	}
	thisUpdate, err := derParseTime(der, thisUpdateNode)
	if err != nil {
		return nil, err
	}
	cursor := index + 3
	var nextUpdate *time.Time
	if cursor < len(tbsFields) && (tbsFields[cursor].tag == 0x17 || tbsFields[cursor].tag == 0x18) {
		parsed, err := derParseTime(der, tbsFields[cursor])
		if err != nil {
			return nil, err
		}
		nextUpdate = &parsed
		cursor++
	}
	revoked := []*big.Int{}
	if cursor < len(tbsFields) && tbsFields[cursor].tag == 0x30 {
		entries, err := derChildren(der, tbsFields[cursor])
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.tag != 0x30 {
				return nil, derError("revoked entry shape")
			}
			entryFields, err := derChildren(der, entry)
			if err != nil {
				return nil, err
			}
			if len(entryFields) == 0 || entryFields[0].tag != 0x02 {
				return nil, derError("revoked entry serial")
			}
			serial, err := derDecodeInteger(der, entryFields[0])
			if err != nil {
				return nil, err
			}
			revoked = append(revoked, serial)
		}
		cursor++
	}
	sigAlgNode := top[1]
	sigValueNode := top[2]
	if sigAlgNode.tag != 0x30 || sigValueNode.tag != 0x03 {
		return nil, derError("CRL signature shape")
	}
	sigAlgFields, err := derChildren(der, sigAlgNode)
	if err != nil {
		return nil, err
	}
	signatureOID := ""
	if len(sigAlgFields) > 0 {
		signatureOID, err = derDecodeOID(der, sigAlgFields[0])
		if err != nil {
			return nil, err
		}
	}
	signature, err := derDecodeBitString(der, sigValueNode)
	if err != nil {
		return nil, err
	}
	return &tlsCRLInfo{
		issuerDER:    derRawNode(der, issuerNode),
		thisUpdate:   thisUpdate,
		nextUpdate:   nextUpdate,
		revoked:      revoked,
		tbsDER:       derRawNode(der, tbs),
		signature:    signature,
		signatureOID: signatureOID,
	}, nil
}

type tlsOCSPSingle struct {
	serial        *big.Int
	status        string
	thisUpdate    time.Time
	hasThisUpdate bool
	nextUpdate    *time.Time
}

type tlsOCSPParsed struct {
	successful   bool
	single       *tlsOCSPSingle
	tbsDER       []byte
	signature    []byte
	signatureOID string
}

func tlsParseOCSPResponse(der []byte) (*tlsOCSPParsed, error) {
	root, err := derReadNode(der, 0, len(der))
	if err != nil {
		return nil, err
	}
	if root.tag != 0x30 || root.end != len(der) {
		return nil, derError("OCSP response shape")
	}
	top, err := derChildren(der, root)
	if err != nil {
		return nil, err
	}
	if len(top) < 1 || top[0].tag != 0x0a {
		return nil, derError("OCSP status")
	}
	statusValue, err := derDecodeInteger(der, top[0])
	if err != nil {
		return nil, err
	}
	if statusValue.Sign() != 0 {
		return &tlsOCSPParsed{successful: false}, nil
	}
	if len(top) != 2 || top[1].tag != 0xa0 {
		return nil, derError("OCSP responseBytes")
	}
	explicit, err := derChildren(der, top[1])
	if err != nil {
		return nil, err
	}
	if len(explicit) != 1 || explicit[0].tag != 0x30 {
		return nil, derError("responseBytes shape")
	}
	responseBytesFields, err := derChildren(der, explicit[0])
	if err != nil {
		return nil, err
	}
	if len(responseBytesFields) != 2 {
		return nil, derError("responseBytes shape")
	}
	responseType, err := derDecodeOID(der, responseBytesFields[0])
	if err != nil {
		return nil, err
	}
	responseOctets := responseBytesFields[1]
	if responseType != tlsOIDBasicOCSP || responseOctets.tag != 0x04 {
		return nil, derError("unsupported OCSP response type")
	}
	basicDER := derContentOf(der, responseOctets)
	basicRoot, err := derReadNode(basicDER, 0, len(basicDER))
	if err != nil {
		return nil, err
	}
	if basicRoot.tag != 0x30 || basicRoot.end != len(basicDER) {
		return nil, derError("BasicOCSPResponse shape")
	}
	basicFields, err := derChildren(basicDER, basicRoot)
	if err != nil {
		return nil, err
	}
	if len(basicFields) < 3 {
		return nil, derError("BasicOCSPResponse fields")
	}
	tbsNode := basicFields[0]
	sigAlgNode := basicFields[1]
	sigValueNode := basicFields[2]
	if tbsNode.tag != 0x30 || sigAlgNode.tag != 0x30 || sigValueNode.tag != 0x03 {
		return nil, derError("BasicOCSPResponse field tags")
	}
	sigAlgFields, err := derChildren(basicDER, sigAlgNode)
	if err != nil {
		return nil, err
	}
	signatureOID := ""
	if len(sigAlgFields) > 0 {
		signatureOID, err = derDecodeOID(basicDER, sigAlgFields[0])
		if err != nil {
			return nil, err
		}
	}
	tbsFields, err := derChildren(basicDER, tbsNode)
	if err != nil {
		return nil, err
	}
	// ResponseData: version [0] DEFAULT v1 (often omitted), responderID
	// (byName [1] or byKey [2]), producedAt GeneralizedTime, responses SEQUENCE.
	tIndex := 0
	for tIndex < len(tbsFields) && tbsFields[tIndex].tag != 0x18 {
		tIndex++
	}
	if tIndex+1 >= len(tbsFields) {
		return nil, derError("ResponseData fields")
	}
	producedAtNode := tbsFields[tIndex]
	responsesNode := tbsFields[tIndex+1]
	if responsesNode.tag != 0x30 {
		return nil, derError("ResponseData fields")
	}
	if _, err := derParseTime(basicDER, producedAtNode); err != nil {
		return nil, err
	}
	singles, err := derChildren(basicDER, responsesNode)
	if err != nil {
		return nil, err
	}
	if len(singles) == 0 || singles[0].tag != 0x30 {
		return nil, derError("SingleResponse shape")
	}
	singleFields, err := derChildren(basicDER, singles[0])
	if err != nil {
		return nil, err
	}
	if len(singleFields) < 3 {
		return nil, derError("SingleResponse fields")
	}
	certIDNode := singleFields[0]
	certStatusNode := singleFields[1]
	thisUpdateNode := singleFields[2]
	if certIDNode.tag != 0x30 {
		return nil, derError("CertID shape")
	}
	certIDFields, err := derChildren(basicDER, certIDNode)
	if err != nil {
		return nil, err
	}
	if len(certIDFields) != 4 {
		return nil, derError("CertID fields")
	}
	serial, err := derDecodeInteger(basicDER, certIDFields[3])
	if err != nil {
		return nil, err
	}
	status := "invalid"
	switch certStatusNode.tag {
	case 0x80:
		status = "good"
	case 0xa1:
		status = "revoked"
	case 0x82:
		status = "unknown"
	}
	thisUpdate, err := derParseTime(basicDER, thisUpdateNode)
	if err != nil {
		return nil, err
	}
	var nextUpdate *time.Time
	if len(singleFields) > 3 && singleFields[3].tag == 0xa0 {
		inner, err := derReadNode(basicDER, singleFields[3].contentStart, singleFields[3].end)
		if err != nil {
			return nil, err
		}
		parsed, err := derParseTime(basicDER, inner)
		if err != nil {
			return nil, err
		}
		nextUpdate = &parsed
	}
	signature, err := derDecodeBitString(basicDER, sigValueNode)
	if err != nil {
		return nil, err
	}
	return &tlsOCSPParsed{
		successful: true,
		single: &tlsOCSPSingle{
			serial:        serial,
			status:        status,
			thisUpdate:    thisUpdate,
			hasThisUpdate: true,
			nextUpdate:    nextUpdate,
		},
		tbsDER:       derRawNode(basicDER, tbsNode),
		signature:    signature,
		signatureOID: signatureOID,
	}, nil
}

func tlsDigest(hashName string, data []byte) (crypto.Hash, []byte, bool) {
	switch hashName {
	case "sha1":
		sum := sha1.Sum(data)
		return crypto.SHA1, sum[:], true
	case "sha224":
		sum := sha256.Sum224(data)
		return crypto.SHA224, sum[:], true
	case "sha256":
		sum := sha256.Sum256(data)
		return crypto.SHA256, sum[:], true
	case "sha384":
		sum := sha512.Sum384(data)
		return crypto.SHA384, sum[:], true
	case "sha512":
		sum := sha512.Sum512(data)
		return crypto.SHA512, sum[:], true
	}
	return 0, nil, false
}

func tlsVerifySignature(publicKey any, signature, data []byte, signatureOID, label string) error {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		hashName, ok := tlsSigHashOIDs[signatureOID]
		if signatureOID == "" || !ok {
			return tlsRevocationErr(label + " signature algorithm is missing")
		}
		hashID, digest, ok := tlsDigest(hashName, data)
		if !ok {
			return tlsRevocationErr(label + " signature algorithm is missing")
		}
		if err := rsa.VerifyPKCS1v15(key, hashID, digest, signature); err != nil {
			return tlsRevocationErr(label + " signature is invalid")
		}
		return nil
	case *ecdsa.PublicKey:
		hashName, ok := tlsSigHashOIDs[signatureOID]
		if signatureOID == "" || !ok {
			return tlsRevocationErr(label + " signature algorithm is missing")
		}
		_, digest, ok := tlsDigest(hashName, data)
		if !ok {
			return tlsRevocationErr(label + " signature algorithm is missing")
		}
		if !ecdsa.VerifyASN1(key, digest, signature) {
			return tlsRevocationErr(label + " signature is invalid")
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(key, data, signature) {
			return tlsRevocationErr(label + " signature is invalid")
		}
		return nil
	default:
		return tlsRevocationErr(label + " key type is not supported")
	}
}

func tlsPEMToDER(data []byte, label string) ([]byte, bool) {
	text := string(data)
	begin := "-----BEGIN " + label + "-----"
	end := "-----END " + label + "-----"
	start := strings.Index(text, begin)
	if start < 0 {
		return nil, false
	}
	stopRel := strings.Index(text[start+len(begin):], end)
	if stopRel < 0 {
		return nil, false
	}
	body := text[start+len(begin) : start+len(begin)+stopRel]
	body = strings.Join(strings.Fields(body), "")
	if body == "" {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

func tlsLoadIssuerCerts(certPath string) ([]*TLSCertificateInfo, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return nil, tlsRevocationErr("issuer certificate file is unreadable")
	}
	blocks := tlsCertPEMBlockRe.FindAllString(string(data), -1)
	result := make([]*TLSCertificateInfo, 0, len(blocks))
	if len(blocks) > 0 {
		for _, block := range blocks {
			der, ok := tlsPEMToDER([]byte(block), "CERTIFICATE")
			if !ok {
				return nil, tlsRevocationErr("issuer certificate file is invalid")
			}
			cert, err := TLSParseCertificate(der)
			if err != nil {
				return nil, tlsRevocationErr("issuer certificate file is invalid")
			}
			result = append(result, cert)
		}
	} else {
		cert, err := TLSParseCertificate(data)
		if err != nil {
			return nil, tlsRevocationErr("issuer certificate file is invalid")
		}
		result = append(result, cert)
	}
	if len(result) == 0 {
		return nil, tlsRevocationErr("issuer certificate file is invalid")
	}
	return result, nil
}

func tlsLoadCRL(crlFile string) (*tlsCRLInfo, error) {
	data, err := os.ReadFile(crlFile)
	if err != nil || len(data) < 1 || len(data) > MaxTLSCRLBytes {
		return nil, tlsRevocationErr("CRL file is missing or unreadable")
	}
	der, ok := tlsPEMToDER(data, "X509 CRL")
	if !ok {
		der = data
	}
	crl, err := tlsParseCRL(der)
	if err != nil {
		return nil, tlsRevocationErr("CRL is malformed")
	}
	return crl, nil
}

// BuildOCSPRequest encodes the DER OCSP request for cert against issuer.
func BuildOCSPRequest(cert, issuer *TLSCertificateInfo) ([]byte, error) {
	if cert == nil || issuer == nil || cert.Serial == nil {
		return nil, tlsRevocationErr("OCSP request is invalid")
	}
	nameHash := sha256.Sum256(issuer.SubjectDER)
	keyHash := sha256.Sum256(issuer.KeyBytes)
	sha256OID, err := derEncodeOID("2.16.840.1.101.3.4.2.1")
	if err != nil {
		return nil, err
	}
	sha256AlgID := derEncodeSequence(sha256OID, []byte{0x05, 0x00})
	serialNode, err := derEncodeInteger(cert.Serial)
	if err != nil {
		return nil, err
	}
	certID := derEncodeSequence(
		sha256AlgID,
		derEncodeOctetString(nameHash[:]),
		derEncodeOctetString(keyHash[:]),
		serialNode,
	)
	request := certID
	for i := 0; i < 4; i++ {
		request = derEncodeSequence(request)
	}
	return request, nil
}

// ---------------------------------------------------------------------------
// OCSP HTTP POST
// ---------------------------------------------------------------------------

func tlsDecodeChunkedBody(raw []byte) ([]byte, error) {
	out := []byte{}
	pos := 0
	for {
		rel := bytes.Index(raw[pos:], []byte("\r\n"))
		if rel < 0 {
			return nil, tlsRevocationErr("OCSP HTTP response is malformed")
		}
		end := pos + rel
		token := strings.TrimSpace(strings.Split(string(raw[pos:end]), ";")[0])
		if !tlsIsHexToken(token) {
			return nil, tlsRevocationErr("OCSP HTTP response is malformed")
		}
		size64, err := strconv.ParseUint(token, 16, 32)
		if err != nil {
			return nil, tlsRevocationErr("OCSP HTTP response is malformed")
		}
		size := int(size64)
		pos = end + 2
		if size == 0 {
			break
		}
		if pos+size+2 > len(raw) {
			return nil, tlsRevocationErr("OCSP HTTP response is malformed")
		}
		out = append(out, raw[pos:pos+size]...)
		pos += size
		if raw[pos] != 0x0d || raw[pos+1] != 0x0a {
			return nil, tlsRevocationErr("OCSP HTTP response is malformed")
		}
		pos += 2
	}
	return out, nil
}

func tlsIsHexToken(token string) bool {
	if token == "" {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func tlsParseOCSPHTTPResponse(raw []byte, maxBytes int) ([]byte, error) {
	separator := bytes.Index(raw, []byte("\r\n\r\n"))
	if separator < 0 {
		return nil, tlsRevocationErr("OCSP HTTP response is malformed")
	}
	head := string(raw[:separator])
	lines := strings.Split(head, "\r\n")
	statusParts := strings.Split(lines[0], " ")
	if len(statusParts) < 2 || statusParts[1] != "200" {
		return nil, tlsRevocationErr("OCSP HTTP status is not 200")
	}
	chunked := false
	for _, line := range lines[1:] {
		colon := strings.Index(line, ":")
		if colon < 0 {
			continue
		}
		if strings.ToLower(strings.TrimSpace(line[:colon])) != "transfer-encoding" {
			continue
		}
		for _, part := range strings.Split(strings.ToLower(line[colon+1:]), ",") {
			if strings.TrimSpace(part) == "chunked" {
				chunked = true
			}
		}
	}
	payload := raw[separator+4:]
	if chunked {
		decoded, err := tlsDecodeChunkedBody(payload)
		if err != nil {
			return nil, err
		}
		payload = decoded
	}
	if len(payload) < 1 || len(payload) > maxBytes {
		return nil, tlsRevocationErr("OCSP response is empty or too large")
	}
	out := make([]byte, len(payload))
	copy(out, payload)
	return out, nil
}

// HTTPPostOCSP posts a DER OCSP request to url and returns the bounded DER
// response. All failures are reported as TLSRevocationError.
func HTTPPostOCSP(rawURL string, body []byte, timeoutSec float64, maxBytes int) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, tlsRevocationErr("OCSP request failed")
	}
	host := parsed.Hostname()
	if host == "" {
		return nil, tlsRevocationErr("OCSP request failed")
	}
	isHTTPS := parsed.Scheme == "https"
	port := parsed.Port()
	if port == "" {
		if isHTTPS {
			port = "443"
		} else {
			port = "80"
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, tlsRevocationErr("OCSP request failed")
	}
	target := parsed.RequestURI()
	if target == "" {
		target = "/"
	}
	hostHeader := parsed.Host
	if hostHeader == "" {
		hostHeader = host
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			hostHeader = "[" + host + "]"
		}
	}
	deadline := time.Now().Add(time.Duration(timeoutSec * float64(time.Second)))
	remaining := func() (time.Duration, error) {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, tlsRevocationErr("OCSP deadline exceeded")
		}
		return left, nil
	}
	head := "POST " + target + " HTTP/1.1\r\n" +
		"Host: " + hostHeader + "\r\n" +
		"Content-Type: application/ocsp-request\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
		"Connection: close\r\n\r\n"
	requestBytes := append([]byte(head), body...)
	left, err := remaining()
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: left, Deadline: deadline}
	rawConn, err := dialer.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, tlsRevocationErr("OCSP request failed")
	}
	conn := net.Conn(rawConn)
	defer conn.Close()
	if isHTTPS {
		_ = rawConn.SetDeadline(deadline)
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: host})
		if err := tlsConn.Handshake(); err != nil {
			_ = rawConn.Close()
			return nil, tlsRevocationErr("OCSP request failed")
		}
		conn = tlsConn
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(requestBytes); err != nil {
		return nil, tlsRevocationErr("OCSP request failed")
	}
	var response []byte
	total := 0
	buf := make([]byte, 4096)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, readErr := conn.Read(buf)
		if n > 0 {
			total += n
			if total > maxBytes+16_384 {
				return nil, tlsRevocationErr("OCSP HTTP response is too large")
			}
			response = append(response, buf[:n]...)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, tlsRevocationErr("OCSP request failed")
		}
	}
	return tlsParseOCSPHTTPResponse(response, maxBytes)
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

// TLSRevocationPolicyInit configures NewTLSRevocationPolicy. Fields mirror
// the TypeScript init object and are accepted as `any` so hostile values are
// refused with the reference messages.
type TLSRevocationPolicyInit struct {
	CRLFile              any
	IssuerCertFile       any
	OCSPURL              any
	OCSCTimeout          any
	MaxOCSPResponseBytes any
	Clock                any
}

// TLSRevocationPolicyOptions configures TLSRevocationPolicyForCAFile.
type TLSRevocationPolicyOptions struct {
	OCSPURL              any
	OCSCTimeout          any
	MaxOCSPResponseBytes any
	Clock                any
}

type tlsClockFunc func() (time.Time, error)

// TLSRevocationPolicy enforces the CRL check plus optional fail-closed OCSP
// check for a peer certificate.
type TLSRevocationPolicy struct {
	crlFile        string
	issuerCertPath string
	issuerCerts    []*TLSCertificateInfo
	ocspURL        *string
	ocspTimeout    float64
	maxOCSPBytes   int
	clock          tlsClockFunc
}

func tlsResolveClock(value any) (tlsClockFunc, error) {
	if value == nil || csIsNilValue(value) {
		return nil, nil
	}
	switch fn := value.(type) {
	case func() time.Time:
		return func() (time.Time, error) { return fn(), nil }, nil
	case func() any:
		return func() (time.Time, error) {
			raw := fn()
			parsed, ok := raw.(time.Time)
			if !ok || parsed.IsZero() {
				return time.Time{}, tlsRevocationErr("clock returned a non-datetime value")
			}
			return parsed, nil
		}, nil
	default:
		return nil, tlsRevocationErr("clock must be callable")
	}
}

// NewTLSRevocationPolicy validates configuration and loads the issuer certs.
func NewTLSRevocationPolicy(init TLSRevocationPolicyInit) (*TLSRevocationPolicy, error) {
	crlFile, err := tlsRequirePath(init.CRLFile, "crl_file")
	if err != nil {
		return nil, err
	}
	issuerPath, err := tlsRequirePath(init.IssuerCertFile, "issuer_cert_file")
	if err != nil {
		return nil, err
	}
	issuerCerts, err := tlsLoadIssuerCerts(issuerPath)
	if err != nil {
		return nil, err
	}
	var ocspURL *string
	if init.OCSPURL != nil {
		parsed, err := tlsRequireOCSPURL(init.OCSPURL)
		if err != nil {
			return nil, err
		}
		ocspURL = &parsed
	}
	timeoutValue := init.OCSCTimeout
	if timeoutValue == nil {
		timeoutValue = 2.0
	}
	ocspTimeout, err := tlsRequireTimeout(timeoutValue, "ocsp_timeout")
	if err != nil {
		return nil, err
	}
	sizeValue := init.MaxOCSPResponseBytes
	if sizeValue == nil {
		sizeValue = MaxTLSOCSPResponseBytes
	}
	maxOCSPBytes, err := tlsRequireSize(sizeValue, "max_ocsp_response_bytes", MaxTLSOCSPResponseBytes)
	if err != nil {
		return nil, err
	}
	clock, err := tlsResolveClock(init.Clock)
	if err != nil {
		return nil, err
	}
	return &TLSRevocationPolicy{
		crlFile:        crlFile,
		issuerCertPath: issuerPath,
		issuerCerts:    issuerCerts,
		ocspURL:        ocspURL,
		ocspTimeout:    ocspTimeout,
		maxOCSPBytes:   maxOCSPBytes,
		clock:          clock,
	}, nil
}

// TLSRevocationPolicyForCAFile derives the policy from a CA file, reading the
// CRL from `<ca-file>.crl`.
func TLSRevocationPolicyForCAFile(caFile any, options TLSRevocationPolicyOptions) (*TLSRevocationPolicy, error) {
	caPath, err := tlsRequirePath(caFile, "ca_file")
	if err != nil {
		return nil, err
	}
	return NewTLSRevocationPolicy(TLSRevocationPolicyInit{
		CRLFile:              caPath + ".crl",
		IssuerCertFile:       caPath,
		OCSPURL:              options.OCSPURL,
		OCSCTimeout:          options.OCSCTimeout,
		MaxOCSPResponseBytes: options.MaxOCSPResponseBytes,
		Clock:                options.Clock,
	})
}

func (p *TLSRevocationPolicy) now() (time.Time, error) {
	if p.clock == nil {
		return time.Now().UTC(), nil
	}
	value, err := p.clock()
	if err != nil {
		return time.Time{}, err
	}
	if value.IsZero() {
		return time.Time{}, tlsRevocationErr("clock returned a non-datetime value")
	}
	return value.UTC(), nil
}

func tlsCheckFreshness(thisUpdate time.Time, nextUpdate *time.Time, now time.Time, label string) error {
	skew := now.Add(time.Duration(MaxTLSClockSkewSeconds * float64(time.Second)))
	if thisUpdate.After(skew) {
		return tlsRevocationErr(label + " is not yet valid")
	}
	if nextUpdate == nil {
		return tlsRevocationErr(label + " has no next-update time")
	}
	if nextUpdate.Before(now) {
		return tlsRevocationErr(label + " is stale")
	}
	return nil
}

func (p *TLSRevocationPolicy) checkCRL(cert *TLSCertificateInfo, issuerCerts []*TLSCertificateInfo, now time.Time) error {
	crl, err := tlsLoadCRL(p.crlFile)
	if err != nil {
		return err
	}
	if !bytes.Equal(crl.issuerDER, cert.IssuerDER) {
		return tlsRevocationErr("CRL issuer does not match peer certificate")
	}
	signerFound := false
	for _, issuer := range issuerCerts {
		if !bytes.Equal(issuer.SubjectDER, crl.issuerDER) {
			continue
		}
		if err := tlsVerifySignature(issuer.PublicKey, crl.signature, crl.tbsDER, crl.signatureOID, "CRL"); err != nil {
			var revErr *TLSRevocationError
			if !errors.As(err, &revErr) {
				return err
			}
			continue
		}
		signerFound = true
		break
	}
	if !signerFound {
		return tlsRevocationErr("CRL signature or issuer is invalid")
	}
	if err := tlsCheckFreshness(crl.thisUpdate, crl.nextUpdate, now, "CRL"); err != nil {
		return err
	}
	for _, serial := range crl.revoked {
		if serial.Cmp(cert.Serial) == 0 {
			return tlsRevocationErr("peer certificate is revoked")
		}
	}
	return nil
}

func (p *TLSRevocationPolicy) checkOCSP(
	cert *TLSCertificateInfo,
	issuerCerts []*TLSCertificateInfo,
	now time.Time,
	ocspURL string,
	budget float64,
) error {
	var requestIssuer *TLSCertificateInfo
	for _, candidate := range issuerCerts {
		if bytes.Equal(candidate.SubjectDER, cert.IssuerDER) {
			requestIssuer = candidate
			break
		}
	}
	if requestIssuer == nil {
		return tlsRevocationErr("no trusted issuer for OCSP request")
	}
	body, err := BuildOCSPRequest(cert, requestIssuer)
	if err != nil {
		return tlsRevocationErr("OCSP request failed")
	}
	der, err := HTTPPostOCSP(ocspURL, body, budget, p.maxOCSPBytes)
	if err != nil {
		return err
	}
	parsed, err := tlsParseOCSPResponse(der)
	if err != nil {
		return tlsRevocationErr("OCSP response is malformed")
	}
	if !parsed.successful {
		return tlsRevocationErr("OCSP response is not successful")
	}
	if parsed.single == nil {
		return tlsRevocationErr("OCSP response is malformed")
	}
	single := parsed.single
	if single.serial.Cmp(cert.Serial) != 0 {
		return tlsRevocationErr("OCSP response serial does not match")
	}
	if !single.hasThisUpdate {
		return tlsRevocationErr("OCSP response has no validity window")
	}
	if err := tlsCheckFreshness(single.thisUpdate, single.nextUpdate, now, "OCSP response"); err != nil {
		return err
	}
	verified := false
	for _, candidate := range issuerCerts {
		if !bytes.Equal(candidate.SubjectDER, cert.IssuerDER) {
			continue
		}
		if err := tlsVerifySignature(candidate.PublicKey, parsed.signature, parsed.tbsDER, parsed.signatureOID, "OCSP responder"); err != nil {
			var revErr *TLSRevocationError
			if !errors.As(err, &revErr) {
				return err
			}
			continue
		}
		verified = true
		break
	}
	if !verified {
		return tlsRevocationErr("OCSP responder signature is invalid")
	}
	switch single.status {
	case "good":
		return nil
	case "revoked":
		return tlsRevocationErr("peer certificate is revoked")
	case "unknown":
		return tlsRevocationErr("OCSP certificate status is unknown")
	default:
		return tlsRevocationErr("OCSP certificate status is invalid")
	}
}

func tlsValidateDeadline(timeoutSeconds any) (float64, bool, error) {
	if timeoutSeconds == nil {
		return 0, false, nil
	}
	value, ok := bpFiniteNumber(timeoutSeconds)
	if !ok || value <= 0 {
		return 0, false, tlsRevocationErr("revocation deadline must be positive and finite")
	}
	return value, true, nil
}

// CheckPeerCertificateDER validates a DER peer certificate. timeoutSeconds
// carries an optional caller deadline budget in seconds (nil = policy budget).
func (p *TLSRevocationPolicy) CheckPeerCertificateDER(derCert any, timeoutSeconds any) error {
	timeout, hasTimeout, err := tlsValidateDeadline(timeoutSeconds)
	if err != nil {
		return err
	}
	der, ok := derCert.([]byte)
	if !ok || len(der) < 1 || len(der) > MaxTLSCertBytes {
		return tlsRevocationErr("peer certificate is missing or too large")
	}
	cert, err := TLSParseCertificate(der)
	if err != nil {
		return tlsRevocationErr("peer certificate is malformed")
	}
	issuerCerts := make([]*TLSCertificateInfo, 0)
	for _, candidate := range p.issuerCerts {
		if bytes.Equal(candidate.SubjectDER, cert.IssuerDER) {
			issuerCerts = append(issuerCerts, candidate)
		}
	}
	if len(issuerCerts) == 0 {
		return tlsRevocationErr("no trusted issuer for peer certificate")
	}
	now, err := p.now()
	if err != nil {
		return err
	}
	if err := p.checkCRL(cert, issuerCerts, now); err != nil {
		return err
	}
	if p.ocspURL != nil {
		budget := p.ocspTimeout
		if hasTimeout && timeout < budget {
			budget = timeout
		}
		return p.checkOCSP(cert, issuerCerts, now, *p.ocspURL, budget)
	}
	return nil
}

// CheckPeerCertificate implements WitnessRevocationChecker. A non-positive
// timeout means "no caller deadline", leaving the policy OCSP budget.
func (p *TLSRevocationPolicy) CheckPeerCertificate(der []byte, timeout time.Duration) error {
	if timeout <= 0 {
		return p.CheckPeerCertificateDER(der, nil)
	}
	return p.CheckPeerCertificateDER(der, timeout.Seconds())
}

// init wires the default revocation policy derivation used by the witness
// client and service when no explicit checker is supplied. Without it those
// transports fail closed with "revocation policy unavailable".
func init() {
	DefaultRevocationPolicyForCA = func(caFile string) (WitnessRevocationChecker, error) {
		policy, err := TLSRevocationPolicyForCAFile(caFile, TLSRevocationPolicyOptions{})
		if err != nil {
			return nil, err
		}
		return policy, nil
	}
}
