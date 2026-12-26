// Package dnsmsg implements the subset of the DNS wire protocol (RFC 1035,
// RFC 6891, RFC 7873, RFC 8484) needed by the compliance checker. It has no
// external dependencies.
package dnsmsg

import (
	"strconv"
	"strings"
)

// DNS record types used by the checker.
const (
	TypeA      uint16 = 1
	TypeNS     uint16 = 2
	TypeCNAME  uint16 = 5
	TypeSOA    uint16 = 6
	TypePTR    uint16 = 12
	TypeHINFO  uint16 = 13
	TypeMX     uint16 = 15
	TypeTXT    uint16 = 16
	TypeAAAA   uint16 = 28
	TypeSRV    uint16 = 33
	TypeNAPTR  uint16 = 35
	TypeOPT    uint16 = 41
	TypeDS     uint16 = 43
	TypeRRSIG  uint16 = 46
	TypeNSEC   uint16 = 47
	TypeDNSKEY uint16 = 48
	TypeTLSA   uint16 = 52
	TypeCAA    uint16 = 257
	TypeSVCB   uint16 = 64
	TypeHTTPS  uint16 = 65
	TypeANY    uint16 = 255
	TypeAXFR   uint16 = 252

	TypeDNAME      uint16 = 39
	TypeNSEC3      uint16 = 50
	TypeNSEC3PARAM uint16 = 51
	TypeCDS        uint16 = 59
	TypeCDNSKEY    uint16 = 60
	TypeZONEMD     uint16 = 63
	TypeSPF        uint16 = 99
	TypeTSIG       uint16 = 250
	TypeIXFR       uint16 = 251
)

// Classes. NONE and ANY only appear in dynamic updates (RFC 2136) and queries.
const (
	ClassIN   uint16 = 1
	ClassCH   uint16 = 3
	ClassHS   uint16 = 4
	ClassNONE uint16 = 254
	ClassANY  uint16 = 255
)

var classNames = map[uint16]string{ClassIN: "IN", ClassCH: "CH", ClassHS: "HS", ClassNONE: "NONE", ClassANY: "ANY"}

// ClassName returns the mnemonic of a class, or CLASSnnn (RFC 3597).
func ClassName(c uint16) string {
	if n, ok := classNames[c]; ok {
		return n
	}
	return "CLASS" + itoa(int(c))
}

// ClassByName is the inverse of ClassName.
func ClassByName(s string) (uint16, bool) {
	for c, n := range classNames {
		if n == s {
			return c, true
		}
	}
	return numbered(s, "CLASS")
}

// numbered reads the RFC 3597 form of an unknown type or class.
func numbered(s, prefix string) (uint16, bool) {
	if !strings.HasPrefix(s, prefix) {
		return 0, false
	}
	n, err := strconv.ParseUint(s[len(prefix):], 10, 16)
	return uint16(n), err == nil
}

// Opcodes.
const (
	OpcodeQuery  = 0
	OpcodeIQuery = 1
	OpcodeStatus = 2
	OpcodeNotify = 4
	OpcodeUpdate = 5
)

// Response codes (RFC 1035 and extended RFC 6891).
const (
	RcodeNoError   = 0
	RcodeFormErr   = 1
	RcodeServFail  = 2
	RcodeNXDomain  = 3
	RcodeNotImp    = 4
	RcodeRefused   = 5
	RcodeYXDomain  = 6
	RcodeYXRRSet   = 7
	RcodeNXRRSet   = 8
	RcodeNotAuth   = 9
	RcodeNotZone   = 10
	RcodeBadVers   = 16 // extended rcode, requires EDNS0
	RcodeBadSig    = 16 // the same number inside a TSIG record (RFC 8945)
	RcodeBadKey    = 17
	RcodeBadTime   = 18
	RcodeBadTrunc  = 22
	RcodeBadCookie = 23
)

// EDNS0 option codes (RFC 6891 registry).
const (
	EDNSOptionLLQ     = 1
	EDNSOptionNSID    = 3
	EDNSOptionSubnet  = 8
	EDNSOptionExpire  = 9
	EDNSOptionCookie  = 10
	EDNSOptionTCPKeep = 11
	EDNSOptionPadding = 12
	EDNSOptionEDE     = 15
	EDNSOptionPrivate = 65001
)

// typeNames has the mnemonics of the IANA registry, as of December 2026. DELEGPARAM and
// DELEG are temporary there.
var typeNames = map[uint16]string{
	1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA", 7: "MB", 8: "MG", 9: "MR", 10: "NULL", 11: "WKS",
	12: "PTR", 13: "HINFO", 14: "MINFO", 15: "MX", 16: "TXT", 17: "RP", 18: "AFSDB", 19: "X25", 20: "ISDN", 21: "RT",
	22: "NSAP", 23: "NSAP-PTR", 27: "GPOS", 30: "NXT", 31: "EID", 32: "NIMLOC", 34: "ATMA", 38: "A6", 40: "SINK",
	54: "DELEGPARAM", 56: "NINFO", 57: "RKEY", 58: "TALINK", 67: "HHIT", 68: "BRID", 69: "UNECE", 70: "ISO",
	100: "UINFO", 101: "UID", 102: "GID", 103: "UNSPEC", 128: "NXNAME", 259: "DOA", 260: "AMTRELAY", 261: "RESINFO",
	262: "WALLET", 263: "CLA", 264: "IPN", 265: "AIDISCA", 266: "AIINDEX", 61440: "DELEG",
	24: "SIG", 25: "KEY", 26: "PX", 28: "AAAA", 29: "LOC", 33: "SRV", 35: "NAPTR", 36: "KX", 37: "CERT", 39: "DNAME",
	41: "OPT", 42: "APL", 43: "DS", 44: "SSHFP", 45: "IPSECKEY", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 49: "DHCID",
	50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 53: "SMIMEA", 55: "HIP", 59: "CDS", 60: "CDNSKEY", 61: "OPENPGPKEY",
	62: "CSYNC", 63: "ZONEMD", 64: "SVCB", 65: "HTTPS", 66: "DSYNC", 99: "SPF", 104: "NID", 105: "L32", 106: "L64", 107: "LP",
	108: "EUI48", 109: "EUI64", 249: "TKEY", 250: "TSIG", 251: "IXFR", 252: "AXFR", 253: "MAILB", 254: "MAILA",
	255: "ANY", 256: "URI", 257: "CAA", 258: "AVC", 32768: "TA", 32769: "DLV",
}

var typesByName = func() map[string]uint16 {
	m := make(map[string]uint16, len(typeNames))
	for t, n := range typeNames {
		m[n] = t
	}
	return m
}()

// TypeName returns the mnemonic for a DNS type, or TYPEnnn (RFC 3597).
func TypeName(t uint16) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return "TYPE" + itoa(int(t))
}

// TypeByName maps a mnemonic, or TYPEnnn, to a type. ok is false for unknown names.
func TypeByName(s string) (uint16, bool) {
	if t, ok := typesByName[s]; ok {
		return t, true
	}
	return numbered(s, "TYPE")
}

// RcodeName returns the official mnemonic for a (possibly extended) rcode.
func RcodeName(rc int) string {
	switch rc {
	case RcodeNoError:
		return "NOERROR"
	case RcodeFormErr:
		return "FORMERR"
	case RcodeServFail:
		return "SERVFAIL"
	case RcodeNXDomain:
		return "NXDOMAIN"
	case RcodeNotImp:
		return "NOTIMP"
	case RcodeRefused:
		return "REFUSED"
	case RcodeYXDomain:
		return "YXDOMAIN"
	case RcodeYXRRSet:
		return "YXRRSET"
	case RcodeNXRRSet:
		return "NXRRSET"
	case RcodeNotAuth:
		return "NOTAUTH"
	case RcodeNotZone:
		return "NOTZONE"
	case RcodeBadVers:
		return "BADVERS"
	case RcodeBadKey:
		return "BADKEY"
	case RcodeBadTime:
		return "BADTIME"
	case RcodeBadTrunc:
		return "BADTRUNC"
	case RcodeBadCookie:
		return "BADCOOKIE"
	}
	return "RCODE" + itoa(rc)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// edeNames has the extended errors of the IANA registry (RFC 8914 and later), as of
// December 2026.
var edeNames = []string{"Other Error", "Unsupported DNSKEY Algorithm", "Unsupported DS Digest Type", "Stale Answer", "Forged Answer",
	"DNSSEC Indeterminate", "DNSSEC Bogus", "Signature Expired", "Signature Not Yet Valid", "DNSKEY Missing", "RRSIGs Missing",
	"No Zone Key Bit Set", "NSEC Missing", "Cached Error", "Not Ready", "Blocked", "Censored", "Filtered", "Prohibited",
	"Stale NXDomain Answer", "Not Authoritative", "Not Supported", "No Reachable Authority", "Network Error", "Invalid Data",
	"Signature Expired before Valid", "Too Early", "Unsupported NSEC3 Iterations Value", "Unable to conform to policy", "Synthesized",
	"Invalid Query Type", "Rate Limited", "Over Quota", "Negative Trust Anchor", "New Delegation Only", "Blocked by Upstream DNS Server"}

// EDEName is the name of an extended error, or "" for a code that is not assigned.
func EDEName(code int) string {
	if code >= 0 && code < len(edeNames) {
		return edeNames[code]
	}
	return ""
}
