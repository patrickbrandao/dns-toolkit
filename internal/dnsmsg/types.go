// Package dnsmsg implements the subset of the DNS wire protocol (RFC 1035,
// RFC 6891, RFC 7873, RFC 8484) needed by the compliance checker. It has no
// external dependencies.
package dnsmsg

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
)

// ClassIN is the Internet class.
const ClassIN uint16 = 1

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
	RcodeBadCookie = 23
)

// EDNS0 option codes (RFC 6891 registry).
const (
	EDNSOptionLLQ     = 1
	EDNSOptionNSID    = 3
	EDNSOptionCookie  = 10
	EDNSOptionPadding = 12
	EDNSOptionPrivate = 65001
)

// TypeName returns the mnemonic for a DNS type.
func TypeName(t uint16) string {
	switch t {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeHINFO:
		return "HINFO"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeNAPTR:
		return "NAPTR"
	case TypeOPT:
		return "OPT"
	case TypeDS:
		return "DS"
	case TypeRRSIG:
		return "RRSIG"
	case TypeNSEC:
		return "NSEC"
	case TypeDNSKEY:
		return "DNSKEY"
	case TypeTLSA:
		return "TLSA"
	case TypeCAA:
		return "CAA"
	case TypeSVCB:
		return "SVCB"
	case TypeHTTPS:
		return "HTTPS"
	case TypeANY:
		return "ANY"
	case TypeAXFR:
		return "AXFR"
	}
	return "TYPE" + itoa(int(t))
}

// TypeByName maps a mnemonic to a type. ok is false for unknown names.
func TypeByName(s string) (uint16, bool) {
	for _, t := range []uint16{
		TypeA, TypeNS, TypeCNAME, TypeSOA, TypePTR, TypeHINFO, TypeMX, TypeTXT,
		TypeAAAA, TypeSRV, TypeNAPTR, TypeDS, TypeRRSIG, TypeNSEC, TypeDNSKEY,
		TypeTLSA, TypeCAA, TypeSVCB, TypeHTTPS, TypeANY, TypeAXFR,
	} {
		if TypeName(t) == s {
			return t, true
		}
	}
	return 0, false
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
