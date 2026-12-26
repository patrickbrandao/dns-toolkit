package rrcheck

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/report/reporttest"
	"dnstoolkit/internal/zonefile"
)

// judge gives the problems of records of the same name and type, written in lines.
func judge(t *testing.T, text string) []Problem {
	t.Helper()
	var data [][]byte
	var name string
	var typ uint16
	for _, line := range strings.Split(text, "\n") {
		rr, err := zonefile.ParseRecord(line, "x.test", 60)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		name, typ, data = rr.Name, rr.Type, append(data, rr.Data)
	}
	levels := reporttest.Levels(t)["record.any"]
	out := Set(name, typ, data)
	for _, p := range append(out, Problem{Status: info, Text: "source", Ref: Source(typ)}) {
		ok := false
		for _, l := range levels {
			ok = ok || l == p.Ref.Level
		}
		if !ok || p.Ref.RFC == "" || p.Text == "" || p.Refused && p.Status != fail {
			t.Errorf("%s: %+v", text, p)
		}
	}
	return out
}

const (
	sha1   = "abababababababababababababababababababab"
	sha256 = sha1 + "abababababababababababab"
	sha384 = sha256 + "abababababababababababababababab"
	sha512 = sha256 + sha256
	user   = "c93f1e400f26708f98cb19d936620da35eec8f72e57f9eec01c1afd6"
	rsa    = "AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D"
)

var pgp = base64.StdEncoding.EncodeToString(append([]byte{0x99, 0, 20, 4}, make([]byte, 19)...))

// What is right must not have a FAIL nor a WARN: a false alarm is worse than silence.
func TestGood(t *testing.T) {
	for _, text := range strings.Split(strings.TrimSpace(`
www A 192.0.2.1
localhost A 127.0.0.1
2.0.0.127.bl A 127.0.0.2
intra A 10.1.2.3
www AAAA 2001:db8::1
www AAAA fd00::1
@ NS ns1
www CNAME cdn.example.
1 CNAME 1.0/25.2.0.192.in-addr.arpa.
@ SOA ns1 john\.doe 1 2 3 4 5
@ MX 0 .
@ MX 10 mail|@ MX 20 mail2
_sip._tcp SRV 0 0 5060 sip
_ldap._tcp.dc._msdcs SRV 0 100 389 dc1
Printer._ipp._tcp SRV 0 0 631 p
*._tcp SRV 0 0 443 p
_sip._tcp SRV 0 0 0 .
@ TXT "v=spf1 include:_spf.example.com ip4:192.0.2.0/24 -all"
@ TXT "v=spf1 redirect=_spf.example.com"
@ TXT "google-site-verification=abc"|@ TXT "v=spf1 mx ~all"
_dmarc TXT "v=DMARC1; p=reject; rua=mailto:d@x.test; adkim=s; t=n; np=reject"
x.test._report._dmarc TXT "v=DMARC1"
_mta-sts TXT "v=STSv1; id=20260101T000000;"
_smtp._tls TXT "v=TLSRPTv1; rua=mailto:a@x.test,https://r.x.test/v1"
default._bimi TXT "v=BIMI1; l=https://x.test/logo.svg; a="
s._domainkey TXT "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
@ CAA 0 issue "ca.test"|@ CAA 0 issuewild ";"|@ CAA 0 iodef "mailto:a@x.test"|@ CAA 128 issue "ca2.test; validationmethods=dns-01"
@ CAA 0 issuemail ";"
@ CAA 0 contactemail "a@x.test"
_443._tcp TLSA 3 1 1 `+sha256+`
_25._tcp.mail TLSA 2 0 2 `+sha512+`
*._tcp TLSA 3 1 1 `+sha256+`
tlsa201._dane TLSA 3 1 1 `+sha256+`
`+user+`._smimecert SMIMEA 3 0 1 `+sha256+`
`+user+`._openpgpkey OPENPGPKEY `+pgp+`
ssh SSHFP 4 2 `+sha256+`|ssh SSHFP 1 1 `+sha1+`|ssh SSHFP 1 2 `+sha256+`
@ HTTPS 1 . alpn=h2,h3 port=8443 ipv4hint=192.0.2.1
@ HTTPS 1 . mandatory=port alpn=h2 port=8443
@ HTTPS 0 cdn.example.
@ HTTPS 1 . alpn=h2 no-default-alpn ech=AEj+DQBEAQAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAAEAAWQVZWNoLXNpdGVzLmV4YW1wbGUubmV0AAA=
_dns SVCB 1 dns alpn=h2,dot dohpath=/dns-query{?dns}
_dns SVCB 1 dns alpn=dot
@ NAPTR 100 50 "s" "SIP+D2U" "" _sip._udp
@ NAPTR 100 10 "U" "E2U+sip" "!^.*$!sip:info@example.com!i" .
@ NAPTR 100 10 "u" "E2U+sip" "!^(\\+44)(.*)$!sip:\\2@example.com!" .
@ NAPTR 100 10 "" "" "/urn:cid:.+@([^\\.]+\\.)(.*)$/\\2/i" .
_http._tcp URI 10 1 "https://www.example.com/path"
_kerberos URI 10 1 "krb5srv:m:udp:kdc.x.test"
@ LOC 52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m
@ CERT PGP 0 0 `+pgp+`
h DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=
h IPSECKEY 10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==
h IPSECKEY 10 3 2 gw AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==
h IPSECKEY 10 1 0 192.0.2.3
h HIP 2 200100207B1A74DF365639CC39F1D578 `+rsa+`
sub DS 1 13 2 `+sha256+`|sub DS 1 13 4 `+sha384+`
@ CDS 1 13 2 `+sha256+`
@ CDS 0 0 0 00
@ CDNSKEY 0 3 0 AA==
@ CSYNC 66 3 A NS AAAA
*._dsync DSYNC CDS NOTIFY 5300 rr
@ ZONEMD 1 1 1 `+sha384+`|@ ZONEMD 1 1 2 `+sha512+`
@ NSEC3PARAM 1 0 0 -
@ RESINFO qnamemin exterr=15-17,22 infourl=https://x.test/guide temp-x=1
@ AFSDB 1 afs
@ KX 1 kx
@ PTR a
`), "\n") {
		for _, p := range judge(t, strings.ReplaceAll(text, "|", "\n")) {
			if p.Status != info {
				t.Errorf("%s: %s %s", text, p.Status, p.Text)
			}
		}
	}
}

// Each record has one defect. The words are of the result that says it.
func TestBad(t *testing.T) {
	for text, want := range map[string]string{
		"www A 127.0.0.1":                          "WARN the host itself",
		"www A 0.0.0.0":                            "WARN not the address of any host",
		"www A 169.254.1.1":                        "WARN inside a link",
		"www A 255.255.255.255":                    "WARN reserved",
		"www A 192.168.0.1":                        "INFO private",
		"www A 100.64.0.1":                         "INFO provider",
		"www A 239.0.0.1":                          "INFO multicast",
		"www AAAA ::1":                             "WARN the host itself",
		"www AAAA ::":                              "WARN not the address of any host",
		"www AAAA fe80::1":                         "WARN inside a link",
		"www AAAA ::ffff:192.0.2.1":                "WARN IPv4 address in IPv6 form",
		"www AAAA fec0::1":                         "WARN not used any more",
		"@ NS 192.0.2.1.":                          "FAIL is an address",
		"@ MX 10 192.0.2.1":                        "FAIL is an address",
		"www CNAME www":                            "FAIL points to itself",
		"www CNAME 192.0.2.1.":                     "FAIL is an address",
		"d DNAME a.d":                              "FAIL never ends",
		"@ SOA ns1 john@x.test. 1 2 3 4 5":         "WARN in the place of the @",
		"@ MX 0 .\n@ MX 10 mail":                   "FAIL there are other MX",
		"sip SRV 0 0 5060 sip":                     "WARN _sip._tcp",
		"_sip._tcp SRV 0 0 0 sip":                  "WARN port is 0",
		"_a._tcp SRV 0 0 0 .\n_a._tcp SRV 0 0 1 a": "WARN no service",
		`@ TXT "v=spf1 ipv4:192.0.2.1 -all"`:       "FAIL not a mechanism",
		`@ TXT "v=spf1;-all"`:                      "FAIL looks like SPF",
		`@ TXT " v=spf1 -all"`:                     "FAIL looks like SPF",
		`@ TXT "v=spf1 +all"`:                      "FAIL lets anyone",
		`@ TXT "v=spf1 ?all"`:                      "WARN says nothing",
		`@ TXT "v=spf1 mx"`:                        "WARN without all",
		`@ TXT "v=spf1 -all mx"`:                   "WARN comes after all",
		`@ TXT "v=spf1 -all redirect=a.test"`:      "WARN redirect is ignored",
		`@ TXT "v=spf1 ptr -all"`:                  "WARN ptr should not",
		`@ TXT "v=spf1 a:1 a:2 a:3 a:4 a:5 a:6 a:7 a:8 a:9 a:10 a:11 -all"`:  "FAIL 11 lookups",
		`_dmarc TXT "v=DMARC1; p=foo"`:                                       "FAIL p=foo is not valid",
		`_dmarc TXT "v=DMARC1; p=none; sp=x"`:                                "FAIL sp=x is not valid",
		`_dmarc TXT "p=reject; v=DMARC1"`:                                    "WARN must begin with v=DMARC1",
		`_dmarc TXT "v=DMARC1; rua=mailto:a@x.test"`:                         "WARN there is no p",
		`_dmarc TXT "v=DMARC1; p=none; rua=a@x.test"`:                        "FAIL mailto",
		`_dmarc TXT "v=DMARC1; p=none; polcy=x"`:                             "WARN not a tag",
		`_dmarc TXT "v=DMARC1; p=none; pct=50"`:                              "INFO was removed",
		`_dmarc TXT "v=DMARC1; p=none p=x; p=none"`:                          "FAIL appears twice",
		"_dmarc TXT \"v=DMARC1; p=none\"\n_dmarc TXT \"v=DMARC1; p=reject\"": "FAIL all are ignored",
		`s._domainkey TXT "v=DKIM1; p=xx!"`:                                  "FAIL base64",
		`s._domainkey TXT "v=DKIM1; k=rsa"`:                                  "FAIL no tag p",
		`s._domainkey TXT "v=DKIM1; p="`:                                     "INFO revoked",
		`_mta-sts TXT "v=STSv1; id=2026-01-01"`:                              "FAIL letters and digits",
		`_mta-sts TXT "id=1; v=STSv1"`:                                       "WARN must begin",
		`_smtp._tls TXT "v=TLSRPTv1"`:                                        "FAIL nowhere to go",
		`_smtp._tls TXT "v=TLSRPTv1; rua=a@x.test"`:                          "FAIL is not a mailto",
		`default._bimi TXT "v=BIMI1; l=http://x.test/a.svg"`:                 "FAIL not a URL of https",
		`@ CAA 0 issue "ca.test;"` + "\n" + `@ CAA 0 issue "ca test"`:        "FAIL nobody is authorized",
		`@ CAA 0 issue "ca.test; validationmethods=dns-1"`:                   "FAIL no method serves",
		`@ CAA 128 isue "ca.test"`:                                           "FAIL critical and not known",
		`@ CAA 0 isue "ca.test"`:                                             "WARN not known",
		`@ CAA 1 issue "ca.test"`:                                            "WARN only 0 and 128",
		`@ CAA 0 iodef "a@x.test"`:                                           "FAIL not a mailto",
		"@ CAA 0 issue \";\"\n@ CAA 0 issue \"ca.test\"":                     "WARN that one counts",
		"_443._tcp TLSA 4 1 1 " + sha256:                                     "FAIL usage 4",
		"_443._tcp TLSA 3 2 1 " + sha256:                                     "FAIL selector 2",
		"_443._tcp TLSA 3 1 3 " + sha256:                                     "FAIL matching type 3",
		"_443._tcp TLSA 3 1 1 " + sha1:                                       "FAIL has 32 bytes",
		"_443._tcp TLSA 3 1 0 " + sha256:                                     "FAIL cannot be read",
		"_25._tcp.mx TLSA 1 1 1 " + sha256:                                   "WARN mail servers",
		"www TLSA 3 1 1 " + sha256:                                           "WARN _443._tcp",
		"_x._tcp TLSA 3 1 1 " + sha256:                                       "WARN is not a port",
		"bob._smimecert SMIMEA 3 0 1 " + sha256:                              "WARN hash of the user",
		"bob OPENPGPKEY " + pgp:                                              "WARN _openpgpkey",
		user + "._openpgpkey OPENPGPKEY LS0tLS1CRUdJTiBQR1A=":                "FAIL text form",
		"ssh SSHFP 5 2 " + sha256:                                            "FAIL algorithm 5",
		"ssh SSHFP 2 2 " + sha256:                                            "WARN DSA",
		"ssh SSHFP 4 3 " + sha256:                                            "FAIL kind of fingerprint",
		"ssh SSHFP 4 2 " + sha1:                                              "REFUSED has 32 bytes",
		"ssh SSHFP 1 1 " + sha1:                                              "WARN only has a SHA-1",
		"@ HTTPS 0 cdn alpn=h2":                                              "WARN parameters are ignored",
		"www HTTPS 0 www":                                                    "FAIL alias of itself",
		"@ HTTPS 0 a\n@ HTTPS 1 b":                                           "WARN others are ignored",
		"@ HTTPS 0 a\n@ HTTPS 0 b":                                           "WARN at random",
		"@ HTTPS 1 . mandatory=port alpn=h2":                                 "REFUSED port is mandatory",
		"@ HTTPS 1 . mandatory=mandatory":                                    "REFUSED its own list",
		"@ HTTPS 1 . no-default-alpn":                                        "REFUSED leaves no protocol",
		"@ HTTPS 1 . port=0":                                                 "WARN port is 0",
		"@ HTTPS 1 . ech=AAAA":                                               "FAIL ech",
		`@ TYPE65 \# 13 0001 00 0003 0002 0050 0001 0000`:                    "REFUSED not in order",
		"_dns SVCB 1 dns alpn=h2":                                            "REFUSED no dohpath",
		"_dns SVCB 1 dns alpn=h2 dohpath=/q":                                 "REFUSED variable dns",
		`@ NAPTR 1 1 "Q" "x" "" a`:                                           "WARN flag",
		`@ NAPTR 1 1 "?" "x" "" a`:                                           "FAIL letters or digits",
		`@ NAPTR 1 1 "U" "E2U+sip" "!a!b!" a`:                                "FAIL only one of them",
		`@ NAPTR 1 1 "U" "E2U+sip" "" a`:                                     "FAIL needs an expression",
		`@ NAPTR 1 1 "" "" "" .`:                                             "WARN does nothing",
		`@ NAPTR 1 1 "U" "E2U+sip" "!a!b" .`:                                 "REFUSED two parts",
		`@ NAPTR 1 1 "U" "E2U+sip" "!a!b!x" .`:                               "REFUSED only i exists",
		`@ NAPTR 1 1 "U" "E2U+sip" "!^(a$!b!" .`:                             "REFUSED not valid",
		`@ NAPTR 1 1 "U" "E2U+sip" "!^a$!\\1!" .`:                            "REFUSED has 0 groups",
		`@ NAPTR 1 1 "U" "E2U+sip" "1a1b1" .`:                                "REFUSED cannot separate",
		`_http._tcp URI 1 1 ""`:                                              "REFUSED empty",
		`_http._tcp URI 1 1 "www.x.test"`:                                    "FAIL not a URI",
		`www URI 1 1 "https://x.test"`:                                       "WARN does not have the service",
		`@ TYPE29 \# 16 00121613 E0000000 80000000 00989680`:                 "REFUSED latitude",
		"@ CERT PKIX 0 0 AAAA":                                               "FAIL cannot be read",
		"@ CERT 9 0 0 AAAA":                                                  "WARN not assigned",
		"h DHCID AAAA":                                                       "FAIL too short",
		"h DHCID AAIBAAAA":                                                   "FAIL SHA-256 has 32",
		"h IPSECKEY 10 0 0 . AQNR":                                           "FAIL there is one",
		"h IPSECKEY 10 0 2 .":                                                "REFUSED there is no key",
		"h HIP 2 2001 " + rsa:                                                "FAIL has 16 bytes",
		"h HIP 2 300100207B1A74DF365639CC39F1D578 " + rsa:                    "WARN 2001:20::/28",
		"sub DS 1 13 2 " + sha1:                                              "REFUSED has 32 bytes",
		"sub DS 1 0 2 " + sha256:                                             "FAIL not of any key",
		"sub DS 1 13 9 " + sha256:                                            "WARN not assigned",
		"@ CDS 1 0 2 " + sha256:                                              "REFUSED 0 0 0 00",
		"@ CDS 0 0 0 00\n@ CDS 1 13 2 " + sha256:                             "REFUSED must be alone",
		"@ CDNSKEY 256 2 13 AAAA":                                            "REFUSED not of a key",
		"@ CSYNC 1 99 A":                                                     "FAIL not all known",
		"@ CSYNC 1 1 MX":                                                     "WARN others: MX",
		"@ CSYNC 1 1 A\n@ CSYNC 2 1 A":                                       "FAIL ignores all",
		"_dsync DSYNC MX 1 53 a":                                             "WARN not of MX",
		"_dsync DSYNC CDS 0 53 a":                                            "WARN scheme 0",
		"_dsync DSYNC CDS 1 0 a":                                             "FAIL where to send",
		"www DSYNC CDS 1 53 a":                                               "WARN _dsync",
		"@ ZONEMD 1 1 1 " + sha256:                                           "REFUSED has 48 bytes",
		"@ ZONEMD 1 1 9 abcd":                                                "REFUSED at least 12",
		"@ ZONEMD 1 1 1 " + sha384 + "\n@ ZONEMD 2 1 1 " + sha384:            "FAIL none counts",
		"@ NSEC3PARAM 1 1 0 -":                                               "FAIL must be 0",
		"@ NSEC3PARAM 1 0 5 -":                                               "WARN extra iterations",
		"@ NSEC3PARAM 1 0 0 AA":                                              "WARN salt",
		"@ RESINFO foo":                                                      "WARN not registered",
		"@ RESINFO exterr=9-1":                                               "FAIL extended errors",
		"@ RESINFO infourl=http://x.test":                                    "FAIL https",
		"@ RESINFO qnamemin\n@ RESINFO exterr=1":                             "REFUSED only one",
		"@ AFSDB 3 afs":                                                      "WARN subtype 3",
	} {
		status, words, _ := strings.Cut(want, " ")
		refused := status == "REFUSED"
		if refused {
			status = "FAIL"
		}
		var all []string
		ok := false
		for _, p := range judge(t, text) {
			all = append(all, string(p.Status)+" "+p.Text)
			ok = ok || string(p.Status) == status && p.Refused == refused && strings.Contains(p.Text, words)
		}
		if !ok {
			t.Errorf("%s: want %q, got %q", text, want, all)
		}
	}
}

// A transfer may bring anything.
func TestNoPanic(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	names := []string{".", "x", "_dmarc.x", "_443._tcp.x", "_dns.x", "s._domainkey.x", "_smtp._tls", "a._bimi", "_mta-sts.x"}
	for typ := range byType {
		for i := 0; i < 4000; i++ {
			d := make([]byte, r.Intn(60))
			r.Read(d)
			for j := range d { // small numbers make more records that can be read
				if r.Intn(2) == 0 {
					d[j] &= 7
				}
			}
			Set(names[r.Intn(len(names))], typ, [][]byte{d, {}, d[:len(d)/2]})
		}
	}
}

func TestJudged(t *testing.T) {
	if !Judged(dnsmsg.TypeCAA) || Judged(dnsmsg.TypeHINFO) {
		t.Error("wrong list of types")
	}
	for typ := range byType {
		if !dnsmsg.HasLayout(typ) || Source(typ) == (report.Ref{}) {
			t.Errorf("%s: no format, or no RFC", dnsmsg.TypeName(typ))
		}
	}
}

func FuzzSet(f *testing.F) {
	for _, text := range []string{
		`@ NAPTR 1 1 "U" "E2U+sip" "!^(a)$!\\1!i" .`, "@ HTTPS 1 . alpn=h2 port=1 ipv4hint=192.0.2.1", `_dmarc TXT "v=DMARC1; p=none"`, `@ CAA 0 issue "ca.test; a=b"`,
		"@ LOC 52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m", "@ CSYNC 66 3 A NS", "@ CERT PGP 0 0 mQAUBAAAAAA=", "h HIP 2 20 AwEA rvs.a.",
	} {
		rr, err := zonefile.ParseRecord(text, "x.test", 60)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(rr.Name, rr.Type, rr.Data)
	}
	f.Add("._x", dnsmsg.TypeSRV, []byte{0, 0, 0, 0, 0, 1, 1, 'a', 0}) // it used to panic
	f.Add("", dnsmsg.TypeTLSA, []byte{3, 1, 1, 0})
	f.Fuzz(func(t *testing.T, name string, typ uint16, data []byte) {
		for _, p := range Set(name, typ, [][]byte{data, data[:len(data)/2]}) {
			if p.Text == "" || p.Ref.RFC == "" || p.Refused && p.Status != fail {
				t.Errorf("%+v", p)
			}
		}
	})
}
