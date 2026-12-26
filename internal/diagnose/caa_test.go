package diagnose

import (
	"strings"
	"testing"
)

func TestCheckCAA(t *testing.T) {
	r := resolverOf(t, world)
	rep, c := CheckCAA(r, "*.a.b.example.com", CAARequest{Authority: "LetsEncrypt.org"})
	expect(t, rep, map[string]string{"caa.records": "PASS", "caa.critical": "FAIL", "caa.allowed": "FAIL", "caa.syntax": "PASS", "caa.parameters": "PASS"})
	if c.FoundAt != "example.com" || len(c.Report) != 1 || len(c.Rules) != 1 || c.Rules[0].Methods[0] != "dns-01" {
		t.Errorf("%+v", c)
	}
	rep, _ = CheckCAA(r, "signed.com", CAARequest{Authority: "letsencrypt.org"})
	expect(t, rep, map[string]string{"caa.syntax": "PASS", "caa.allowed": "FAIL"})
	if x := rep.Find("caa.parameters"); x != nil {
		t.Errorf("there is none: %+v", x)
	}
	rep, _ = CheckCAA(r, "google.com", CAARequest{})
	expect(t, rep, map[string]string{"caa.records": "INFO"})
	rep, _ = CheckCAA(r, "servfail.com", CAARequest{})
	expect(t, rep, map[string]string{"caa.records": "FAIL"})
}

func TestCAAAllowed(t *testing.T) {
	r := resolverOf(t, `$TTL 60
one.test CAA 0 issue "ca.test; accounturi=https://ca.test/1; validationmethods=dns-01,http-01"
one.test CAA 0 issue "free.test"
two.test CAA 0 issue "ca.test;accounturi=https://ca.test/1"
two.test CAA 0 issue "ca.test;accounturi=https://ca.test/2"
wild.test CAA 0 issue "ca.test"
wild.test CAA 0 issuewild "other.test"
only.test CAA 0 issuewild "ca.test"
http.test CAA 0 issue "ca.test; validationmethods=http-01"
nobody.test CAA 0 issue ";"
trailing.test CAA 0 issue "ca.test; validationmethods=dns-01;"
additive.test CAA 0 issue "%%%%"
additive.test CAA 0 issue "ca.test"
`)
	for _, tc := range []struct {
		name, ca, account, method string
		want, detail              string
	}{
		{"one.test", "ca.test", "", "", "PASS", "but only for the account https://ca.test/1 and with dns-01 or http-01"},
		{"one.test", "ca.test", "https://ca.test/1", "", "PASS", "but only with dns-01 or http-01"},
		{"one.test", "ca.test", "https://ca.test/1", "DNS-01", "PASS", "ca.test"},
		{"one.test", "ca.test", "https://ca.test/2", "", "FAIL", "another account, https://ca.test/1"},
		{"one.test", "ca.test", "", "tls-alpn-01", "FAIL", "only takes dns-01 or http-01"},
		{"www.one.test", "FREE.test", "https://x.test/9", "http-01", "PASS", "free.test"},
		{"one.test", "x.test", "", "", "FAIL", "not in the list"},
		{"two.test", "ca.test", "https://ca.test/2", "", "PASS", "ca.test"},
		{"two.test", "ca.test", "", "", "PASS", "/1, or for the account https://ca.test/2"},
		{"wild.test", "ca.test", "", "", "PASS", "ca.test"},
		{"*.wild.test", "ca.test", "", "", "FAIL", "not in the list"},
		{"*.wild.test", "other.test", "", "", "PASS", "other.test"},
		{"wild.test", "other.test", "", "", "FAIL", "not in the list"},
		{"only.test", "x.test", "", "", "PASS", "no record limits it"},
		{"*.only.test", "x.test", "", "", "FAIL", "not in the list"},
		{"http.test", "ca.test", "", "", "PASS", "but only with http-01"},
		{"*.http.test", "ca.test", "", "", "FAIL", "control of a wildcard"},
		{"*.wild.test", "other.test", "", "http-01", "FAIL", "use dns-01"},
		{"nobody.test", "ca.test", "", "", "FAIL", "not in the list"},
		{"trailing.test", "ca.test", "", "dns-01", "FAIL", "not in the list"},
		{"additive.test", "ca.test", "", "", "PASS", "ca.test"},
		{"none.test", "ca.test", "", "", "PASS", "no record limits it"},
	} {
		rep, _ := CheckCAA(r, tc.name, CAARequest{tc.ca, tc.account, tc.method})
		x := rep.Find("caa.allowed")
		if x == nil || string(x.Status) != tc.want || !strings.HasSuffix(x.Detail, tc.detail) && !strings.Contains(x.Detail, tc.detail+",") && !strings.Contains(x.Detail, tc.detail+":") {
			t.Errorf("%+v: %+v", tc, x)
		}
	}
}

func TestCAAValues(t *testing.T) {
	const le = "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1"
	for _, tc := range []struct{ tag, value, syntax, parameters, detail string }{
		{"issue", "ca.test", "PASS", "", ""},
		{"issue", "ca.test;", "PASS", "", ""},
		{"issue", "ca.test ; policy=ev", "PASS", "", ""},
		{"issue", "", "PASS", "", ""},
		{"issue", le, "PASS", "PASS", "issue letsencrypt.org: for the account https://acme-v02.api.letsencrypt.org/acme/acct/1"},
		{"issue", "ca.test; validationmethods=ca-tbr-7", "PASS", "PASS", ""},
		{"issue", "ca.test; validationmethods=dns-persist-01", "PASS", "PASS", ""},
		{"issue", le + "; validationmethods=dns-01;", "FAIL", "", "ends with a semicolon"},
		{"issue", "ca.test; validationmethods=dns-01, http-01", "FAIL", "", "space inside"},
		{"issue", "ca.test; validationmethods", "FAIL", "", "not name=value"},
		{"issue", "ca.test; validation_methods=dns-01", "FAIL", "", "name of a parameter"},
		{"issue", "ca.test accounturi=https://ca.test/1", "FAIL", "", "not a domain"},
		{"issue", "https://ca.test", "FAIL", "", "not a domain"},
		{"issue", "ca.test; accounturi=https://ca.test/1; accounturi=https://ca.test/2", "PASS", "FAIL", "more than once"},
		{"issue", "ca.test; accounturi=12345", "PASS", "FAIL", "not a URI"},
		{"issue", "ca.test; accounturi=", "PASS", "FAIL", "not a URI"},
		{"issue", "ca.test; validationmethods=", "PASS", "FAIL", "empty"},
		{"issue", "ca.test; validationmethods=dns-01; validationmethods=dns-01", "PASS", "FAIL", "more than once"},
		{"issue", "ca.test; validationmethods=dns", "PASS", "FAIL", "no method serves: dns is not"},
		{"issue", "ca.test; validationmethods=tls-sni-01", "PASS", "FAIL", "no method serves"},
		{"issue", "ca.test; validationmethods=dns_01", "PASS", "FAIL", "not the name"},
		{"issue", "ca.test; validationmethods=dns-01,", "PASS", "WARN", "may refuse"},
		{"issue", "ca.test; validationmethods=,dns-01", "PASS", "FAIL", "not the name"},
		{"issue", "ca.test; validationmethods=dns-01,http", "PASS", "WARN", "http is not a method"},
		{"issue", "ca.test; validationmethods=DNS-01", "PASS", "WARN", "lower case"},
		{"issue", "ca.test; accounturl=https://ca.test/1", "PASS", "WARN", "is not accounturi"},
		{"issue", "ca.test; ValidationMethods=dns-01", "PASS", "WARN", "is not validationmethods"},
		{"issue", "letsencrypt.org; accounturi=https://acme-staging-v02.api.letsencrypt.org/acme/acct/1", "PASS", "WARN", "does not look like"},
		{"issuewild", "ca.test; validationmethods=http-01", "PASS", "FAIL", "control of a wildcard"},
		{"issuewild", "ca.test; validationmethods=http-01,dns-01", "PASS", "WARN", "control of a wildcard"},
	} {
		r := resolverOf(t, "x.test 60 CAA 0 "+tc.tag+` "`+strings.ReplaceAll(tc.value, ";", `\;`)+`"`+"\n")
		rep, _ := CheckCAA(r, "x.test", CAARequest{})
		detail := ""
		for id, want := range map[string]string{"caa.syntax": tc.syntax, "caa.parameters": tc.parameters} {
			got := ""
			if x := rep.Find(id); x != nil {
				got, detail = string(x.Status), detail+x.Detail
			}
			if got != want {
				t.Errorf("%s %q: %s is %q, not %q", tc.tag, tc.value, id, got, want)
			}
		}
		if !strings.Contains(detail, tc.detail) {
			t.Errorf("%s %q: %s", tc.tag, tc.value, detail)
		}
	}
	r := resolverOf(t, `$TTL 60
x.test CAA 0 issue "ca.test; validationmethods=dns-01"
x.test CAA 0 issue "ca.test"
`)
	rep, _ := CheckCAA(r, "x.test", CAARequest{})
	expect(t, rep, map[string]string{"caa.parameters": "WARN"})
}
