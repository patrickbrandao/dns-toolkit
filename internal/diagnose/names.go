package diagnose

// EDEName is the name of an extended error of the DNS (RFC 8914 and the registry of
// IANA).
func EDEName(code int) string {
	if code >= 0 && code < len(edeNames) {
		return edeNames[code]
	}
	return "unassigned"
}

var edeNames = []string{"Other Error", "Unsupported DNSKEY Algorithm", "Unsupported DS Digest Type", "Stale Answer", "Forged Answer",
	"DNSSEC Indeterminate", "DNSSEC Bogus", "Signature Expired", "Signature Not Yet Valid", "DNSKEY Missing", "RRSIGs Missing",
	"No Zone Key Bit Set", "NSEC Missing", "Cached Error", "Not Ready", "Blocked", "Censored", "Filtered", "Prohibited",
	"Stale NXDOMAIN Answer", "Not Authoritative", "Not Supported", "No Reachable Authority", "Network Error", "Invalid Data",
	"Signature Expired before Valid", "Too Early", "Unsupported NSEC3 Iterations Value", "Unable to conform to policy", "Synthesized",
	"Invalid Query Type"}

// provider tells who runs a service from the name of its server.
type provider struct{ suffix, name string }

var dnsProviders = []provider{
	{"ns.cloudflare.com", "Cloudflare"}, {"awsdns", "Amazon Route 53"}, {"azure-dns", "Azure DNS"}, {"googledomains.com", "Google"},
	{"google.com", "Google"}, {"domaincontrol.com", "GoDaddy"}, {"nsone.net", "NS1"}, {"ultradns", "UltraDNS"}, {"akam.net", "Akamai"},
	{"akamaiedge", "Akamai"}, {"dynect.net", "Oracle Dyn"}, {"registrar-servers.com", "Namecheap"}, {"dnsimple.com", "DNSimple"},
	{"dnsmadeeasy.com", "DNS Made Easy"}, {"constellix", "Constellix"}, {"digitalocean.com", "DigitalOcean"}, {"linode.com", "Linode"},
	{"hetzner", "Hetzner"}, {"ovh.net", "OVH"}, {"anycast.me", "OVH"}, {"gandi.net", "Gandi"}, {"wixdns.net", "Wix"},
	{"squarespacedns.com", "Squarespace"}, {"hostgator", "HostGator"}, {"locaweb.com.br", "Locaweb"}, {"dns-parking.com", "Hostinger"},
	{"uolhost", "UOL Host"}, {"registro.br", "Registro.br"}, {"dns.br", "Registro.br"}, {"vercel-dns.com", "Vercel"}, {"netlify", "Netlify"},
	{"ui-dns", "IONOS"}, {"cloudns", "ClouDNS"}, {"he.net", "Hurricane Electric"}, {"porkbun.com", "Porkbun"}, {"alidns.com", "Alibaba Cloud"},
	{"dnsv", "Tencent DNSPod"}, {"desec", "deSEC"}, {"rage4", "Rage4"}, {"bunny.net", "bunny.net"},
}

var mailProviders = []provider{
	{"google.com", "Google Workspace"}, {"googlemail.com", "Google Workspace"}, {"mail.protection.outlook.com", "Microsoft 365"},
	{"mx.microsoft", "Microsoft 365"}, {"pphosted.com", "Proofpoint"}, {"ppe-hosted.com", "Proofpoint Essentials"}, {"mimecast", "Mimecast"},
	{"barracudanetworks.com", "Barracuda"}, {"zoho", "Zoho Mail"}, {"protonmail.ch", "Proton Mail"}, {"messagingengine.com", "Fastmail"},
	{"amazonaws.com", "Amazon SES"}, {"mailgun.org", "Mailgun"}, {"sendgrid.net", "SendGrid"}, {"icloud.com", "iCloud Mail"},
	{"yandex", "Yandex"}, {"locaweb.com.br", "Locaweb"}, {"hostinger", "Hostinger"}, {"titan.email", "Titan"}, {"secureserver.net", "GoDaddy"},
	{"iphmx.com", "Cisco Secure Email"}, {"trendmicro", "Trend Micro"}, {"mx.cloudflare.net", "Cloudflare Email Routing"},
	{"improvmx.com", "ImprovMX"}, {"registrar-servers.com", "Namecheap"}, {"emailsrvr.com", "Rackspace"}, {"skymail", "Skymail"},
}

// claimable are services in which a name that is not used any more may be taken by
// someone else, who then answers for the alias that still points to it.
var claimable = []provider{
	{"github.io", "GitHub Pages"}, {"herokuapp.com", "Heroku"}, {"herokudns.com", "Heroku"}, {"azurewebsites.net", "Azure App Service"},
	{"cloudapp.net", "Azure"}, {"cloudapp.azure.com", "Azure"}, {"trafficmanager.net", "Azure Traffic Manager"}, {"blob.core.windows.net", "Azure Storage"},
	{"azureedge.net", "Azure CDN"}, {"azure-api.net", "Azure API Management"}, {"azurefd.net", "Azure Front Door"}, {"azurestaticapps.net", "Azure Static Web Apps"},
	{"s3.amazonaws.com", "Amazon S3"}, {"amazonaws.com", "Amazon Web Services"}, {"elasticbeanstalk.com", "AWS Elastic Beanstalk"}, {"cloudfront.net", "Amazon CloudFront"},
	{"pantheonsite.io", "Pantheon"}, {"myshopify.com", "Shopify"}, {"wpengine.com", "WP Engine"}, {"ghost.io", "Ghost"}, {"surge.sh", "Surge"},
	{"bitbucket.io", "Bitbucket"}, {"zendesk.com", "Zendesk"}, {"readme.io", "ReadMe"}, {"statuspage.io", "Statuspage"}, {"netlify.app", "Netlify"},
	{"vercel.app", "Vercel"}, {"fly.dev", "Fly.io"}, {"onrender.com", "Render"}, {"webflow.io", "Webflow"}, {"helpscoutdocs.com", "Help Scout"},
	{"unbouncepages.com", "Unbounce"}, {"ngrok.io", "ngrok"}, {"tumblr.com", "Tumblr"}, {"wordpress.com", "WordPress.com"}, {"firebaseapp.com", "Firebase"},
	{"web.app", "Firebase"}, {"appspot.com", "Google App Engine"}, {"c.storage.googleapis.com", "Google Cloud Storage"}, {"worksites.net", "Worksites"},
}

// commonLabels are names that most zones have some of.
var commonLabels = []string{"www", "mail", "webmail", "smtp", "imap", "pop", "autodiscover", "autoconfig", "ftp", "api", "app", "dev", "staging", "stage",
	"test", "beta", "demo", "admin", "portal", "blog", "shop", "store", "loja", "cdn", "static", "assets", "img", "media", "docs", "help", "support",
	"suporte", "status", "vpn", "remote", "git", "m", "mobile", "secure", "login", "sso", "auth", "intranet", "crm", "news", "events", "ns1", "ns2", "old", "new"}
