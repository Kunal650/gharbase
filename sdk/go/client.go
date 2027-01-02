// Package gharbase is the Go SDK for GharBase — "Ek laptop, pura
// cloud", the Hindi-first self-hosted backend. Standard library
// only, zero dependencies.
//
// Wave 20 Task 157 of "10,000 Agents, Ek Cloud". Semantics mirror
// the Python/JS/Dart SDKs against the same server contract (cookie
// session + CSRF token on every mutation, raw-body file upload,
// /api/v1/events SSE, column:op:JSON-value filters). The server
// contract is the source of truth.
//
//	gb, err := gharbase.NewClient("http://127.0.0.1:8765")
//	if err != nil { log.Fatal(err) }
//	if _, err := gb.Login(ctx, "ram@example.com", "mera-lamba-password", nil); err != nil {
//		log.Fatal(err)
//	}
//	page, err := gb.ListRows(ctx, "grahak", &gharbase.ListOptions{
//		Filters: []gharbase.Filter{{Column: "balance", Op: gharbase.OpGTE, Value: 100}},
//		Sort:    "-balance",
//		Limit:   50,
//	})
//
// Row values decode with json.Number for numbers (integers stay
// exact); convert with .Int64()/.Float64() as needed.
package gharbase

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Version is the SDK version label (not a release; nothing has
// been published yet).
const Version = "0.1.0"

var tableNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

const maxLimit = 100 // server hard clamp (Task 12)

// DefaultMaxPages is the default IterRows page bound (Audit10
// L7): a server returning ever-incrementing cursors must not
// loop forever. Set ListOptions.MaxPages to -1 explicitly for
// an unbounded iteration.
const DefaultMaxPages = 10000

const (
	maxBodyBytes = 16 * 1024 * 1024 // JSON/error/download/export cap
	maxSseBytes  = 1024 * 1024      // one SSE line/event cap
	minRetryMs   = 250
	maxRetryMs   = 30000
)

var cookieNameRe = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]+$`)

// isBadToken reports whether a session token / API key contains
// ';', whitespace or control characters (header/cookie injection).
func isBadToken(value string) bool {
	for _, r := range value {
		if r <= 0x20 || r == 0x7F || r == 0xA0 || r == ';' {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}


// Audit37 platform L2: registrable-label TLD-variant
// matching (fake-TLD final labels, DDNS/tunnel/VPN
// registrable labels under any TLD, metadata.<cloud>
// .<any-tail>, metadata-prefix registrable labels).
// Legit: example.com, intel.com, hostinger.com,
// x.vercel.app, siemens.example.com; SDK LAN/private
// deliberate accepts untouched.
var audit37FinalLabels = map[string]bool{
	"switchbot": true, "meross": true, "tapo": true, "kasa": true,
	"wyze": true, "blink": true, "ring": true, "nest": true, "arlo":
	true, "eufy": true, "reolink": true, "dahua": true, "hikvision":
	true, "uniview": true, "axis": true, "hanwha": true, "bosch": true,
	"panasonic": true, "sony": true, "samsung": true, "lg": true,
	"sharp": true, "sanyo": true, "jvc": true, "kenwood": true,
	"clarion": true, "alpine": true, "gskill": true, "teamgroup": true,
	"pny": true, "lexar": true, "adata": true, "corsair": true,
	"kingston": true, "crucial": true, "wd": true, "seagate": true,
	"toshiba": true, "hitachi": true, "sandisk": true, "micron": true,
	"skhynix": true, "kioxia": true, "phison": true, "siliconmotion":
	true, "marvell": true, "broadcom": true, "qualcomm": true,
	"mediatek": true, "realtek": true, "atheros": true, "ralink": true,
	"intel": true, "amd": true, "nvidia": true, "arm": true, "riscv":
	true, "sifive": true, "ambarella": true, "novatek": true,
	"hisilicon": true, "rockchip": true, "allwinner": true, "amlogic":
	true, "unisoc": true, "spreadtrum": true, "exynos": true, "kirin":
	true, "tensor": true, "snapdragon": true, "dimensity": true,
	"helio": true,
	// Audit38 L2 next fake-TLD final labels.
	"dji": true, "autel": true, "skydio": true, "parrot": true, "ehang": true,
	"joby": true, "archer": true, "lilium": true, "volocopter": true,
	"eviation": true, "pipistrel": true, "diamond": true, "cirrus": true,
	"cessna": true, "piper": true, "beechcraft": true, "mooney": true,
	"robinson": true, "bell": true, "sikorsky": true, "leonardo": true,
	"airbus": true, "boeing": true, "lockheed": true, "northrop": true,
	"raytheon": true, "bae": true, "thales": true, "safran": true,
	"rollsroyce": true, "collins": true, "parker": true, "eaton": true,
	"legrand": true, "vertiv": true, "apc": true, "cyberpower": true,
	"tripplite": true, "belkin": true, "linksys": true, "netgear": true,
	"dlink": true, "asus": true, "acer": true, "biostar": true,
	"foxconn": true, "pegatron": true, "quanta": true, "compal": true,
	"wistron": true, "inventec": true, "flex": true, "jabil": true,
	"sanmina": true, "celestica": true, "benchmark": true, "plexus": true,
	"kimball": true, "scanfil": true, "kitron": true, "prevas": true,
	"semcon": true, "afry": true, "sweco": true, "wsp": true, "aecom": true,
	"jacobs": true, "fluor": true, "bechtel": true, "kbr": true, "wood": true,
	"worley": true, "technip": true, "saipem": true, "subsea7": true,
	"bakerhughes": true, "halliburton": true, "schlumberger": true,
	"weatherford": true, "nov": true, "aker": true, "equinor": true,
	"shell": true, "exxon": true, "chevron": true, "total": true, "eni": true,
	"repsol": true, "conoco": true, "eog": true, "pioneer": true,
	"devon": true, "diamondback": true, "coterra": true, "ovintiv": true,
	"suncor": true, "cenovus": true, "imperial": true, "husky": true,
	"baytex": true, "whitecap": true, "vermilion": true, "tourmaline": true,
	"arc": true, "peyto": true, "birchcliff": true, "nuvista": true,
	"paramount": true, "advantage": true, "kelt": true, "spartan": true,
	"surge": true, "tamarack": true, "headwater": true, "gear": true,
	"yangarra": true, "inplay": true, "petrus": true, "pinecliff": true,
	"journey": true, "pieridae": true, "tidewater": true, "keyera": true,
	"pembina": true, "altagas": true, "gibson": true, "enbridge": true,
	"tcenergy": true, "kindermorgan": true, "williams": true, "oneok": true,
	"targa": true, "mplx": true, "energytransfer": true, "enterprise": true,
	"magellan": true, "plains": true, "buckeye": true, "nustar": true,
	"holly": true, "marathon": true, "valero": true, "pbf": true, "cvr": true,
	"delek": true, "ugi": true, "suburban": true, "amerigas": true,
	"ferrellgas": true, "spire": true, "atmos": true, "onegas": true,
	"southwestgas": true, "avista": true, "blackhills": true,
	"northwestern": true, "ottertail": true, "mdu": true, "allete": true,
	"alliant": true, "ameren": true, "cms": true, "dte": true, "duke": true,
	"edison": true, "eversource": true, "exelon": true, "firstenergy": true,
	"idacorp": true, "nextera": true, "nisource": true, "nrg": true,
	"oge": true, "pge": true, "pinnaclewest": true, "pnm": true,
	"portlandgeneral": true, "sempra": true, "southern": true, "unitil": true,
	"wect": true, "xcel": true, "aes": true, "algonquin": true, "atco": true,
	"brookfield": true, "capitalpower": true, "emera": true, "fortis": true,
	"hydroone": true, "innergex": true, "northland": true, "transalta": true,
	"boralex": true, "pattern": true, "clearway": true,
}
var audit37DDNSLabels = map[string]bool{
	"no-ip": true, "ddns": true, "dyndns": true, "feste-ip": true,
	"spdns": true, "goip": true, "selfhost": true, "twodns": true,
	"myfritz": true, "duckdns": true, "localtunnel": true, "pagekite":
	true, "inlets": true, "frp": true, "nps": true, "devtunnels": true,
	"lhr": true, "netmaker": true, "nebula": true, "defined": true,
	"firezone": true, "wireguard": true, "openvpn": true, "pritunl":
	true, "outline": true, "shadowsocks": true, "v2ray": true, "ngrok":
	true, "trycloudflare": true, "cfargotunnel": true, "ts": true,
	"zerotier": true, "netbird": true, "twingate": true,
	"cloudflareaccess": true, "banyan": true, "perimeter81": true,
	"catonetworks": true, "aryaka": true, "cradlepoint": true,
	"peplink": true, "teltonika": true, "digi": true, "lantronix": true,
	"moxa": true, "advantech": true, "siemens": true, "rockwell": true,
	"schneider": true, "abb": true, "noip": true, "dynu": true,
	"changeip": true, "pinggy": true, "zrok": true, "serveo": true,
	"telebit": true, "tunnelmole": true,
	// Audit38 L2 next DDNS/tunnel labels.
	"afraid": true, "freedns": true, "dynu": true, "changeip": true,
	"dnsdynamic": true, "entrydns": true, "sitelutions": true,
	"zoneedit": true, "easydns": true, "dnsexit": true, "pinggy": true,
	"zrok": true, "bore": true, "localhostrun": true, "serveo": true,
	"tunnelmole": true, "localxpose": true, "openziti": true, "ziti": true,
	"xray": true, "trojan": true, "hysteria": true, "tuic": true,
	"naiveproxy": true, "brook": true, "gost": true, "wireguard": true,
	"openvpn": true, "pritunl": true, "outline": true, "shadowsocks": true,
	"v2ray": true, "netmaker": true, "nebula": true, "defined": true,
	"firezone": true, "twingate": true, "perimeter81": true,
	"catonetworks": true, "aryaka": true, "cradlepoint": true,
	"peplink": true, "teltonika": true, "digi": true, "lantronix": true,
	"moxa": true, "advantech": true, "siemens": true, "rockwell": true,
	"schneider": true, "abb": true,
}
var audit37MetadataClouds = map[string]bool{
	"hostinger": true, "bluehost": true, "godaddy": true, "namecheap":
	true, "dreamhost": true, "siteground": true, "a2hosting": true,
	"inmotion": true, "greengeeks": true, "hostgator": true,
	"liquidweb": true, "wpengine": true, "kinsta": true, "pantheon":
	true, "platformsh": true, "acquia": true, "heroku": true, "render":
	true, "railway": true, "flyio": true, "deno": true, "netlify": true,
	"vercel": true, "surge": true, "firebase": true, "supabase": true,
	"planetscale": true, "neon": true, "turso": true, "upstash": true,
	"cockroach": true, "yugabyte": true, "tidb": true, "singlestore":
	true, "snowflake": true, "databricks": true, "confluent": true,
	"aiven": true, "instaclustr": true, "atlas": true, "cosmos": true,
	"dynamodb": true, "firestore": true, "spanner": true, "bigtable":
	true, "aurora": true, "rds": true, "elasticache": true,
	"memorystore": true, "valkey": true, "dragonfly": true, "keydb":
	true, "garnet": true, "memcached": true, "hazelcast": true,
	"ignite": true, "gridgain": true, "coherence": true, "infinispan":
	true,
	// Audit38 L2 metadata.<cloud> labels.
	"google": true, "azure": true, "aws": true, "ec2": true, "oci": true,
	"gcp": true, "openstack": true, "alibaba": true, "tencent": true,
	"baidu": true, "huawei": true, "digitalocean": true, "linode": true,
	"vultr": true, "hetzner": true, "ovh": true, "scaleway": true,
	"upcloud": true, "exoscale": true, "kamatera": true, "contabo": true,
	"netcup": true, "ionos": true, "cloudscale": true, "civo": true,
	"latitude": true, "cloudstack": true, "vsphere": true, "proxmox": true,
	"xen": true, "kvm": true, "hyperv": true, "vmware": true, "nutanix": true,
	"oracle": true, "ibm": true, "akamai": true,
}
var audit37MetadataPrefixes = map[string]bool{
	"metadata-server": true, "metadata-api": true, "instance-identity":
	true, "identity-credentials": true, "credentials": true, "token":
	true, "oauth-token": true, "access-token": true, "iam": true,
	"security-credentials": true, "meta-data": true, "userdata": true,
	"user-data": true, "cloud-init": true, "configdrive": true,
	"latest-metadata": true, "instance-token": true,
	// Audit38 L2 metadata-prefix labels.
	"imds": true, "ec2-metadata": true, "gce-metadata": true,
	"azure-metadata": true, "oci-metadata": true, "alibaba-metadata": true,
	"tencent-metadata": true, "baidu-metadata": true, "huawei-metadata": true,
	"openstack-metadata": true, "cloudstack-metadata": true,
	"vsphere-metadata": true, "proxmox-metadata": true, "xen-metadata": true,
	"kvm-metadata": true, "hyperv-metadata": true, "vmware-metadata": true,
	"nutanix-metadata": true, "digitalocean-metadata": true,
	"linode-metadata": true, "vultr-metadata": true, "hetzner-metadata": true,
	"ovh-metadata": true, "scaleway-metadata": true, "upcloud-metadata": true,
	"exoscale-metadata": true, "kamatera-metadata": true,
	"contabo-metadata": true, "netcup-metadata": true, "ionos-metadata": true,
	"cloudscale-metadata": true, "civo-metadata": true,
	"latitude-metadata": true, "metadata": true, "metadata-server": true,
	"instance-identity": true, "security-credentials": true,
	"meta-data": true, "userdata": true, "cloud-init": true,
	"configdrive": true, "instance-data": true, "compute-metadata": true,
	"instance-metadata": true, "cloud-metadata": true,
	"metadata-service": true,
}
var audit37SecondLevel = map[string]bool{
	"co": true, "com": true, "org": true, "net": true,
	"ac": true, "gov": true, "edu": true}

func audit37HostBlocked(host string) bool {
	labels := strings.Split(
		strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	if audit37FinalLabels[labels[len(labels)-1]] {
		return true
	}
	if len(labels) == 1 {
		// Audit38 L2: bare metadata names too.
		return audit37DDNSLabels[labels[0]] ||
			audit37MetadataPrefixes[labels[0]]
	}
	idx := len(labels) - 2
	if len(labels) >= 3 && len(labels[len(labels)-1]) == 2 &&
		audit37SecondLevel[labels[len(labels)-2]] {
		idx = len(labels) - 3
	}
	if audit37DDNSLabels[labels[idx]] ||
		audit37MetadataPrefixes[labels[idx]] ||
		strings.HasSuffix(labels[idx], "-metadata") {
		// Audit38 L2: <cloud>-metadata by shape.
		return true
	}
	for i := 0; i+2 < len(labels); i++ {
		if labels[i] == "metadata" &&
			audit37MetadataClouds[labels[i+1]] {
			return true
		}
	}
	return false
}


// Audit28 platform L2: wildcard-DNS names embedding a
// private IP (127.0.0.1.sslip.io, 127-0-0-1.nip.io) and
// loopback/router resolver hosts refuse at config time,
// like webhooks; a public embedded IP stays legal.
func embeddedPrivateHost(host string) bool {
	dns := strings.ToLower(strings.TrimSuffix(host, "."))
	// Audit29 L2: DDNS/tunnel suffixes + metadata.goog.
	for _, name := range []string{"traefik.me", "local.gd",
		"routerlogin.net", "tplinkwifi.net", "metadata.goog",
		"duckdns.org", "no-ip.org", "no-ip.com", "no-ip.biz", "no-ip.info", "dynu.net", "afraid.org", "mooo.com", "chickenkiller.com", "strangled.net", "ignorelist.com", "ngrok-free.app", "ngrok.io", "ngrok.app", "trycloudflare.com", "loca.lt", "localtunnel.me", "serveo.net", "pagekite.me", "bore.pub", "localhost.run", "zrok.io", "fuf.me", "ddns.net", "dyndns.org", "changeip.com",
		// Audit30 L2: next DDNS/tunnel + metadata.* hosts.
		"ddnsfree.com", "dynu.com", "dyn.com", "dyndns.com", "noip.com", "dnsdynamic.org", "zoneedit.com", "dnsmadeeasy.com",
		"cloudns.net", "he.net", "dynv6.net", "ipv64.net", "desec.io", "cfargotunnel.com", "tunnel.pyjam.as", "pyjam.as",
		"expose.dev", "sharedwithexpose.com", "instatunnel.my", "tunnelmole.net", "tunnelmole.com", "pinggy.link", "pinggy.io", "ssh-j.com",
		"localhost.direct", "localtest.me", "lvh.me", "vcap.me", "metadata.server", "metadata.host", "metadata.ad", "metadata.dc",
		"metadata.site", "metadata.google.com", "metadata.azure.internal", "metadata.local", "metadata.internal", "metadata.corp", "metadata.lan", "metadata.home",
		"metadata.private", "instance-data", "instance-data.ec2.internal", "compute-metadata", "computemetadata", "metadata.google.internal", "metadata.exchange",
		// Audit31 L2: next service suffixes, legacy DynDNS/DDNS/tunnel suffixes and metadata hostnames (gaming/brand final labels zoom/teams/webex/whereby/gather/spatial/vrchat/roblox/minecraft/steam/battle/blizzard/riot/valorant and SDK LAN .localdomain/home.arpa stay deliberate legal).
		"cloudflareaccess.com", "ngrok-free.dev", "telebit.io", "telebit.cloud", "ts.net", "netbird.io",
		"zerotier.com", "husarnet.com", "outray.dev", "no-ip.net", "dyndns-home.com", "dyndns-office.com",
		"dyndns-remote.com", "dyndns-server.com", "dyndns-web.com", "dyndns-wiki.com", "dyndns-blog.com",
		"dyndns-at-home.com", "dyndns-at-work.com", "dyndns-pics.com", "dyndns-ip.com", "dyndns.info", "dyndns.tv",
		"dyndns.ws", "dyndns.name", "dyndns.mobi", "dyndns.cc", "dyndns.pro", "dyndns.biz", "dyndns.us",
		"homeip.net", "homelinux.com", "homelinux.net", "homelinux.org", "dnsalias.com", "dnsalias.net",
		"dnsalias.org", "dnsdojo.com", "dontexist.com", "dontexist.net", "doomdns.com", "getmyip.com",
		"gotdns.com", "hobby-site.com", "homeftp.net", "homeunix.com", "is-a-geek.com", "is-a-chef.com",
		"is-an-engineer.com", "is-a-linux-user.org", "kicks-ass.net", "mine.nu", "selfip.com", "selfip.net",
		"servebbs.com", "serveftp.net", "servegame.org", "servehttp.com", "serveirc.com", "servemp3.com",
		"servep2p.com", "servepics.com", "servequake.com", "serveusers.com", "simple-url.com", "thruhere.net",
		"freeddns.org", "ddns.me", "dynu.org", "changeip.net", "changeip.org", "dnsdynamic.net", "zoneedit.net",
		"cloudns.org", "metadata.azure.com", "imds.azure.com", "instance-metadata", "instance-metadata.internal",
		"cloud-metadata", "cloud-metadata.internal", "openstack-metadata", "metadata-service",
		"metadata-service.internal", "instance-data-compute", "metadata-compute", "compute-metadata.internal",
		"metadata.ec2.internal", "metadata.aws.internal", "metadata.gcp.internal", "metadata.openstack.internal",
		"metadata.alibaba.internal", "metadata.oracle.internal", "metadata.oci.internal",
		"metadata.compute.internal", "imds.local", "imds.internal", "imds.corp", "imds.lan",
		"metadata2.google.internal",
		// Audit32 L2: next service/device suffixes, router/NAS/No-IP-legacy DDNS + tunnel suffixes, metadata.google/metadata.<cloud>.com + metadata.openstack.org (CMS/brand final labels appwrite/pocketbase/directus/strapi/keystone/sanity/contentful/wordpress/drupal/joomla/magento/shopify/woocommerce/prestashop/opencart and SDK LAN .localdomain/home.arpa/.example/private IPs stay deliberate legal).
		"ddnss.de", "hopto.org", "zapto.org", "sytes.net", "myftp.org", "myvnc.com", "dlinkddns.com",
		"tplinkdns.com", "asuscomm.com", "mynetgear.com", "synology.me", "quickconnect.to",
		"myqnapcloud.com", "qnapcloud.com", "wd2go.com", "mycloud.com", "ngrok.dev", "netbird.cloud",
		"zerotier.one", "twingate.com", "tailscale.com", "tailscale.net", "headscale.net",
		"metadata.google", "metadata.aliyun.com", "metadata.alibabacloud.com", "metadata.tencent.com",
		"metadata.baidu.com", "metadata.huawei.com", "metadata.digitalocean.com", "metadata.linode.com",
		"metadata.vultr.com", "metadata.hetzner.com", "metadata.ovh.com", "metadata.scaleway.com",
		"metadata.upcloud.com", "metadata.oraclecloud.com", "metadata.ibm.com", "metadata.sap.com",
		"metadata.vmware.com", "metadata.nutanix.com", "metadata.openstack.org", "ec2-metadata",
		"ecs-metadata", "task-metadata", "container-metadata", "metadata.ecs.internal",
		"metadata.aks.internal", "metadata.gke.internal", "metadata.eks.internal", "imds.azure.internal",
		// Audit33 L2: next service/device suffixes, FreeDNS/No-IP-legacy/Dynu DDNS + tunnel suffixes (plex.direct incl. embedded-IP forms), metadata.<cloud>.com + metadata.aws/ec2/oci (CMS/brand final labels ghost/hugo/jekyll/gatsby/nextjs/nuxt/svelte/astro/eleventy/hexo/pelican/mkdocs/docusaurus/gitbook/mediawiki/dokuwiki/bookstack/outline/wikijs/xwiki/redmine/mantis/bugzilla/xiaomi/daikin/mitsubishi/panasonic/toshiba/sharp/hitachi/fujitsu/gree/midea/bosch/siemens/miele/electrolux/frigidaire/kenmore/haier/hisense, zoom/webex/whereby and SDK LAN .example lookalikes/private metadata IPs stay deliberate legal; example.com stays legal).
		"crabdance.com", "twilightparadox.com", "theworkpc.com", "serveftp.com", "servegame.com",
		"serveminecraft.net", "serveblog.net", "servecool.com", "servebeer.com", "dynns.com",
		"dynns.org", "dynns.net", "tunnelto.dev", "dataplicity.com", "remote.it", "balena-cloud.com",
		"openziti.io", "netfoundry.io", "plex.direct", "ddns.org", "ddns.info", "ddns.biz", "ddns.us",
		"ddns.eu", "ddns.de", "metadata.oci.oraclecloud.com", "metadata.oracle.com",
		"metadata.ibmcloud.com", "metadata.bluemix.net", "metadata.softlayer.com",
		"metadata.rackspace.com", "metadata.rackspacecloud.com", "metadata.akamai.com",
		"metadata.ovhcloud.com", "metadata.exoscale.com", "metadata.exoscale.ch",
		"metadata.cloudscale.ch", "metadata.infomaniak.com", "metadata.hostinger.com",
		"metadata.namecheap.com", "metadata.godaddy.com", "metadata.aws", "metadata.ec2", "metadata.oci",
		// Audit34 L2: next service/device suffixes, DDNS/tunnel names, metadata.<cloud>.com + metadata.<svc>.{cloud,server,host,ad,dc,site}, localho.st embedded-IP (CMS/productivity + appliance final labels wordpress..smartsheet/whirlpool..youview, deliberate-legal public hosting run.app/vercel.app-class and SDK LAN names stay legal; example.com stays legal).
		"instance-data.cloud", "instance-data.server", "instance-data.host", "instance-data.ad",
		"instance-data.dc", "instance-data.site", "imds.cloud", "imds.server", "imds.host", "imds.ad",
		"imds.dc", "imds.site", "compute-metadata.cloud", "compute-metadata.server",
		"compute-metadata.host", "compute-metadata.ad", "compute-metadata.dc", "compute-metadata.site",
		"instance-metadata.cloud", "instance-metadata.server", "instance-metadata.host",
		"instance-metadata.ad", "instance-metadata.dc", "instance-metadata.site", "cloud-metadata.cloud",
		"cloud-metadata.server", "cloud-metadata.host", "cloud-metadata.ad", "cloud-metadata.dc",
		"cloud-metadata.site", "metadata-service.cloud", "metadata-service.server",
		"metadata-service.host", "metadata-service.ad", "metadata-service.dc", "metadata-service.site",
		"dyndns-free.com", "dyndns-mail.com", "noip.me", "dedyn.io", "dynamic-dns.net", "ddns.mobi",
		"ddns.name", "ddns.cc", "ddns.tv", "ddns.ws", "dynu.biz", "dynu.info", "dynu.us", "dynu.eu",
		"dynu.de", "dynu.ca", "dynu.me", "dynu.tv", "dynu.ws", "dynu.mobi", "dynu.name", "dynu.cc",
		"devtunnels.ms", "tunnels.dev", "openvpn.net", "openvpn.cloud", "twingate.io", "zscaler.net",
		"zscaler.com", "netskope.com", "cloudflare-gateway.com", "warp.plus", "lndo.site", "ddev.site",
		"localho.st", "metadata.contabo.com", "metadata.ionos.com", "metadata.civo.com",
		"metadata.kamatera.com", "metadata.hostwinds.com", "metadata.greencloud.com",
		"metadata.racknerd.com", "metadata.buyvm.com", "metadata.virmach.com", "metadata.netcup.com",
		"metadata.hosthatch.com", "metadata.servarica.com", "metadata.crunchbits.com",
		"metadata.terrahost.com", "metadata.clouvider.com", "metadata.alexhost.com",
		"metadata.flokinet.com", "metadata.orangewebsite.com", "metadata.gcp.cloud",
		"metadata.gcp.server", "metadata.gcp.host", "metadata.gcp.ad", "metadata.gcp.dc",
		"metadata.gcp.site", "metadata.google.cloud", "metadata.google.server", "metadata.google.host",
		"metadata.google.ad", "metadata.google.dc", "metadata.google.site", "metadata.aws.cloud",
		"metadata.aws.server", "metadata.aws.host", "metadata.aws.ad", "metadata.aws.dc",
		"metadata.aws.site", "metadata.ec2.cloud", "metadata.ec2.server", "metadata.ec2.host",
		"metadata.ec2.ad", "metadata.ec2.dc", "metadata.ec2.site", "metadata.azure.cloud",
		"metadata.azure.server", "metadata.azure.host", "metadata.azure.ad", "metadata.azure.dc",
		"metadata.azure.site", "metadata.oci.cloud", "metadata.oci.server", "metadata.oci.host",
		"metadata.oci.ad", "metadata.oci.dc", "metadata.oci.site", "metadata.oracle.cloud",
		"metadata.oracle.server", "metadata.oracle.host", "metadata.oracle.ad", "metadata.oracle.dc",
		"metadata.oracle.site", "metadata.ibm.cloud", "metadata.ibm.server", "metadata.ibm.host",
		"metadata.ibm.ad", "metadata.ibm.dc", "metadata.ibm.site", "metadata.alibaba.cloud",
		"metadata.alibaba.server", "metadata.alibaba.host", "metadata.alibaba.ad", "metadata.alibaba.dc",
		"metadata.alibaba.site", "metadata.aliyun.cloud", "metadata.aliyun.server",
		"metadata.aliyun.host", "metadata.aliyun.ad", "metadata.aliyun.dc", "metadata.aliyun.site",
		"metadata.tencent.cloud", "metadata.tencent.server", "metadata.tencent.host",
		"metadata.tencent.ad", "metadata.tencent.dc", "metadata.tencent.site", "metadata.baidu.cloud",
		"metadata.baidu.server", "metadata.baidu.host", "metadata.baidu.ad", "metadata.baidu.dc",
		"metadata.baidu.site", "metadata.volcengine.cloud", "metadata.volcengine.server",
		"metadata.volcengine.host", "metadata.volcengine.ad", "metadata.volcengine.dc",
		"metadata.volcengine.site", "metadata.huawei.cloud", "metadata.huawei.server",
		"metadata.huawei.host", "metadata.huawei.ad", "metadata.huawei.dc", "metadata.huawei.site",
		"metadata.openstack.cloud", "metadata.openstack.server", "metadata.openstack.host",
		"metadata.openstack.ad", "metadata.openstack.dc", "metadata.openstack.site",
		"metadata.kubernetes.cloud", "metadata.kubernetes.server", "metadata.kubernetes.host",
		"metadata.kubernetes.ad", "metadata.kubernetes.dc", "metadata.kubernetes.site",
		"metadata.k8s.cloud", "metadata.k8s.server", "metadata.k8s.host", "metadata.k8s.ad",
		"metadata.k8s.dc", "metadata.k8s.site", "metadata.docker.cloud", "metadata.docker.server",
		"metadata.docker.host", "metadata.docker.ad", "metadata.docker.dc", "metadata.docker.site",
		"metadata.consul.cloud", "metadata.consul.server", "metadata.consul.host", "metadata.consul.ad",
		"metadata.consul.dc", "metadata.consul.site", "metadata.vault.cloud", "metadata.vault.server",
		"metadata.vault.host", "metadata.vault.ad", "metadata.vault.dc", "metadata.vault.site",
		"metadata.nomad.cloud", "metadata.nomad.server", "metadata.nomad.host", "metadata.nomad.ad",
		"metadata.nomad.dc", "metadata.nomad.site", "metadata.etcd.cloud", "metadata.etcd.server",
		"metadata.etcd.host", "metadata.etcd.ad", "metadata.etcd.dc", "metadata.etcd.site",
		"metadata.zookeeper.cloud", "metadata.zookeeper.server", "metadata.zookeeper.host",
		"metadata.zookeeper.ad", "metadata.zookeeper.dc", "metadata.zookeeper.site",
		"metadata.kafka.cloud", "metadata.kafka.server", "metadata.kafka.host", "metadata.kafka.ad",
		"metadata.kafka.dc", "metadata.kafka.site", "metadata.redis.cloud", "metadata.redis.server",
		"metadata.redis.host", "metadata.redis.ad", "metadata.redis.dc", "metadata.redis.site",
		"metadata.mysql.cloud", "metadata.mysql.server", "metadata.mysql.host", "metadata.mysql.ad",
		"metadata.mysql.dc", "metadata.mysql.site", "metadata.postgres.cloud",
		"metadata.postgres.server", "metadata.postgres.host", "metadata.postgres.ad",
		"metadata.postgres.dc", "metadata.postgres.site", "metadata.mongodb.cloud",
		"metadata.mongodb.server", "metadata.mongodb.host", "metadata.mongodb.ad", "metadata.mongodb.dc",
		"metadata.mongodb.site", "metadata.elasticsearch.cloud", "metadata.elasticsearch.server",
		"metadata.elasticsearch.host", "metadata.elasticsearch.ad", "metadata.elasticsearch.dc",
		// Audit35 L2 resolver/DDNS/metadata.
		"metadata.alibaba.com", "metadata.volcengine.com", "metadata.openstack.com", "metadata.kubernetes.com",
		"metadata.docker.com", "metadata.consul.com", "metadata.vault.com", "metadata.nomad.com",
		"metadata.etcd.com", "metadata.zookeeper.com", "metadata.kafka.com", "metadata.redis.com",
		"metadata.mysql.com", "metadata.postgres.com", "metadata.mongodb.com", "metadata.elasticsearch.com",
		"metadata.gcp.com", "metadata.aws.com", "metadata.ec2.com", "metadata.oci.com",
		"metadata.k8s.com",
		"freemyip.com", "dynv6.com", "ipv64.de", "tunnelbroker.net",
		"sixxs.net", "gogo6.com", "freenet6.net", "teredo.net",
		"miredo.net", "isatap.net", "inlets.dev", "tailscale.io",
		"netbird.com", "headscale.io", "wireguard.com", "openvpn.com",
		"pritunl.com", "outline.com", "shadowsocks.com", "v2ray.com",
		"xray.com", "trojan.com", "hysteria.com", "tuic.com",
		"clash.com", "zerotier-one.com", "duckdns.com", "noip.org",
		"noip.net", "noip.biz", "noip.info", "noip.us",
		"noip.eu", "noip.de", "noip.ca", "dyndns.net",
		"dyndns.eu", "dyndns.de", "dyndns.ca", "dyndns.me",
		"ddns.com", "ddns.ca", "dynu.io", "dynu.co",
		"changeip.info", "changeip.biz", "freeddns.com", "freeddns.net",
		"freeddns.info", "dedyn.com", "dedyn.net", "dedyn.org",
		"dynamic-dns.com", "dynamic-dns.org", "dynamic-dns.info", "ngrok.com",
		"ngrok.net", "devtunnels.com", "devtunnels.io", "devtunnels.net",
		"tunnels.com", "tunnels.io", "tunnels.net", "localtunnel.com",
		"localtunnel.io", "serveo.com", "serveo.io", "pagekite.com",
		"pagekite.io", "expose.com", "expose.io", "bore.com",
		"bore.io", "inlets.com", "inlets.io", "frp.com",
		"nps.com", "metadata.digitalocean.cloud", "metadata.digitalocean.server", "metadata.linode.cloud",
		"metadata.linode.server", "metadata.akamai.cloud", "metadata.akamai.server", "metadata.vultr.cloud",
		"metadata.vultr.server", "metadata.hetzner.cloud", "metadata.hetzner.server", "metadata.ovh.cloud",
		"metadata.ovh.server", "metadata.scaleway.cloud", "metadata.scaleway.server", "metadata.upcloud.cloud",
		"metadata.upcloud.server", "metadata.contabo.cloud", "metadata.contabo.server", "metadata.ionos.cloud",
		"metadata.ionos.server", "metadata.civo.cloud", "metadata.civo.server", "metadata.kamatera.cloud",
		"metadata.kamatera.server", "metadata.hostwinds.cloud", "metadata.hostwinds.server", "metadata.greencloud.cloud",
		"metadata.greencloud.server", "metadata.racknerd.cloud", "metadata.racknerd.server", "metadata.buyvm.cloud",
		"metadata.buyvm.server", "metadata.virmach.cloud", "metadata.virmach.server", "metadata.netcup.cloud",
		"metadata.netcup.server", "metadata.hosthatch.cloud", "metadata.hosthatch.server", "metadata.servarica.cloud",
		"metadata.servarica.server", "metadata.crunchbits.cloud", "metadata.crunchbits.server", "metadata.terrahost.cloud",
		"metadata.terrahost.server", "metadata.clouvider.cloud", "metadata.clouvider.server", "metadata.alexhost.cloud",
		"metadata.alexhost.server", "metadata.flokinet.cloud", "metadata.flokinet.server", "metadata.orangewebsite.cloud",
		"metadata.orangewebsite.server", "metadata.gcp.intranet", "metadata.gcp.network", "metadata.gcp.domain",
		"metadata.gcp.zone", "metadata.gcp.region", "metadata.gcp.az", "metadata.gcp.vpc",
		"metadata.gcp.vnet", "metadata.gcp.subnet", "metadata.gcp.cluster", "metadata.gcp.node",
		"metadata.gcp.instance", "metadata.gcp.vm", "metadata.gcp.hypervisor", "metadata.google.intranet",
		"metadata.google.network", "metadata.google.domain", "metadata.google.zone", "metadata.google.region",
		"metadata.google.az", "metadata.google.vpc", "metadata.google.vnet", "metadata.google.subnet",
		"metadata.google.cluster", "metadata.google.node", "metadata.google.instance", "metadata.google.vm",
		"metadata.google.hypervisor", "metadata.aws.intranet", "metadata.aws.network", "metadata.aws.domain",
		"metadata.aws.zone", "metadata.aws.region", "metadata.aws.az", "metadata.aws.vpc",
		"metadata.aws.vnet", "metadata.aws.subnet", "metadata.aws.cluster", "metadata.aws.node",
		"metadata.aws.instance", "metadata.aws.vm", "metadata.aws.hypervisor", "metadata.ec2.intranet",
		"metadata.ec2.network", "metadata.ec2.domain", "metadata.ec2.zone", "metadata.ec2.region",
		"metadata.ec2.az", "metadata.ec2.vpc", "metadata.ec2.vnet", "metadata.ec2.subnet",
		"metadata.ec2.cluster", "metadata.ec2.node", "metadata.ec2.instance", "metadata.ec2.vm",
		"metadata.ec2.hypervisor", "metadata.azure.intranet", "metadata.azure.network", "metadata.azure.domain",
		"metadata.azure.zone", "metadata.azure.region", "metadata.azure.az", "metadata.azure.vpc",
		"metadata.azure.vnet", "metadata.azure.subnet", "metadata.azure.cluster", "metadata.azure.node",
		"metadata.azure.instance", "metadata.azure.vm", "metadata.azure.hypervisor", "metadata.oci.intranet",
		"metadata.oci.network", "metadata.oci.domain", "metadata.oci.zone", "metadata.oci.region",
		"metadata.oci.az", "metadata.oci.vpc", "metadata.oci.vnet", "metadata.oci.subnet",
		"metadata.oci.cluster", "metadata.oci.node", "metadata.oci.instance", "metadata.oci.vm",
		"metadata.oci.hypervisor", "metadata.oracle.intranet", "metadata.oracle.network", "metadata.oracle.domain",
		"metadata.oracle.zone", "metadata.oracle.region", "metadata.oracle.az", "metadata.oracle.vpc",
		"metadata.oracle.vnet", "metadata.oracle.subnet", "metadata.oracle.cluster", "metadata.oracle.node",
		"metadata.oracle.instance", "metadata.oracle.vm", "metadata.oracle.hypervisor", "metadata.ibm.intranet",
		"metadata.ibm.network", "metadata.ibm.domain", "metadata.ibm.zone", "metadata.ibm.region",
		"metadata.ibm.az", "metadata.ibm.vpc", "metadata.ibm.vnet", "metadata.ibm.subnet",
		"metadata.ibm.cluster", "metadata.ibm.node", "metadata.ibm.instance", "metadata.ibm.vm",
		"metadata.ibm.hypervisor", "metadata.alibaba.intranet", "metadata.alibaba.network", "metadata.alibaba.domain",
		"metadata.alibaba.zone", "metadata.alibaba.region", "metadata.alibaba.az", "metadata.alibaba.vpc",
		"metadata.alibaba.vnet", "metadata.alibaba.subnet", "metadata.alibaba.cluster", "metadata.alibaba.node",
		"metadata.alibaba.instance", "metadata.alibaba.vm", "metadata.alibaba.hypervisor", "metadata.aliyun.intranet",
		"metadata.aliyun.network", "metadata.aliyun.domain", "metadata.aliyun.zone", "metadata.aliyun.region",
		"metadata.aliyun.az", "metadata.aliyun.vpc", "metadata.aliyun.vnet", "metadata.aliyun.subnet",
		"metadata.aliyun.cluster", "metadata.aliyun.node", "metadata.aliyun.instance", "metadata.aliyun.vm",
		"metadata.aliyun.hypervisor", "metadata.tencent.intranet", "metadata.tencent.network", "metadata.tencent.domain",
		"metadata.tencent.zone", "metadata.tencent.region", "metadata.tencent.az", "metadata.tencent.vpc",
		"metadata.tencent.vnet", "metadata.tencent.subnet", "metadata.tencent.cluster", "metadata.tencent.node",
		"metadata.tencent.instance", "metadata.tencent.vm", "metadata.tencent.hypervisor", "metadata.baidu.intranet",
		"metadata.baidu.network", "metadata.baidu.domain", "metadata.baidu.zone", "metadata.baidu.region",
		"metadata.baidu.az", "metadata.baidu.vpc", "metadata.baidu.vnet", "metadata.baidu.subnet",
		"metadata.baidu.cluster", "metadata.baidu.node", "metadata.baidu.instance", "metadata.baidu.vm",
		"metadata.baidu.hypervisor", "metadata.volcengine.intranet", "metadata.volcengine.network", "metadata.volcengine.domain",
		"metadata.volcengine.zone", "metadata.volcengine.region", "metadata.volcengine.az", "metadata.volcengine.vpc",
		"metadata.volcengine.vnet", "metadata.volcengine.subnet", "metadata.volcengine.cluster", "metadata.volcengine.node",
		"metadata.volcengine.instance", "metadata.volcengine.vm", "metadata.volcengine.hypervisor", "metadata.huawei.intranet",
		"metadata.huawei.network", "metadata.huawei.domain", "metadata.huawei.zone", "metadata.huawei.region",
		"metadata.huawei.az", "metadata.huawei.vpc", "metadata.huawei.vnet", "metadata.huawei.subnet",
		"metadata.huawei.cluster", "metadata.huawei.node", "metadata.huawei.instance", "metadata.huawei.vm",
		"metadata.huawei.hypervisor", "metadata.openstack.intranet", "metadata.openstack.network", "metadata.openstack.domain",
		"metadata.openstack.zone", "metadata.openstack.region", "metadata.openstack.az", "metadata.openstack.vpc",
		"metadata.openstack.vnet", "metadata.openstack.subnet", "metadata.openstack.cluster", "metadata.openstack.node",
		"metadata.openstack.instance", "metadata.openstack.vm", "metadata.openstack.hypervisor", "metadata.kubernetes.intranet",
		"metadata.kubernetes.network", "metadata.kubernetes.domain", "metadata.kubernetes.zone", "metadata.kubernetes.region",
		"metadata.kubernetes.az", "metadata.kubernetes.vpc", "metadata.kubernetes.vnet", "metadata.kubernetes.subnet",
		"metadata.kubernetes.cluster", "metadata.kubernetes.node", "metadata.kubernetes.instance", "metadata.kubernetes.vm",
		"metadata.kubernetes.hypervisor", "metadata.k8s.intranet", "metadata.k8s.network", "metadata.k8s.domain",
		"metadata.k8s.zone", "metadata.k8s.region", "metadata.k8s.az", "metadata.k8s.vpc",
		"metadata.k8s.vnet", "metadata.k8s.subnet", "metadata.k8s.cluster", "metadata.k8s.node",
		"metadata.k8s.instance", "metadata.k8s.vm", "metadata.k8s.hypervisor", "metadata.docker.intranet",
		"metadata.docker.network", "metadata.docker.domain", "metadata.docker.zone", "metadata.docker.region",
		"metadata.docker.az", "metadata.docker.vpc", "metadata.docker.vnet", "metadata.docker.subnet",
		"metadata.docker.cluster", "metadata.docker.node", "metadata.docker.instance", "metadata.docker.vm",
		"metadata.docker.hypervisor", "metadata.consul.intranet", "metadata.consul.network", "metadata.consul.domain",
		"metadata.consul.zone", "metadata.consul.region", "metadata.consul.az", "metadata.consul.vpc",
		"metadata.consul.vnet", "metadata.consul.subnet", "metadata.consul.cluster", "metadata.consul.node",
		"metadata.consul.instance", "metadata.consul.vm", "metadata.consul.hypervisor", "metadata.vault.intranet",
		"metadata.vault.network", "metadata.vault.domain", "metadata.vault.zone", "metadata.vault.region",
		"metadata.vault.az", "metadata.vault.vpc", "metadata.vault.vnet", "metadata.vault.subnet",
		"metadata.vault.cluster", "metadata.vault.node", "metadata.vault.instance", "metadata.vault.vm",
		"metadata.vault.hypervisor", "metadata.nomad.intranet", "metadata.nomad.network", "metadata.nomad.domain",
		"metadata.nomad.zone", "metadata.nomad.region", "metadata.nomad.az", "metadata.nomad.vpc",
		"metadata.nomad.vnet", "metadata.nomad.subnet", "metadata.nomad.cluster", "metadata.nomad.node",
		"metadata.nomad.instance", "metadata.nomad.vm", "metadata.nomad.hypervisor", "metadata.etcd.intranet",
		"metadata.etcd.network", "metadata.etcd.domain", "metadata.etcd.zone", "metadata.etcd.region",
		"metadata.etcd.az", "metadata.etcd.vpc", "metadata.etcd.vnet", "metadata.etcd.subnet",
		"metadata.etcd.cluster", "metadata.etcd.node", "metadata.etcd.instance", "metadata.etcd.vm",
		"metadata.etcd.hypervisor", "metadata.zookeeper.intranet", "metadata.zookeeper.network", "metadata.zookeeper.domain",
		"metadata.zookeeper.zone", "metadata.zookeeper.region", "metadata.zookeeper.az", "metadata.zookeeper.vpc",
		"metadata.zookeeper.vnet", "metadata.zookeeper.subnet", "metadata.zookeeper.cluster", "metadata.zookeeper.node",
		"metadata.zookeeper.instance", "metadata.zookeeper.vm", "metadata.zookeeper.hypervisor", "metadata.kafka.intranet",
		"metadata.kafka.network", "metadata.kafka.domain", "metadata.kafka.zone", "metadata.kafka.region",
		"metadata.kafka.az", "metadata.kafka.vpc", "metadata.kafka.vnet", "metadata.kafka.subnet",
		"metadata.kafka.cluster", "metadata.kafka.node", "metadata.kafka.instance", "metadata.kafka.vm",
		"metadata.kafka.hypervisor", "metadata.redis.intranet", "metadata.redis.network", "metadata.redis.domain",
		"metadata.redis.zone", "metadata.redis.region", "metadata.redis.az", "metadata.redis.vpc",
		"metadata.redis.vnet", "metadata.redis.subnet", "metadata.redis.cluster", "metadata.redis.node",
		"metadata.redis.instance", "metadata.redis.vm", "metadata.redis.hypervisor", "metadata.mysql.intranet",
		"metadata.mysql.network", "metadata.mysql.domain", "metadata.mysql.zone", "metadata.mysql.region",
		"metadata.mysql.az", "metadata.mysql.vpc", "metadata.mysql.vnet", "metadata.mysql.subnet",
		"metadata.mysql.cluster", "metadata.mysql.node", "metadata.mysql.instance", "metadata.mysql.vm",
		"metadata.mysql.hypervisor", "metadata.postgres.intranet", "metadata.postgres.network", "metadata.postgres.domain",
		"metadata.postgres.zone", "metadata.postgres.region", "metadata.postgres.az", "metadata.postgres.vpc",
		"metadata.postgres.vnet", "metadata.postgres.subnet", "metadata.postgres.cluster", "metadata.postgres.node",
		"metadata.postgres.instance", "metadata.postgres.vm", "metadata.postgres.hypervisor", "metadata.mongodb.intranet",
		"metadata.mongodb.network", "metadata.mongodb.domain", "metadata.mongodb.zone", "metadata.mongodb.region",
		"metadata.mongodb.az", "metadata.mongodb.vpc", "metadata.mongodb.vnet", "metadata.mongodb.subnet",
		"metadata.mongodb.cluster", "metadata.mongodb.node", "metadata.mongodb.instance", "metadata.mongodb.vm",
		"metadata.mongodb.hypervisor", "metadata.elasticsearch.intranet", "metadata.elasticsearch.network", "metadata.elasticsearch.domain",
		"metadata.elasticsearch.zone", "metadata.elasticsearch.region", "metadata.elasticsearch.az", "metadata.elasticsearch.vpc",
		"metadata.elasticsearch.vnet", "metadata.elasticsearch.subnet", "metadata.elasticsearch.cluster", "metadata.elasticsearch.node",
		"metadata.elasticsearch.instance", "metadata.elasticsearch.vm", "metadata.elasticsearch.hypervisor", "instance-data.intranet",
		"instance-data.network", "instance-data.domain", "instance-data.zone", "instance-data.region",
		"instance-data.az", "instance-data.vpc", "instance-data.vnet", "instance-data.subnet",
		"instance-data.cluster", "instance-data.node", "instance-data.instance", "instance-data.vm",
		"instance-data.hypervisor", "imds.intranet", "imds.network", "imds.domain",
		"imds.zone", "imds.region", "imds.az", "imds.vpc",
		"imds.vnet", "imds.subnet", "imds.cluster", "imds.node",
		"imds.instance", "imds.vm", "imds.hypervisor", "compute-metadata.intranet",
		"compute-metadata.network", "compute-metadata.domain", "compute-metadata.zone", "compute-metadata.region",
		"compute-metadata.az", "compute-metadata.vpc", "compute-metadata.vnet", "compute-metadata.subnet",
		"compute-metadata.cluster", "compute-metadata.node", "compute-metadata.instance", "compute-metadata.vm",
		"compute-metadata.hypervisor", "instance-metadata.intranet", "instance-metadata.network", "instance-metadata.domain",
		"instance-metadata.zone", "instance-metadata.region", "instance-metadata.az", "instance-metadata.vpc",
		"instance-metadata.vnet", "instance-metadata.subnet", "instance-metadata.cluster", "instance-metadata.node",
		"instance-metadata.instance", "instance-metadata.vm", "instance-metadata.hypervisor", "cloud-metadata.intranet",
		"cloud-metadata.network", "cloud-metadata.domain", "cloud-metadata.zone", "cloud-metadata.region",
		"cloud-metadata.az", "cloud-metadata.vpc", "cloud-metadata.vnet", "cloud-metadata.subnet",
		"cloud-metadata.cluster", "cloud-metadata.node", "cloud-metadata.instance", "cloud-metadata.vm",
		"cloud-metadata.hypervisor", "metadata-service.intranet", "metadata-service.network", "metadata-service.domain",
		"metadata-service.zone", "metadata-service.region", "metadata-service.az", "metadata-service.vpc",
		"metadata-service.vnet", "metadata-service.subnet", "metadata-service.cluster", "metadata-service.node",
		"metadata-service.instance", "metadata-service.vm", "metadata-service.hypervisor",
		"metadata.elasticsearch.site",
		// Audit36 L2 resolver/DDNS/metadata + fritz.box.
		"no-ip.us", "no-ip.eu", "no-ip.de", "no-ip.ca", "no-ip.me", "no-ip.tv", "feste-ip.net",
		"spdns.de", "goip.de", "selfhost.de", "twodns.de", "ddns-home.de", "myfritz.net",
		"banyan.com", "perimeter81.com", "catonetworks.com", "aryaka.com", "cradlepoint.com",
		"peplink.com", "teltonika.com", "digi.com", "lantronix.com", "moxa.com", "advantech.com",
		"siemens.com", "rockwell.com", "schneider.com", "abb.com", "duckdns.net", "localtunnel.net",
		"pagekite.net", "inlets.net", "frp.io", "nps.io", "devtunnels.dev", "lhr.life",
		"netmaker.io", "nebula.io", "defined.net", "firezone.dev", "wireguard.io", "openvpn.io",
		"pritunl.io", "outline.io", "shadowsocks.io", "v2ray.io", "fritz.box",
		"metadata.hostinger.com", "metadata.hostinger.cloud", "metadata.hostinger.server",
		"metadata.bluehost.com", "metadata.bluehost.cloud", "metadata.bluehost.server",
		"metadata.godaddy.com", "metadata.godaddy.cloud", "metadata.godaddy.server",
		"metadata.namecheap.com", "metadata.namecheap.cloud", "metadata.namecheap.server",
		"metadata.dreamhost.com", "metadata.dreamhost.cloud", "metadata.dreamhost.server",
		"metadata.siteground.com", "metadata.siteground.cloud", "metadata.siteground.server",
		"metadata.a2hosting.com", "metadata.a2hosting.cloud", "metadata.a2hosting.server",
		"metadata.inmotion.com", "metadata.inmotion.cloud", "metadata.inmotion.server",
		"metadata.greengeeks.com", "metadata.greengeeks.cloud", "metadata.greengeeks.server",
		"metadata.hostgator.com", "metadata.hostgator.cloud", "metadata.hostgator.server",
		"metadata.liquidweb.com", "metadata.liquidweb.cloud", "metadata.liquidweb.server",
		"metadata.wpengine.com", "metadata.wpengine.cloud", "metadata.wpengine.server",
		"metadata.kinsta.com", "metadata.kinsta.cloud", "metadata.kinsta.server",
		"metadata.pantheon.com", "metadata.pantheon.cloud", "metadata.pantheon.server",
		"metadata.platformsh.com", "metadata.platformsh.cloud", "metadata.platformsh.server",
		"metadata.acquia.com", "metadata.acquia.cloud", "metadata.acquia.server",
		"metadata.heroku.com", "metadata.heroku.cloud", "metadata.heroku.server",
		"metadata.render.com", "metadata.render.cloud", "metadata.render.server",
		"metadata.railway.com", "metadata.railway.cloud", "metadata.railway.server",
		"metadata.flyio.com", "metadata.flyio.cloud", "metadata.flyio.server", "metadata.deno.com",
		"metadata.deno.cloud", "metadata.deno.server", "metadata.netlify.com",
		"metadata.netlify.cloud", "metadata.netlify.server", "metadata.vercel.com",
		"metadata.vercel.cloud", "metadata.vercel.server", "metadata.surge.com",
		"metadata.surge.cloud", "metadata.surge.server", "metadata.firebase.com",
		"metadata.firebase.cloud", "metadata.firebase.server", "metadata.supabase.com",
		"metadata.supabase.cloud", "metadata.supabase.server", "metadata.planetscale.com",
		"metadata.planetscale.cloud", "metadata.planetscale.server", "metadata.neon.com",
		"metadata.neon.cloud", "metadata.neon.server", "metadata.turso.com", "metadata.turso.cloud",
		"metadata.turso.server", "metadata.upstash.com", "metadata.upstash.cloud",
		"metadata.upstash.server", "metadata.cockroach.com", "metadata.cockroach.cloud",
		"metadata.cockroach.server", "metadata.yugabyte.com", "metadata.yugabyte.cloud",
		"metadata.yugabyte.server", "metadata.tidb.com", "metadata.tidb.cloud",
		"metadata.tidb.server", "metadata.singlestore.com", "metadata.singlestore.cloud",
		"metadata.singlestore.server", "metadata.snowflake.com", "metadata.snowflake.cloud",
		"metadata.snowflake.server", "metadata.databricks.com", "metadata.databricks.cloud",
		"metadata.databricks.server", "metadata.confluent.com", "metadata.confluent.cloud",
		"metadata.confluent.server", "metadata.aiven.com", "metadata.aiven.cloud",
		"metadata.aiven.server", "metadata.instaclustr.com", "metadata.instaclustr.cloud",
		"metadata.instaclustr.server", "metadata.atlas.com", "metadata.atlas.cloud",
		"metadata.atlas.server", "metadata.cosmos.com", "metadata.cosmos.cloud",
		"metadata.cosmos.server", "metadata.dynamodb.com", "metadata.dynamodb.cloud",
		"metadata.dynamodb.server", "metadata.firestore.com", "metadata.firestore.cloud",
		"metadata.firestore.server", "metadata.spanner.com", "metadata.spanner.cloud",
		"metadata.spanner.server", "metadata.bigtable.com", "metadata.bigtable.cloud",
		"metadata.bigtable.server", "metadata.aurora.com", "metadata.aurora.cloud",
		"metadata.aurora.server", "metadata.rds.com", "metadata.rds.cloud", "metadata.rds.server",
		"metadata.elasticache.com", "metadata.elasticache.cloud", "metadata.elasticache.server",
		"metadata.memorystore.com", "metadata.memorystore.cloud", "metadata.memorystore.server",
		"metadata.valkey.com", "metadata.valkey.cloud", "metadata.valkey.server",
		"metadata.dragonfly.com", "metadata.dragonfly.cloud", "metadata.dragonfly.server",
		"metadata.keydb.com", "metadata.keydb.cloud", "metadata.keydb.server", "metadata.garnet.com",
		"metadata.garnet.cloud", "metadata.garnet.server", "metadata.memcached.com",
		"metadata.memcached.cloud", "metadata.memcached.server", "metadata.hazelcast.com",
		"metadata.hazelcast.cloud", "metadata.hazelcast.server", "metadata.ignite.com",
		"metadata.ignite.cloud", "metadata.ignite.server", "metadata.gridgain.com",
		"metadata.gridgain.cloud", "metadata.gridgain.server", "metadata.coherence.com",
		"metadata.coherence.cloud", "metadata.coherence.server", "metadata.infinispan.com",
		"metadata.infinispan.cloud", "metadata.infinispan.server",
		} {
		if dns == name || strings.HasSuffix(dns, "."+name) {
			return true
		}
	}
	for _, suffix := range []string{".sslip.io", ".nip.io", ".xip.io"} {
		if !strings.HasSuffix(dns, suffix) {
			continue
		}
		// Audit30 L2: suffix-label spellings
		// (127.0.0.1.app.sslip.io, 127-0-0-1-app.sslip.io).
		tokens := strings.FieldsFunc(
			dns[:len(dns)-len(suffix)],
			func(r rune) bool { return r == '.' || r == '-' })
		numeric := func(part string) bool {
			if part == "" {
				return false
			}
			if strings.HasPrefix(part, "0x") {
				if len(part) == 2 {
					return false
				}
				for _, r := range part[2:] {
					if !(r >= '0' && r <= '9' ||
						r >= 'a' && r <= 'f') {
						return false
					}
				}
				return true
			}
			for _, r := range part {
				if r < '0' || r > '9' {
					return false
				}
			}
			return true
		}
		var runs [][]string
		var current []string
		for _, token := range tokens {
			if numeric(token) {
				current = append(current, token)
			} else if len(current) > 0 {
				runs = append(runs, current)
				current = nil
			}
		}
		if len(current) > 0 {
			runs = append(runs, current)
		}
		var run []string
		for i := len(runs) - 1; i >= 0; i-- {
			candidate := runs[i]
			if (i == len(runs)-1 && len(tokens) > 0 &&
				numeric(tokens[len(tokens)-1])) ||
				len(candidate) >= 2 ||
				strings.HasPrefix(candidate[0], "0x") ||
				len(candidate[0]) >= 7 {
				run = candidate
				break
			}
		}
		if len(run) == 0 {
			// Audit32 L2: bare wildcard-DNS, no numeric token.
			return len(runs) == 0
		}
		if len(run) > 4 {
			run = run[len(run)-4:]
		}
		values := make([]uint64, len(run))
		for i, part := range run {
			var v uint64
			var err error
			if strings.HasPrefix(part, "0x") {
				v, err = strconv.ParseUint(part[2:], 16, 64)
			} else if len(part) > 1 && part[0] == '0' &&
				!strings.ContainsAny(part, "89") {
				v, err = strconv.ParseUint(part, 8, 64)
			} else {
				v, err = strconv.ParseUint(part, 10, 64)
			}
			if err != nil {
				return true
			}
			values[i] = v
		}
		limits := [][]uint64{{4294967295}, {255, 16777215},
			{255, 255, 65535}, {255, 255, 255, 255}}[len(values)-1]
		for i, v := range values {
			if v > limits[i] {
				return true
			}
		}
		var packed uint64
		switch len(values) {
		case 1:
			packed = values[0]
		case 2:
			packed = values[0]<<24 | values[1]
		case 3:
			packed = values[0]<<24 | values[1]<<16 | values[2]
		default:
			packed = values[0]<<24 | values[1]<<16 |
				values[2]<<8 | values[3]
		}
		a := packed >> 24
		b := packed >> 16 & 255
		c := packed >> 8 & 255
		return a == 0 || a == 10 || a == 127 || a >= 240 ||
			(a == 100 && b >= 64 && b <= 127) ||
			(a == 169 && b == 254) ||
			(a == 172 && b >= 16 && b <= 31) ||
			(a == 192 && (b == 168 ||
				(b == 0 && (c == 0 || c == 2)) ||
				(b == 88 && c == 99))) ||
			(a == 198 && (b == 18 || b == 19 ||
				(b == 51 && c == 100))) ||
			(a == 203 && b == 0 && c == 113)
	}
	return false
}

// validateBaseURL strictly validates and normalizes the origin.
// The raw URL is never put in an error (userinfo must not leak).
func validateBaseURL(raw string) (normalized, scheme, host string, err error) {
	bad := func() (string, string, string, error) {
		return "", "", "", validationErrorf(
			"base_url http(s)://host[:port] hona chahiye, bina " +
				"userinfo, path, query ya fragment ke")
	}
	// Audit25 platform L7: backslash refuses explicitly,
	// like JS/Python/Ruby -- parsers may reinterpret it as
	// an authority/path separator to a different host.
	if raw == "" || strings.ContainsAny(raw, "?#\\") {
		return bad()
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7F {
			return bad()
		}
	}
	// Audit22 platform M3: refuse a typed IDN/deviation host.
	// This SDK has no vetted IDNA2008 in its dependency-free
	// contract, and strings.ToLower folds e.g. the Kelvin sign
	// to plain "k" -- a different domain than configured, so
	// credentials/API key would go to its owner. Judge the raw
	// authority (parsers may normalise first); legit ASCII and
	// xn-- punycode hosts work, write the xn-- form for IDN.
	if at := strings.Index(raw, "://"); at >= 0 {
		authority := strings.SplitN(raw[at+3:], "/", 2)[0]
		if userAt := strings.LastIndex(authority, "@"); userAt >= 0 {
			authority = authority[userAt+1:]
		}
		rawHost := authority
		if strings.HasPrefix(rawHost, "[") {
			if end := strings.Index(rawHost, "]"); end >= 0 {
				rawHost = rawHost[1:end]
			}
		} else {
			rawHost = strings.SplitN(rawHost, ":", 2)[0]
		}
		for _, r := range rawHost {
			if r > 0x7F || r == '%' {
				return "", "", "", validationErrorf(
					"base_url host ka punycode (xn--) roop likho; " +
						"typed IDN/deviation spelling dusre domain " +
						"par ja sakti hai")
			}
		}
	}
	parsed, parseErr := url.Parse(raw)
	if parseErr != nil {
		return bad()
	}
	scheme = strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" ||
		parsed.Hostname() == "" || parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") {
		return bad()
	}
	if port := parsed.Port(); port != "" {
		n, convErr := strconv.Atoi(port)
		if convErr != nil || n < 1 || n > 65535 {
			return bad()
		}
	}
	host = parsed.Hostname()
	// Fuzz round 37 (Task 532): bound the DNS name (total
	// <=253, label 1..63, no leading/trailing hyphen).
	// IPv6 literals (colon) are not DNS names; skip them.
	if !strings.Contains(host, ":") {
		dns := strings.TrimSuffix(host, ".")
		if len(dns) > 253 {
			return bad()
		}
		labels := strings.Split(dns, ".")
		// Audit25 platform L7: numeric final label is not
		// a DNS TLD (example.123; JS refuses it). A valid
		// IPv4 literal stays legal.
		if net.ParseIP(dns) == nil {
			last := strings.ToLower(labels[len(labels)-1])
			numeric := last != ""
			for _, r := range last {
				if r < '0' || r > '9' {
					numeric = false
				}
			}
			// Audit26 platform L3: hex-numeric final
			// label (example.0x7f) and alternative-root
			// suffixes refuse too, like webhooks.
			hexNumeric := len(last) > 2 &&
				strings.HasPrefix(last, "0x")
			if hexNumeric {
				for _, r := range last[2:] {
					if !(r >= '0' && r <= '9' ||
						r >= 'a' && r <= 'f') {
						hexNumeric = false
					}
				}
			}
			// Audit27 platform L2: binary/octal/
			// scientific/plus final labels beside
			// hex/decimal, and next alternative roots.
			if !numeric && !hexNumeric {
				rest := last
				for _, prefix := range []string{
					"0b", "0o", "00x", "+"} {
					if strings.HasPrefix(rest, prefix) {
						rest = rest[len(prefix):]
						hexNumeric = rest != "" ||
							prefix != "+"
						for _, r := range rest {
							if !(r >= '0' && r <= '9' ||
								r >= 'a' && r <= 'f') {
								hexNumeric = false
							}
						}
					}
				}
				if strings.Contains(last, "e") {
					parts := strings.SplitN(last, "e", 2)
					digits := func(v string) bool {
						v = strings.TrimPrefix(
							strings.TrimPrefix(v, "+"), "-")
						if v == "" {
							return false
						}
						for _, r := range v {
							if r < '0' || r > '9' {
								return false
							}
						}
						return true
					}
					if digits(parts[0]) &&
						(parts[1] == "" || digits(parts[1])) {
						hexNumeric = true
					}
				}
			}
			altRoot := false
			for _, suffix := range []string{
				"gnu", "zkey", "bazar", "coin",
				"emc", "lib", "ncp", "root", "tor", "freenet", "ipfs", "p2p", "web3", "nft", "x", "dao", "blockchain", "bitcoin", "sol", "hns", "kred", "luxe", "bbs", "chan", "cyb", "epic", "fur", "geek", "gopher", "indy", "libre", "micro", "neo", "null", "o", "oss", "oz", "parody", "pirate", "ti", "uu", "ku", "te", "velo", "dns", "glue", "onion-service", "hidden-service", "i2p-service", "garlic", "meshnet", "yggdrasil", "cjdns", "hyperboria", "dn42", "chaosnet", "uucp", "bitnet",
				// Audit28 L2 next roots/services.
				"mesh", "ygg", "chaos", "earn", "pod", "node", "namespace", "cluster", "svc", "k8s", "kubernetes", "mesos", "nomad", "vault", "etcd", "zookeeper", "rabbitmq", "kafka", "redis", "postgres", "mysql", "mongo", "elasticsearch",
				// Audit29 L2 next roots/services (.ar/.box stay legal).
				"avax", "bnb", "matic", "polygon", "arb", "base", "sui", "apt", "near", "dot", "ksm", "atom",
				"osmo", "inj", "sei", "tia", "hbar", "algo", "xtz", "tezos", "flow", "icp", "kas", "ton",
				"trx", "xrp", "doge", "ltc", "bch", "zec", "xmr", "dash", "fil", "storj", "sia", "lokinet",
				"loki", "snode", "oxen", "hyphanet", "retroshare", "tribler", "ipns", "libp2p", "multiaddr",
				"peer", "dweb", "dat", "hyper", "ssb", "scuttlebutt", "nostr", "npub", "relay", "matrix",
				"mastodon", "fediverse", "activitypub", "atproto", "bsky", "bluesky", "deployment", "ingress",
				"endpoint", "configmap", "statefulset", "daemonset", "replicaset", "cronjob", "container",
				"sidecar", "istio", "envoy", "linkerd", "memcached", "nats", "pulsar", "activemq", "artemis",
				"cassandra", "scylla", "couchdb", "couchbase", "neo4j", "arangodb", "influxdb", "clickhouse",
				"duckdb", "sqlite", "mariadb", "percona", "oracle", "sqlserver", "mssql", "db2", "sybase",
				"informix", "firebird", "telekom", "vodafone", "airtel", "jio", "bsnl", "tplink", "dlink",
				"netgear", "asus", "linksys", "zyxel", "mikrotik", "ubiquiti", "unifi", "openwrt", "pfsense",
				"opnsense", "synology", "qnap", "mycloud", "seagate", "buffalo", "drobo",
				// Audit30 L2 next roots/services (real/public
				// .sky/.ee/.orange/.site/.vet/.sc/.aws/.sites/
				// .etc/.ad/.three/.o2/.tim/.act/.den/.dc/
				// .exchange/.mail/.fly/.render/.pages legal).
				"anon", "darknet", "deepweb", "gnunet", "handshake", "ens", "unstoppable", "ada",
				"xlm", "op", "lens", "farcaster", "warpcast", "lemmy", "kbin", "misskey",
				"pleroma", "akkoma", "pixelfed", "peertube", "writefreely", "bookwyrm", "funkwhale", "owncast",
				"jitsi", "nextcloud", "owncloud", "seafile", "syncthing", "resilio", "opensearch", "solr",
				"sphinx", "manticore", "typesense", "meilisearch", "algolia", "pinecone", "weaviate", "qdrant",
				"milvus", "chroma", "lancedb", "cockroach", "cockroachdb", "yugabyte", "tidb", "vitess",
				"planetscale", "neon", "supabase", "firebase", "firestore", "dynamodb", "cosmosdb", "spanner",
				"bigtable", "timescale", "questdb", "druid", "pinot", "kudu", "hbase", "accumulo",
				"janusgraph", "tigergraph", "memgraph", "falkordb", "surrealdb", "edgedb", "gel", "prisma",
				"drizzle", "hasura", "postgraphile", "graphql", "grpc", "thrift", "avro", "protobuf",
				"zeromq", "zmq", "mqtt", "amqp", "stomp", "xmpp", "sip", "webrtc",
				"rtsp", "rtmp", "fritz", "fritzbox", "speedport", "easybox", "connectbox", "homehub",
				"superhub", "virginmedia", "talktalk", "plusnet", "freebox", "livebox", "bbox", "sfr",
				"movistar", "windtre", "fastweb", "hathway", "excitel", "tikona", "gtpl", "spectra",
				"airtelxstream", "jiogigafiber", "bsnlftth", "mtnl", "railwire", "alliance", "wishnet", "meghbela",
				"siti", "fastway", "intra", "office", "workgroup", "domain", "forest", "sharepoint",
				"owa", "vpn", "remote", "gateway", "router", "modem", "firewall", "proxy",
				"cache", "smtp", "imap", "pop3", "ftp", "sftp", "ssh", "telnet",
				"rdp", "vnc", "citrix", "vmware", "esxi", "vsphere", "hyperv", "proxmox",
				"xenserver", "openstack", "swarm", "marathon", "rancher", "openshift", "terraform", "ansible",
				"puppet", "chef", "salt", "jenkins", "gitlab", "github", "bitbucket", "jira",
				"confluence", "bamboo", "teamcity", "circleci", "travis", "azure", "gcp", "googlecloud",
				"amazonaws", "cloudfront", "azurewebsites", "herokuapp", "netlify", "vercel", "firebaseapp", "appspot",
				"cloudfunctions", "workers", "r2", "deta", "railway", "koyeb", "cyclic", "glitch",
				"repl", "replit", "codepen", "jsfiddle", "stackblitz", "codesandbox", "gitpod", "turso",
				"upstash", "elastic", "hls",
				// Audit31 L2 service suffixes.
				"wpad", "isatap", "broadcasthost", "teredo", "6to4", "nat64", "dns64", "dhcp", "bootp", "pxe", "tftp",
				"nfs", "smb", "cifs", "afp", "webdav", "caldav", "carddav", "ldap", "ldaps", "kerberos", "radius",
				"tacacs", "snmp", "syslog", "ntp", "mdns", "llmnr", "netbios", "wins", "samba", "cups", "ipp",
				"airprint", "chromecast", "airplay", "dlna", "upnp", "ssdp", "zigbee", "zwave", "matter", "homekit",
				"alexa", "smartthings", "hubitat", "homeassistant", "hass", "openhab", "domoticz", "pihole", "adguard",
				"unbound", "powerdns", "adhoc", "dht", "bittorrent", "hypercore", "element", "signal", "telegram",
				"whatsapp", "threema", "briar", "session", "simplex", "tox", "jami", "bigbluebutton", "fidonet",
				"gemini", "spartan", "nex", "finger", "whois", "daytime", "chargen", "echo", "discard", "quote",
				"systat", "netstat", "systat2", "time2",
				// Audit32 L2 service/device suffixes.
				"lpd", "printer", "scanner", "fax", "voip", "sips", "h323", "mgcp", "rtp", "srtp", "turn",
				"stun", "ice", "dtls", "quic", "capnp", "msgpack", "bson", "cbor", "soap", "websocket",
				"socketio", "postgresql", "mongodb", "duplicati", "restic", "borg", "rsync", "rclone", "minio",
				"ceph", "gluster", "iscsi", "esphome", "tasmota", "shelly", "sonoff", "tuya", "smartlife",
				"yeelight", "lifx", "nanoleaf", "govee", "wiz", "hue", "tradfri", "ring", "nest", "arlo",
				"wyze", "blink", "eufy", "reolink", "hikvision", "dahua", "axis", "frigate", "blueiris",
				"zoneminder", "motioneye", "shinobi", "scrypted", "homebridge", "hoobs", "hyperion", "wled",
				"ledfx", "xlights", "falcon", "kulp",
				// Audit33 L2 service/device suffixes (+i2p parity).
				"snmptrap", "cast", "miracast", "bluetooth", "thread", "ifttt", "zapier", "nodered", "jeedom",
				"fhem", "iobroker", "technitium", "blocky", "dnsmasq", "squid", "privoxy", "jabber", "irc",
				"znc", "mumble", "murmur", "teamspeak", "mattermost", "rocket", "zulip", "bacnet", "modbus",
				"opcua", "profinet", "ethercat", "canopen", "knx", "dali", "enocean", "insteon", "lutron",
				"crestron", "control4", "aqara", "mijia", "roomba", "irobot", "ecovacs", "roborock", "dreame",
				"lockly", "august", "schlage", "kwikset", "ultraloq", "ecobee", "honeywell", "sensi",
				"emerson", "venstar", "aprilaire", "carrier", "trane", "lennox", "goodman", "rheem", "york",
				"asustor", "terramaster", "lacie", "sandisk", "kingston", "crucial", "belkin", "amplifi",
				"eero", "orbi", "velop", "deco", "archer", "nighthawk", "ruckus", "aruba", "meraki", "libsql",
				"trino", "presto", "spark", "hadoop", "hdfs", "hive", "impala", "aerospike", "gitea",
				"forgejo", "gogs", "sourcehut", "pagure", "phabricator", "gerrit", "appveyor", "concourse",
				"drone", "woodpecker", "argocd", "flux", "spinnaker", "rundeck", "pulumi", "vagrant", "packer",
				"redpanda", "airflow", "prefect", "dagster", "luigi", "supervisor", "monit", "nagios",
				"zabbix", "icinga", "sensu", "prometheus", "grafana", "graphite", "telegraf",
				"victoriametrics", "thanos", "tempo", "jaeger", "zipkin", "splunk", "graylog", "fluentd",
				"fluentbit", "logstash", "kibana", "filebeat", "metricbeat", "dovecot", "postfix", "exim",
				"sendmail", "zimbra", "mailcow", "mailu", "modoboa", "iredmail", "exchange", "autodiscover",
				"activesync", "onedrive", "openmeetings", "gotomeeting", "bluejeans", "chime", "roku",
				"firetv", "appletv", "androidtv", "googletv", "shield", "mibox", "i2p",
				// Audit34 L2 service/device suffixes (docker stays SDK LAN, webhook refuses).
				"wemo", "kasa", "tapo", "meross", "switchbot", "amcrest", "lorex", "swann", "hanwha",
				"uniview", "tiandy", "geovision", "vivotek", "mobotix", "pelco", "avigilon", "milestone",
				"genetec", "fortinet", "fortigate", "paloalto", "sonicwall", "watchguard", "sophos",
				"checkpoint", "juniper", "cisco", "arista", "canon", "epson", "brother", "lexmark", "ricoh",
				"xerox", "kyocera", "konica", "zebra", "datalogic", "cognex", "keyence", "wago", "beckhoff",
				"abb", "schneider", "rockwell", "omron", "fanuc", "kuka", "yaskawa", "dobot", "vespa", "riak",
				"leveldb", "rocksdb", "snowflake", "bigquery", "redshift", "databricks", "kinesis", "pubsub",
				"eventhub", "servicebus", "sqs", "sns", "coap", "podman", "containerd", "portainer",
				"helm", "kustomize", "skaffold", "buildkite", "earthly", "dagger", "bazel", "gradle", "maven",
				"nuget", "npm", "yarn", "pnpm", "bun", "deno", "datadog", "newrelic", "dynatrace",
				"appdynamics", "sumologic", "loggly", "papertrail", "vector", "sentry", "rollbar", "bugsnag",
				"honeybadger", "logrocket", "fullstory", "hotjar", "mixpanel", "amplitude", "segment", "heap",
				"pendo", "slack", "discord", "guilded", "revolt", "wire", "viber", "wechat", "kakao", "zalo",
				"plex", "jellyfin", "emby", "kodi", "vlc", "ffmpeg", "obs", "twitch", "youtube", "vimeo",
				"bilibili", "kick", "rumble", "navidrome", "airsonic", "subsonic", "mopidy", "volumio",
				// Audit35 L2 service/device suffixes.
				"homey", "vera", "fibaro", "aeotec", "zooz", "inovelli",
				"caseta", "leviton", "geeni", "feit", "cync", "sony",
				"jvc", "kenwood", "integra", "anthem", "arcam", "nad",
				"cambridge", "rotel", "parasound", "emotiva", "svs", "klipsch",
				"polk", "paradigm", "focal", "kef", "elac", "wharfedale",
				"tannoy", "harbeth", "spendor", "proac", "atc", "pmc",
				"genelec", "krk", "mackie", "presonus", "behringer", "focusrite",
				"motu", "rme", "antelope", "audient", "ssl", "neve",
				"hassio", "lexar", "adata", "corsair", "edgerouter", "edgeswitch",
				"airmax", "airfiber", "nanostation", "routeros", "chr", "omada",
				"vigi", "readynas", "rog", "zenwifi", "lyra", "covr",
				"nebula", "multy", "engenius", "cambium", "cnmaestro", "cnwave",
				"epmp", "radwin", "siklu", "etherhaul", "wireguard", "pritunl",
				"outline", "shadowsocks", "v2ray", "xray", "trojan", "hysteria",
				"tuic", "naiveproxy", "singbox", "clash", "mihomo", "surge",
				"quantumult", "loon", "stash", "shadowrocket", "openvpnas", "fortimanager",
				"fortianalyzer", "panorama", "prismaaccess", "gskill", "teamgroup", "pny",
				"western-digital", "definitive", "bowers", "wilkins", "qacoustics", "monitor-audio",
				"adam-audio", "universal-audio", "apollo", "empirical-labs", "distressor", "pultec",
				"fairchild", "hanwha-techwin", "samsung",
				"sonos", "bose", "denon", "marantz", "yamaha", "onkyo", "pioneer", "jbl",
				// Audit36 L2 service/device + LAN/alt-root suffixes.
				"sengled", "ewelink", "loxone", "savant", "elan", "urc", "rti", "alarmdotcom", "adt",
				"vivint", "simplisafe", "wisenet", "idis", "exacq", "nightowl", "zmodo", "resideo",
				"daikin", "mitsubishi", "fujitsu", "haier", "midea", "gree", "aux", "hisense", "tcl",
				"vizio", "harman", "devialet", "naim", "linn", "bluesound", "wiim", "auralic", "lumin",
				"ddwrt", "untangle", "barracuda", "extreme", "brocade", "dell", "hpe", "lenovo",
				"supermicro", "gigabyte", "asrock", "msi", "evga", "zotac", "sapphire", "xfx",
				"powercolor", "lg", "bosch", "panasonic", "toshiba", "hitachi", "priv", "home", "lan",
				"local", "internal", "intranet", "corp", "arpa", "onion", "bit", "eth", "crypto", "zil",
				"wallet", "private", "localdomain",
				} {
				if last == suffix {
					altRoot = true
				}
			}
			if numeric || hexNumeric || altRoot {
				return bad()
			}
		}
		if net.ParseIP(dns) == nil && embeddedPrivateHost(dns) {
			return bad()
		}
		if net.ParseIP(dns) == nil && audit37HostBlocked(dns) {
			return bad()
		}
		for _, label := range labels {
			// Audit24 platform L6: underscore hosts refuse,
			// like JS/Python (search-domain spellings can
			// resolve somewhere other than typed).
			// Audit28 platform L2: LDH labels only --
			// ASCII punctuation (x.a!b, x.+, x.1,000) is
			// not a DNS name (typed IDN already refuses
			// above; write the xn-- form).
			ldh := label != ""
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' ||
					r >= 'A' && r <= 'Z' ||
					r >= '0' && r <= '9' || r == '-') {
					ldh = false
				}
			}
			if label == "" || len(label) > 63 || !ldh ||
				strings.Contains(label, "_") ||
				strings.HasPrefix(label, "-") ||
				strings.HasSuffix(label, "-") {
				return bad()
			}
		}
	}
	if scheme == "http" && !isLoopbackHost(host) {
		return "", "", "", validationErrorf(
			"http:// sirf loopback (localhost/127.x/::1) par chalega; " +
				"dusre host ke liye https:// use karo")
	}
	return scheme + "://" + strings.ToLower(parsed.Host), scheme, host, nil
}

// clampRetry bounds an SSE retry: hint to 250ms..30s.
func clampRetry(value string) *int {
	n, err := strconv.Atoi(value)
	if err != nil {
		digits := strings.TrimPrefix(value, "-")
		if digits == "" {
			return nil
		}
		for _, r := range digits {
			if r < '0' || r > '9' {
				return nil
			}
		}
		if strings.HasPrefix(value, "-") {
			n = minRetryMs
		} else {
			n = maxRetryMs
		}
		return &n
	}
	if n < minRetryMs {
		n = minRetryMs
	}
	if n > maxRetryMs {
		n = maxRetryMs
	}
	return &n
}

type storedCookie struct {
	value   string
	path    string
	secure  bool
	expires time.Time
}

// Filter operators accepted by ListRows.
const (
	OpEq       = "eq"
	OpNe       = "ne"
	OpGT       = "gt"
	OpGTE      = "gte"
	OpLT       = "lt"
	OpLTE      = "lte"
	OpContains = "contains"
	OpSearch   = "search"
	OpSearchHi = "search_hi"
	OpIn       = "in"
	OpIsNull   = "is_null"
)

var filterOps = map[string]bool{
	OpEq: true, OpNe: true, OpGT: true, OpGTE: true, OpLT: true,
	OpLTE: true, OpContains: true, OpSearch: true, OpSearchHi: true,
	OpIn: true, OpIsNull: true,
}

// Row is one table row. Numbers are json.Number.
type Row map[string]any

// Filter is one (column, operator, value) condition. It travels as
// filter=column:op:<JSON value> so values keep their types: int
// stays int, Hindi text stays text, OpIn takes a slice, OpIsNull a
// bool. OpSearch means every term must appear exactly (Task 60);
// OpSearchHi is Hindi-samajhkar khoj — synonyms, nukta-fold and
// Hinglish (Task 111) — while exact search/contains keep nukta
// distinctions (किला is not क़िला).
type Filter struct {
	Column string
	Op     string
	Value  any
}

func (f Filter) encode() (string, error) {
	// Audit4 L1: the column goes raw into the filter grammar, so
	// it must be a plain identifier (a colon/comma column could
	// smuggle a second filter). SearchHi passes through here too.
	if !tableNameRe.MatchString(f.Column) {
		return "", validationErrorf(
			"invalid filter column %q: must match ^[a-z][a-z0-9_]{0,62}$",
			f.Column)
	}
	if !filterOps[f.Op] {
		return "", validationErrorf("unknown filter operator %q", f.Op)
	}
	raw, err := json.Marshal(f.Value)
	if err != nil {
		return "", validationErrorf("filter value JSON nahi ban paya: %v", err)
	}
	return f.Column + ":" + f.Op + ":" + string(raw), nil
}

// ListOptions controls ListRows/SearchHi paging and filtering.
// Limit 0 means the default page size (50); the server clamps at
// 100. For deep paging pass the previous page's NextCursor as
// Cursor (keyset seek, same cost at any depth) instead of a large
// Offset; the two cannot be combined.
type ListOptions struct {
	Filters []Filter
	Sort    string
	Limit   int
	Offset  int
	Cursor  string
	// MaxPages bounds IterRows only (ListRows ignores it):
	// 0 = DefaultMaxPages (10,000), positive = that many pages,
	// -1 = explicit unbounded opt-out (Audit10 L7).
	MaxPages int
}

// Page is one ListRows result.
type Page struct {
	Rows       []Row   `json:"rows"`
	Limit      int     `json:"limit"`
	Offset     int     `json:"offset"`
	Total      *int    `json:"total"`
	NextCursor *string `json:"next_cursor"`
}

// Event is one realtime Server-Sent Event. Data is parsed JSON
// when possible, otherwise the raw text.
type Event struct {
	Name  string
	Data  any
	ID    string
	Retry *int
}

// Client talks to one GharBase server (single origin).
//
// Auth is cookie + CSRF based (verified live, Task 35): Setup /
// Login store the session cookie and the csrf_token from the
// response; every mutating request sends X-CSRF-Token. Logout
// clears both. MFA accounts (Task 92): Login returns
// *MFARequiredError carrying the challenge token (no session
// exists yet) unless LoginOptions supplies a code/provider;
// CompleteMFALogin finishes it manually. WithSessionToken resumes
// an existing session (the CSRF token is then fetched lazily via
// /auth/me before the first mutation). WithAPIKey sends
// Authorization: Bearer <key> on table routes only (Task 33
// server contract; scopes enforced, other routes answer 403).
// Audit4 L2 exact scope: the key goes on every table route —
// list/create tables, describe/permissions, row CRUD, reference
// options, export.csv and CSV import (preview included). The
// server checks the key's read/write/admin scope per route, so
// an admin-scoped key can create tables and change permissions;
// give a key only the scope its job needs. The key never goes
// to auth, files, webhooks or events routes.
//
// A Client is safe for concurrent use.
type Client struct {
	baseURL       string
	scheme        string
	host          string
	httpClient    *http.Client
	language      string
	apiKey        string
	sessionCookie string

	mu        sync.Mutex
	cookies   map[string]storedCookie
	csrfToken string
	user      map[string]any

	// Audit4 L9: options that must resolve after ALL options are
	// applied, so their order relative to WithHTTPClient /
	// WithSessionCookie does not matter.
	pendingTimeout      *time.Duration
	pendingSessionToken string
}

// Option configures a Client.
type Option func(*Client)

// WithAPIKey sets the API key (table routes only; see Client).
func WithAPIKey(key string) Option {
	return func(c *Client) { c.apiKey = key }
}

// WithSessionToken resumes an existing session. Treat the token
// like a password. It may come before or after WithSessionCookie;
// the token is stored under the final cookie name either way
// (Audit4 L9).
func WithSessionToken(token string) Option {
	return func(c *Client) { c.pendingSessionToken = token }
}

// WithSessionCookie overrides the session cookie name (default
// "gb_session"; the server may also set a "__Host-" prefixed one
// behind HTTPS, which SessionToken understands).
func WithSessionCookie(name string) Option {
	return func(c *Client) { c.sessionCookie = name }
}

// WithLanguage sets Accept-Language (default "hi").
func WithLanguage(lang string) Option {
	return func(c *Client) { c.language = lang }
}

// WithHTTPClient supplies a custom http.Client (proxies, TLS,
// tests). It is cloned, never mutated; the clone always refuses
// redirects (ErrUseLastResponse), whatever CheckRedirect the
// custom client set, so credentials
// cannot be forwarded to another origin. The default client has
// a 15s timeout, and http.Client.Timeout bounds the response
// body as well as the headers. A custom client with Timeout 0
// is unbounded except by context. Subscribe ignores the timeout
// because the stream is long-lived — bound it with context.
// Redirects are never followed (Audit4 H1): NewClient clones the
// client and forces CheckRedirect to ErrUseLastResponse.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithTimeout sets the per-request timeout (headers + body).
// after WithHTTPClient; a caller-supplied http.Client is cloned,
// never mutated (Audit4 L9).
func WithTimeout(d time.Duration) Option {
	return func(c *Client) { c.pendingTimeout = &d }
}

// NewClient creates a client for baseURL like
// "http://127.0.0.1:8765".
func NewClient(baseURL string, opts ...Option) (*Client, error) {
	normalized, scheme, host, err := validateBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	c := &Client{
		baseURL:       normalized,
		scheme:        scheme,
		host:          host,
		httpClient:    &http.Client{Timeout: 15 * time.Second},
		language:      "hi",
		sessionCookie: "gb_session",
		cookies:       map[string]storedCookie{},
	}
	for _, opt := range opts {
		opt(c)
	}
	if !cookieNameRe.MatchString(c.sessionCookie) {
		return nil, validationErrorf("session cookie naam galat hai")
	}
	if strings.ContainsAny(c.language, "\r\n") {
		return nil, validationErrorf("language mein CR/LF nahi ho sakta")
	}
	if c.apiKey != "" && isBadToken(c.apiKey) {
		return nil, validationErrorf(
			"api key mein whitespace/;/control nahi ho sakta")
	}
	if c.pendingSessionToken != "" {
		if isBadToken(c.pendingSessionToken) {
			return nil, validationErrorf(
				"session token mein whitespace/;/control nahi ho sakta")
		}
		if strings.HasPrefix(c.sessionCookie, "__Host-") &&
			c.scheme != "https" {
			return nil, validationErrorf(
				"__Host- cookie http par nahi chalegi")
		}
		c.cookies[c.sessionCookie] = storedCookie{
			value:  c.pendingSessionToken,
			path:   "/",
			secure: strings.HasPrefix(c.sessionCookie, "__Host-"),
		}
		c.pendingSessionToken = ""
	}
	if c.httpClient == nil {
		c.httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	// Audit4 H1: redirects kabhi follow mat karo — default client
	// 307/308 par body (login password samet) aur X-CSRF-Token
	// dusre origin ko bhej deta tha. Caller ka client mutate nahi
	// karte: clone par CheckRedirect hamesha ErrUseLastResponse,
	// chahe custom client kuch bhi kahe. 3xx jawab do() mein
	// typed ProtocolError (redirect_refused) banta hai.
	clone := *c.httpClient
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if c.pendingTimeout != nil {
		clone.Timeout = *c.pendingTimeout
	}
	c.httpClient = &clone
	return c, nil
}

// ClearAPIKey disables the API key immediately. Logout and an
// MFA-required login also clear it automatically.
func (c *Client) ClearAPIKey() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.apiKey = ""
}

// SetAPIKey installs a new API key; "" disables it.
func (c *Client) SetAPIKey(key string) error {
	if key != "" && isBadToken(key) {
		return validationErrorf(
			"api key mein whitespace/;/control nahi ho sakta")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.apiKey = key
	return nil
}

func (c *Client) plainCookie() string {
	return strings.TrimPrefix(c.sessionCookie, "__Host-")
}

func (c *Client) hostCookie() string {
	return "__Host-" + c.plainCookie()
}

// liveCookieLocked returns the cookie if present and unexpired.
// Caller must hold c.mu.
func (c *Client) liveCookieLocked(name string) (storedCookie, bool) {
	cookie, ok := c.cookies[name]
	if !ok {
		return storedCookie{}, false
	}
	if !cookie.expires.IsZero() && !cookie.expires.After(time.Now()) {
		delete(c.cookies, name)
		return storedCookie{}, false
	}
	return cookie, true
}

// BaseURL returns the server origin this client talks to.
func (c *Client) BaseURL() string { return c.baseURL }

// User returns a copy of the last known logged-in user, or nil.
// Mutating the returned map cannot corrupt client state or race
// with concurrent use (Audit4 L9).
func (c *Client) User() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.user == nil {
		return nil
	}
	return copyUserMap(c.user)
}

func copyUserMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = copyUserValue(value)
	}
	return out
}

func copyUserValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return copyUserMap(typed)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = copyUserValue(item)
		}
		return out
	default:
		return value
	}
}

// SessionToken returns the current session token (for resume via
// WithSessionToken), or "" when logged out. Treat it like a
// password.
func (c *Client) SessionToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	names := []string{c.plainCookie(), c.hostCookie()}
	if c.scheme == "https" {
		names = []string{c.hostCookie(), c.plainCookie()}
	}
	for _, name := range names {
		if cookie, ok := c.liveCookieLocked(name); ok {
			return cookie.value
		}
	}
	return ""
}

// safeFilename turns a server Content-Disposition filename into
// a plain basename: path separators and control characters are
// stripped, so joining it to a directory cannot traverse out of
// it (Audit4 L8).
func safeFilename(raw, fallback string) string {
	base := path.Base(strings.ReplaceAll(raw, "\\", "/"))
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, base)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return fallback
	}
	return cleaned
}

func checkTable(table string) error {
	if !tableNameRe.MatchString(table) {
		return validationErrorf(
			"invalid table name %q: must match ^[a-z][a-z0-9_]{0,62}$", table)
	}
	return nil
}

func checkID(value any, what string) (string, error) {
	// Audit4 L9: a nil id is a caller bug, not the id "<nil>".
	if value == nil {
		return "", validationErrorf("invalid %s: nil", what)
	}
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "<nil>" {
		return "", validationErrorf("invalid %s: nil", what)
	}
	if text == "" || strings.ContainsAny(text, `/\`) ||
		text == "." || text == ".." {
		return "", validationErrorf("invalid %s: %v", what, value)
	}
	return url.PathEscape(text), nil
}

// --- plumbing ------------------------------------------------------

func (c *Client) newRequest(ctx context.Context, method, reqPath string,
	params url.Values, body io.Reader) (*http.Request, error) {
	full := c.baseURL + reqPath
	if len(params) > 0 {
		full += "?" + params.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, full, body)
	if err != nil {
		return nil, &NetworkError{&Error{MessageEn: err.Error()}}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", c.language)
	req.Header.Set("User-Agent", "GharBase-Go-SDK/"+Version)

	c.mu.Lock()
	if header := c.cookieHeaderLocked(reqPath); header != "" {
		req.Header.Set("Cookie", header)
	}
	if c.csrfToken != "" {
		req.Header.Set("X-CSRF-Token", c.csrfToken)
	}
	apiKey := c.apiKey
	c.mu.Unlock()

	// The wired server (Task 33) accepts keys ONLY as
	// Authorization: Bearer and ONLY on table routes — sending it
	// elsewhere earns 403 api_key_not_allowed_here, so scope it.
	if apiKey != "" && strings.HasPrefix(reqPath, "/api/v1/tables") {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	return req, nil
}

// cookieHeaderLocked returns at most one canonical session
// cookie (__Host- preferred on https, plain on http), honouring
// Path, Secure and expiry. Caller must hold c.mu.
func (c *Client) cookieHeaderLocked(reqPath string) string {
	names := []string{c.plainCookie(), c.hostCookie()}
	if c.scheme == "https" {
		names = []string{c.hostCookie(), c.plainCookie()}
	}
	for _, name := range names {
		cookie, ok := c.liveCookieLocked(name)
		if !ok {
			continue
		}
		if cookie.secure && c.scheme != "https" {
			continue
		}
		pathOK := reqPath == cookie.path ||
			(strings.HasPrefix(reqPath, cookie.path) &&
				(strings.HasSuffix(cookie.path, "/") ||
					(len(reqPath) > len(cookie.path) &&
						reqPath[len(cookie.path)] == '/')))
		if !pathOK {
			continue
		}
		return name + "=" + cookie.value
	}
	return ""
}

func (c *Client) storeCookies(resp *http.Response) {
	// Never store cookies from redirect or error responses.
	if (resp.StatusCode >= 300 && resp.StatusCode < 400) ||
		resp.StatusCode >= 400 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for _, cookie := range resp.Cookies() {
		// Only the session cookie (plain or __Host- variant).
		if cookie.Name != c.plainCookie() &&
			cookie.Name != c.hostCookie() {
			continue
		}
		// Go parses Max-Age<=0 as MaxAge<0 (delete now).
		if cookie.Value == "" || cookie.MaxAge < 0 ||
			(cookie.MaxAge == 0 && !cookie.Expires.IsZero() &&
				!cookie.Expires.After(now)) {
			delete(c.cookies, cookie.Name)
			continue
		}
		if isBadToken(cookie.Value) {
			continue
		}
		if cookie.Domain != "" {
			domain := strings.ToLower(
				strings.TrimPrefix(cookie.Domain, "."))
			if domain != strings.ToLower(c.host) {
				continue
			}
		}
		path := cookie.Path
		if !strings.HasPrefix(path, "/") {
			path = "/"
		}
		if cookie.Name == c.hostCookie() &&
			(c.scheme != "https" || !cookie.Secure || path != "/") {
			continue // __Host- only on https + Secure + Path=/
		}
		expires := cookie.Expires
		if cookie.MaxAge > 0 {
			expires = now.Add(time.Duration(cookie.MaxAge) * time.Second)
		}
		c.cookies[cookie.Name] = storedCookie{
			value: cookie.Value, path: path,
			secure: cookie.Secure, expires: expires,
		}
	}
}

// readCapped reads a body up to the 16 MiB cap; larger answers
// are a typed PayloadTooLargeError, never unbounded buffering.
func readCapped(body io.Reader, status int) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxBodyBytes+1))
	if err != nil {
		return nil, &NetworkError{&Error{MessageEn: err.Error()}}
	}
	if len(raw) > maxBodyBytes {
		return nil, &PayloadTooLargeError{&Error{
			Status: status,
			MessageEn: "Response body 16 MiB cap se bada hai / " +
				"response too large",
		}}
	}
	return raw, nil
}

func redirectError(status int) error {
	return &ProtocolError{&Error{
		Status:    status,
		MessageEn: fmt.Sprintf("Redirect follow nahi hota (HTTP %d)", status),
	}}
}

// redirectRefused Audit4 H1 ka typed error hai: 3xx par cookie
// store nahi hoti aur body band karke ProtocolError milta hai.
func redirectRefused(resp *http.Response) error {
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return &ProtocolError{&Error{
		Code:   "redirect_refused",
		Status: resp.StatusCode,
		MessageEn: fmt.Sprintf(
			"Server ne redirect bheja (HTTP %d); suraksha ke liye "+
				"roka gaya / server sent a redirect; refused for safety",
			resp.StatusCode),
		MessageHinglish: "Server ne redirect bheja; suraksha ke " +
			"liye roka gaya.",
	}}
}

func (c *Client) do(req *http.Request) (*http.Response, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, &NetworkError{&Error{
			MessageEn: fmt.Sprintf(
				"GharBase server tak nahi pahunch paye / cannot reach %s: %v",
				c.baseURL, err),
			MessageHinglish: "GharBase server tak nahi pahunch paye. " +
				"Server chal raha hai kya, ye check karo.",
		}}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, redirectRefused(resp)
	}
	c.storeCookies(resp)
	return resp, nil
}

// captureAuth records csrf_token/user from a data object.
func (c *Client) captureAuth(data json.RawMessage) {
	var peek struct {
		CSRFToken string         `json:"csrf_token"`
		User      map[string]any `json:"user"`
	}
	if err := json.Unmarshal(data, &peek); err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if peek.CSRFToken != "" {
		c.csrfToken = peek.CSRFToken
	}
	if peek.User != nil {
		c.user = peek.User
	}
}

// ensureCSRF fetches the CSRF token after a session-token resume.
// No-op when known or when clearly logged out (the server will
// answer 401 for the real request).
func (c *Client) ensureCSRF(ctx context.Context) {
	c.mu.Lock()
	_, hasPlain := c.liveCookieLocked(c.plainCookie())
	_, hasHost := c.liveCookieLocked(c.hostCookie())
	known := c.csrfToken != "" || (!hasPlain && !hasHost)
	c.mu.Unlock()
	if known {
		return
	}
	_, _ = c.Me(ctx) // let the real request surface the real error
}

func isMutating(method, reqPath string) bool {
	switch method {
	case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
	default:
		return false
	}
	switch reqPath {
	case "/api/v1/auth/login", "/api/v1/auth/login/mfa", "/api/v1/setup":
		return false
	}
	return true
}

type envelope struct {
	OK    *bool           `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error json.RawMessage `json:"error"`
}

// requestJSON performs one envelope request and decodes data into
// out (which may be nil). Numbers decode as json.Number.
func (c *Client) requestJSON(ctx context.Context, method, reqPath string,
	params url.Values, body any, out any) error {
	if isMutating(method, reqPath) {
		c.ensureCSRF(ctx)
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return validationErrorf("request body JSON nahi ban paya: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := c.newRequest(ctx, method, reqPath, params, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := readCapped(resp.Body, resp.StatusCode)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return redirectError(resp.StatusCode)
	}
	retryAfter := resp.Header.Get("Retry-After")
	if len(raw) == 0 {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		return errorFromEnvelope(resp.StatusCode, nil, retryAfter)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.OK == nil {
		if resp.StatusCode >= 400 {
			return errorFromEnvelope(resp.StatusCode, nil, retryAfter)
		}
		return &ProtocolError{&Error{
			Status:    resp.StatusCode,
			MessageEn: fmt.Sprintf("Server ne JSON envelope nahi bheja (HTTP %d)", resp.StatusCode),
		}}
	}
	if !*env.OK {
		return errorFromEnvelope(resp.StatusCode, env.Error, retryAfter)
	}
	if resp.StatusCode >= 400 {
		return &ProtocolError{&Error{
			Status:    resp.StatusCode,
			MessageEn: fmt.Sprintf("Envelope ok=true lekin HTTP %d", resp.StatusCode),
		}}
	}
	c.captureAuth(env.Data)
	if out == nil || len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(env.Data))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return &ProtocolError{&Error{
			Status:    resp.StatusCode,
			MessageEn: "data decode nahi hua: " + err.Error(),
		}}
	}
	return nil
}

// requestRaw performs one non-envelope request (file download, CSV
// export) and returns body + headers.
func (c *Client) requestRaw(ctx context.Context, method, reqPath string,
	params url.Values, body io.Reader, contentType string) ([]byte, http.Header, error) {
	if isMutating(method, reqPath) {
		c.ensureCSRF(ctx)
	}
	req, err := c.newRequest(ctx, method, reqPath, params, body)
	if err != nil {
		return nil, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := readCapped(resp.Body, resp.StatusCode)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, nil, redirectError(resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		var env envelope
		_ = json.Unmarshal(raw, &env)
		return nil, nil, errorFromEnvelope(
			resp.StatusCode, env.Error, resp.Header.Get("Retry-After"))
	}
	return raw, resp.Header, nil
}

func (c *Client) clearAuthState() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cookies = map[string]storedCookie{}
	c.csrfToken = ""
	c.user = nil
}

// --- auth ----------------------------------------------------------

// Health returns public liveness {status, service} (detail is
// admin-only); use SetupStatus for needs_setup.
func (c *Client) Health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/health", nil, nil, &out)
	return out, err
}

// SetupStatus reports {"needs_setup": bool} — first admin bana
// hai ya nahi.
func (c *Client) SetupStatus(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/setup/status", nil, nil, &out)
	return out, err
}

// Setup creates the first admin with the one-time token printed by
// the server console at first start. It logs the new admin in and
// returns the user.
func (c *Client) Setup(ctx context.Context, email, password, setupToken string) (map[string]any, error) {
	// Audit4 L5: like Login, setup first drops stale local auth,
	// so a failed setup leaves no old session/user behind and the
	// setup request carries no old cookie/CSRF.
	c.clearAuthState()
	var data struct {
		User map[string]any `json:"user"`
	}
	err := c.requestJSON(ctx, http.MethodPost, "/api/v1/setup", nil,
		map[string]any{
			"email": email, "password": password,
			"setup_token": setupToken,
		}, &data)
	return data.User, err
}

// MFAChallenge is handed to LoginOptions.MFACodeProvider.
type MFAChallenge struct {
	ChallengeToken  string
	ExpiresAt       float64 // epoch seconds
	MessageHi       string
	MessageHinglish string
}

// LoginOptions carries the optional MFA second step for Login.
// Set at most one of MFACode / MFACodeProvider.
type LoginOptions struct {
	// MFACode is a TOTP or recovery code, used only if the
	// server asks for the second step.
	MFACode string
	// MFACodeProvider is called with the challenge and returns
	// the code. Returning "" (or an error) re-raises
	// *MFARequiredError with the same challenge.
	MFACodeProvider func(MFAChallenge) (string, error)
}

func checkMFACode(code string) (string, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return "", validationErrorf(
			"MFA code khali nahi ho sakta / MFA code is required")
	}
	return code, nil
}

// Login logs in and stores the session cookie; it returns the
// user. MFA accounts (Task 92): the password step alone mints NO
// session. Without a code Login returns *MFARequiredError
// (ChallengeToken, ExpiresAt; local auth state is cleared so no
// stale session can be mistaken for this login) and the caller
// finishes with CompleteMFALogin. Or pass LoginOptions with a
// code/provider. There is no bypass: a session exists only after
// the server accepts the second step. Audit3 L2: any login
// attempt first drops local auth state, so a failed
// account-switch login cannot leave the old session answering
// Me() as the old user.
func (c *Client) Login(ctx context.Context, email, password string,
	opts *LoginOptions) (map[string]any, error) {
	var code string
	var provider func(MFAChallenge) (string, error)
	if opts != nil {
		if opts.MFACode != "" && opts.MFACodeProvider != nil {
			return nil, validationErrorf(
				"MFACode ya MFACodeProvider, dono nahi / pass one")
		}
		if opts.MFACode != "" {
			checked, err := checkMFACode(opts.MFACode)
			if err != nil {
				return nil, err
			}
			code = checked
		}
		provider = opts.MFACodeProvider
	}
	c.clearAuthState()
	var data struct {
		User            map[string]any `json:"user"`
		MFARequired     bool           `json:"mfa_required"`
		ChallengeToken  string         `json:"challenge_token"`
		ExpiresAt       float64        `json:"expires_at"`
		MessageHi       string         `json:"message_hi"`
		MessageHinglish string         `json:"message_hinglish"`
	}
	if err := c.requestJSON(ctx, http.MethodPost, "/api/v1/auth/login", nil,
		map[string]any{"email": email, "password": password}, &data); err != nil {
		return nil, err
	}
	if !data.MFARequired {
		return data.User, nil
	}
	if data.ChallengeToken == "" {
		return nil, &ProtocolError{&Error{
			Status:    200,
			MessageEn: "Server ne mfa_required bheja par challenge_token nahi",
		}}
	}
	// No session was minted; drop any stale local auth so it
	// cannot be mistaken for this pending login. The API key is
	// disabled too: MFA-pending must not keep table access.
	c.clearAuthState()
	c.ClearAPIKey()
	message := data.MessageHi
	if message == "" {
		message = data.MessageHinglish
	}
	if message == "" {
		message = "Password sahi hai. Ab authenticator app ka code dalo."
	}
	required := &MFARequiredError{
		APIError: &Error{
			Code: "mfa_required", Status: 200,
			MessageHi: data.MessageHi, MessageHinglish: message,
			MessageEn: "Password accepted; MFA code required.",
		},
		ChallengeToken: data.ChallengeToken,
		ExpiresAt:      data.ExpiresAt,
	}
	if code == "" && provider != nil {
		provided, err := provider(MFAChallenge{
			ChallengeToken:  data.ChallengeToken,
			ExpiresAt:       data.ExpiresAt,
			MessageHi:       data.MessageHi,
			MessageHinglish: data.MessageHinglish,
		})
		if err != nil || strings.TrimSpace(provided) == "" {
			return nil, required
		}
		checked, err := checkMFACode(provided)
		if err != nil {
			return nil, err
		}
		code = checked
	}
	if code == "" {
		return nil, required
	}
	return c.CompleteMFALogin(ctx, data.ChallengeToken, code)
}

// CompleteMFALogin is the second login step (Task 92): challenge
// + TOTP/recovery code -> session. It returns the user and stores
// the session cookie/CSRF. A wrong/expired/burned challenge
// returns *AuthError (code mfa_invalid); no session is minted and
// local auth state stays cleared. The challenge is short-lived
// and attempt-capped server-side — after it dies, start again
// from Login.
func (c *Client) CompleteMFALogin(ctx context.Context,
	challengeToken, code string) (map[string]any, error) {
	if strings.TrimSpace(challengeToken) == "" {
		return nil, validationErrorf(
			"challenge_token khali nahi ho sakta / challenge_token is required")
	}
	checked, err := checkMFACode(code)
	if err != nil {
		return nil, err
	}
	c.clearAuthState()
	var data struct {
		User map[string]any `json:"user"`
	}
	err = c.requestJSON(ctx, http.MethodPost, "/api/v1/auth/login/mfa", nil,
		map[string]any{
			"challenge_token": strings.TrimSpace(challengeToken),
			"code":            checked,
		}, &data)
	return data.User, err
}

// Logout logs out server-side and drops local cookies/CSRF and
// the API key (always, even if the request fails).
func (c *Client) Logout(ctx context.Context) error {
	err := c.requestJSON(ctx, http.MethodPost, "/api/v1/auth/logout",
		nil, map[string]any{}, nil)
	c.clearAuthState()
	c.ClearAPIKey()
	return err
}

// Me returns the current logged-in user; it returns *AuthError
// when not logged in. It also refreshes the stored CSRF token.
func (c *Client) Me(ctx context.Context) (map[string]any, error) {
	var data struct {
		User map[string]any `json:"user"`
	}
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/auth/me", nil, nil, &data)
	return data.User, err
}

// --- table admin ---------------------------------------------------

// ListTables returns names of tables this user may read.
func (c *Client) ListTables(ctx context.Context) ([]string, error) {
	var data struct {
		Tables []string `json:"tables"`
	}
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/tables", nil, nil, &data)
	return data.Tables, err
}

// CreateTable creates a table (admin). Columns are maps like
// {"name": "balance", "type": "int", "required": true}; server
// column types: text/int/real/bool/datetime/json/reference.
// Reference columns carry "references": "<table>" and optionally
// "on_delete": "restrict"|"set_null" (cascade does not exist).
func (c *Client) CreateTable(ctx context.Context, name string,
	columns []map[string]any) (map[string]any, error) {
	if err := checkTable(name); err != nil {
		return nil, err
	}
	var data struct {
		Table map[string]any `json:"table"`
	}
	err := c.requestJSON(ctx, http.MethodPost, "/api/v1/tables", nil,
		map[string]any{"name": name, "columns": columns}, &data)
	return data.Table, err
}

// DescribeTable returns one table's description.
func (c *Client) DescribeTable(ctx context.Context, name string) (map[string]any, error) {
	if err := checkTable(name); err != nil {
		return nil, err
	}
	var data struct {
		Table map[string]any `json:"table"`
	}
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/tables/"+name,
		nil, nil, &data)
	return data.Table, err
}

// TablePermissions patches a table's rules (admin). Empty rule
// strings and a nil OwnerOnly are left unchanged. Rules:
// "admin"/"member"/"public". Tables are deny-by-default until
// explicitly opened.
type TablePermissions struct {
	ReadRule  string
	WriteRule string
	OwnerOnly *bool
	// AdminPassword: Audit8 M1 step-up, required when widening.
	AdminPassword string
}

// SetTablePermissions opens/closes a table (admin).
func (c *Client) SetTablePermissions(ctx context.Context, name string,
	perms TablePermissions) (map[string]any, error) {
	if err := checkTable(name); err != nil {
		return nil, err
	}
	body := map[string]any{}
	if perms.ReadRule != "" {
		body["read_rule"] = perms.ReadRule
	}
	if perms.WriteRule != "" {
		body["write_rule"] = perms.WriteRule
	}
	if perms.OwnerOnly != nil {
		body["owner_only"] = *perms.OwnerOnly
	}
	if perms.AdminPassword != "" {
		body["admin_password"] = perms.AdminPassword
	}
	var data struct {
		Table map[string]any `json:"table"`
	}
	err := c.requestJSON(ctx, http.MethodPatch,
		"/api/v1/tables/"+name+"/permissions", nil, body, &data)
	return data.Table, err
}

// --- table CRUD ----------------------------------------------------

// ListRows returns one page of rows. See ListOptions and Filter.
func (c *Client) ListRows(ctx context.Context, table string,
	opts *ListOptions) (*Page, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if opts == nil {
		opts = &ListOptions{}
	}
	limit := opts.Limit
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > maxLimit {
		return nil, validationErrorf("limit 1..%d ho, mila %d", maxLimit, limit)
	}
	if opts.Offset < 0 {
		return nil, validationErrorf("offset negative nahi ho sakta")
	}
	if opts.Cursor != "" && opts.Offset != 0 {
		return nil, validationErrorf(
			"offset ya cursor, dono nahi / pass either offset or cursor")
	}
	params := url.Values{}
	params.Set("offset", strconv.Itoa(opts.Offset))
	params.Set("limit", strconv.Itoa(limit))
	if opts.Cursor != "" {
		params.Set("cursor", opts.Cursor)
	}
	if opts.Sort != "" {
		params.Set("sort", opts.Sort)
	}
	for _, filter := range opts.Filters {
		encoded, err := filter.encode()
		if err != nil {
			return nil, err
		}
		params.Add("filter", encoded)
	}
	var page Page
	err := c.requestJSON(ctx, http.MethodGet,
		"/api/v1/tables/"+table+"/rows", params, nil, &page)
	if err != nil {
		return nil, err
	}
	return &page, nil
}

// IterRows calls fn for every matching row, paging automatically
// (keyset cursor when the server provides one, offset fallback
// for old servers). Returning an error from fn stops iteration.
// Audit10 L7: bounded by opts.MaxPages (0 = DefaultMaxPages
// 10,000 pages; -1 = explicit unbounded opt-out) so a
// buggy/hostile server returning ever-incrementing cursors
// cannot loop forever.
func (c *Client) IterRows(ctx context.Context, table string,
	opts *ListOptions, fn func(Row) error) error {
	if opts == nil {
		opts = &ListOptions{}
	}
	pageOpts := *opts
	if pageOpts.Limit == 0 {
		pageOpts.Limit = maxLimit
	}
	maxPages := pageOpts.MaxPages
	if maxPages == 0 {
		maxPages = DefaultMaxPages
	}
	if maxPages < -1 {
		return validationErrorf(
			"MaxPages positive int, 0 (default) ya -1 (unbounded) ho / " +
				"MaxPages must be a positive int, 0 (default) or -1 (unbounded)")
	}
	seenCursors := map[string]bool{}
	if pageOpts.Cursor != "" {
		seenCursors[pageOpts.Cursor] = true
	}
	pages := 0
	for {
		if maxPages > 0 && pages >= maxPages {
			return &ProtocolError{&Error{
				MessageEn: "IterRows " + strconv.Itoa(maxPages) +
					" pages se aage gaya / pagination page bound " +
					"exceeded (MaxPages)",
			}}
		}
		pages++
		page, err := c.ListRows(ctx, table, &pageOpts)
		if err != nil {
			return err
		}
		for _, row := range page.Rows {
			if err := fn(row); err != nil {
				return err
			}
		}
		if len(page.Rows) == 0 {
			return nil
		}
		if page.NextCursor != nil && *page.NextCursor != "" {
			// Audit4 L7: a repeated cursor means the server is
			// not advancing; fail instead of looping forever.
			if seenCursors[*page.NextCursor] {
				return &ProtocolError{&Error{
					MessageEn: "Server ne dohraaya next_cursor " +
						"bheja; paging roki",
				}}
			}
			seenCursors[*page.NextCursor] = true
			pageOpts.Cursor = *page.NextCursor
			pageOpts.Offset = 0
			continue
		}
		if page.NextCursor != nil {
			return nil // server says: no more pages
		}
		pageOpts.Offset += len(page.Rows)
		if page.Total != nil && pageOpts.Offset >= *page.Total {
			return nil
		}
		if len(page.Rows) < pageOpts.Limit {
			return nil
		}
	}
}

// GetRow returns one row by id. Another owner's row is
// *NotFoundError, same as a missing one (IDOR defence).
func (c *Client) GetRow(ctx context.Context, table string, rowID any) (Row, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	id, err := checkID(rowID, "row id")
	if err != nil {
		return nil, err
	}
	var data struct {
		Row Row `json:"row"`
	}
	err = c.requestJSON(ctx, http.MethodGet,
		"/api/v1/tables/"+table+"/rows/"+id, nil, nil, &data)
	return data.Row, err
}

// InsertRow inserts one row and returns it as stored.
func (c *Client) InsertRow(ctx context.Context, table string,
	values map[string]any) (Row, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if values == nil {
		return nil, validationErrorf("values khali nahi ho sakta")
	}
	var data struct {
		Row Row `json:"row"`
	}
	err := c.requestJSON(ctx, http.MethodPost,
		"/api/v1/tables/"+table+"/rows", nil, values, &data)
	return data.Row, err
}

// UpdateRow patches one row and returns it as stored.
func (c *Client) UpdateRow(ctx context.Context, table string, rowID any,
	values map[string]any) (Row, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, validationErrorf("values non-empty hona chahiye")
	}
	id, err := checkID(rowID, "row id")
	if err != nil {
		return nil, err
	}
	var data struct {
		Row Row `json:"row"`
	}
	err = c.requestJSON(ctx, http.MethodPatch,
		"/api/v1/tables/"+table+"/rows/"+id, nil, values, &data)
	return data.Row, err
}

// DeleteRow deletes one row. A restrict reference from another
// row refuses with a generic error (no table/owner leak); an
// admin force-delete path exists server-side (Task 148).
func (c *Client) DeleteRow(ctx context.Context, table string, rowID any) (map[string]any, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	id, err := checkID(rowID, "row id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodDelete,
		"/api/v1/tables/"+table+"/rows/"+id, nil, nil, &out)
	return out, err
}

// --- reference options / Hindi search / CSV (Tasks 110/111/95/103) --

// ReferenceOptionsOptions controls ReferenceOptions.
type ReferenceOptionsOptions struct {
	// Query is a literal substring over the visible label/id.
	Query string
	// Limit 0 means 100; allowed 1..500.
	Limit int
	// Selected pins the current value first, only if visible.
	Selected *int
}

// ReferenceOptions returns picker options for a reference column
// (Task 110/116): {"options": [{"id", "label"}], "total",
// "truncated", ...} — only rows visible to you under the target
// table's rules; hidden columns are never searched or shown. API
// keys need read scope on this table (and, server-side, the
// target table).
func (c *Client) ReferenceOptions(ctx context.Context, table, column string,
	opts *ReferenceOptionsOptions) (map[string]any, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if !tableNameRe.MatchString(column) {
		return nil, validationErrorf("invalid column name %q", column)
	}
	if opts == nil {
		opts = &ReferenceOptionsOptions{}
	}
	limit := opts.Limit
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 500 {
		return nil, validationErrorf("limit 1..500 ho, mila %d", limit)
	}
	params := url.Values{}
	params.Set("limit", strconv.Itoa(limit))
	if opts.Query != "" {
		params.Set("q", opts.Query)
	}
	if opts.Selected != nil {
		if *opts.Selected < 1 {
			return nil, validationErrorf("selected positive int ho")
		}
		params.Set("selected", strconv.Itoa(*opts.Selected))
	}
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodGet,
		"/api/v1/tables/"+table+"/reference-options/"+column,
		params, nil, &out)
	return out, err
}

// SearchHi is Hindi-samajhkar khoj (Task 111): forgiving search
// where किताब also finds पुस्तक/kitab/book and क़िला/किला fold
// together — only in this mode; exact OpSearch/OpContains keep
// nukta distinctions. opts may carry sort/limit/offset/cursor
// and extra filters.
func (c *Client) SearchHi(ctx context.Context, table, column, term string,
	opts *ListOptions) (*Page, error) {
	if strings.TrimSpace(term) == "" {
		return nil, validationErrorf(
			"search_hi ko asal shabd chahiye / term is required")
	}
	if opts == nil {
		opts = &ListOptions{}
	}
	merged := *opts
	merged.Filters = append(
		[]Filter{{Column: column, Op: OpSearchHi, Value: term}},
		opts.Filters...)
	return c.ListRows(ctx, table, &merged)
}

// PreviewCSVImport dry-runs a CSV import (Task 95): the .csv must
// already be in your upload jail (UploadFile first). It returns
// the plan {"headers", "mapping", "total_rows", "valid_count",
// "errors", "error_count", "warnings", "sample", ...} — nothing
// is written. mapping maps CSV header -> column name (nil value
// ignores the header); a nil mapping uses exact-name suggestions.
func (c *Client) PreviewCSVImport(ctx context.Context, table, fileID string,
	mapping map[string]any) (map[string]any, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	body := map[string]any{"file_id": fileID}
	if mapping != nil {
		body["mapping"] = mapping
	}
	var data struct {
		Import map[string]any `json:"import"`
	}
	err := c.requestJSON(ctx, http.MethodPost,
		"/api/v1/tables/"+table+"/import/preview", nil, body, &data)
	return data.Import, err
}

// ImportCSV imports a jailed .csv (Task 95). mode is
// "all_or_nothing" (default when empty: any row error imports
// nothing) or "skip_errors". Rows belong to you; hidden columns
// cannot be imported. It returns the plan plus imported /
// imported_ids.
func (c *Client) ImportCSV(ctx context.Context, table, fileID string,
	mapping map[string]any, mode string) (map[string]any, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	if mode == "" {
		mode = "all_or_nothing"
	}
	if mode != "all_or_nothing" && mode != "skip_errors" {
		return nil, validationErrorf("mode all_or_nothing ya skip_errors ho")
	}
	body := map[string]any{"file_id": fileID, "mode": mode}
	if mapping != nil {
		body["mapping"] = mapping
	}
	var data struct {
		Import map[string]any `json:"import"`
	}
	err := c.requestJSON(ctx, http.MethodPost,
		"/api/v1/tables/"+table+"/import", nil, body, &data)
	return data.Import, err
}

// ImportCSVBytes uploads CSV bytes and imports them in one call
// (filename must end .csv). With previewOnly it uploads and
// dry-runs only. The uploaded file stays in your jail afterwards.
func (c *Client) ImportCSVBytes(ctx context.Context, table, filename string,
	content []byte, mapping map[string]any, mode string,
	previewOnly bool) (map[string]any, error) {
	if filename == "" {
		filename = "import.csv"
	}
	record, err := c.UploadFile(ctx, filename, content)
	if err != nil {
		return nil, err
	}
	fileID, _ := record["id"].(string)
	if fileID == "" {
		return nil, &ProtocolError{&Error{
			MessageEn: "upload response mein file id nahi aaya",
		}}
	}
	if previewOnly {
		return c.PreviewCSVImport(ctx, table, fileID, mapping)
	}
	return c.ImportCSV(ctx, table, fileID, mapping, mode)
}

// CSVExport is one formula-safe CSV export (Task 103).
// Truncation (10,000-row / 16 MiB caps) is reported, never
// silent. Hidden columns are never exported to members;
// owner-only rules apply.
type CSVExport struct {
	Body         []byte
	Text         string
	Filename     string
	ExportedRows *int
	TotalRows    *int
	Truncated    bool
}

// ExportCSV downloads the table as formula-safe CSV.
func (c *Client) ExportCSV(ctx context.Context, table string) (*CSVExport, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	raw, header, err := c.requestRaw(ctx, http.MethodGet,
		"/api/v1/tables/"+table+"/export.csv", nil, nil, "")
	if err != nil {
		return nil, err
	}
	intHeader := func(name string) *int {
		if value, err := strconv.Atoi(header.Get(name)); err == nil {
			return &value
		}
		return nil
	}
	filename := table + ".csv"
	if match := regexp.MustCompile(`filename="([^"]+)"`).
		FindStringSubmatch(header.Get("Content-Disposition")); match != nil {
		filename = safeFilename(match[1], filename)
	}
	return &CSVExport{
		Body:         raw,
		Text:         strings.TrimPrefix(string(raw), "\ufeff"),
		Filename:     filename,
		ExportedRows: intHeader("X-GharBase-Exported-Rows"),
		TotalRows:    intHeader("X-GharBase-Total-Rows"),
		Truncated: strings.EqualFold(
			header.Get("X-GharBase-Truncated"), "true"),
	}, nil
}

// --- webhooks admin (Task 117; admin session only) -----------------

// ListWebhooks returns {"webhooks": [...], "counts": {...}} —
// secrets and payloads are never listed. Admin session only; API
// keys cannot manage webhooks.
func (c *Client) ListWebhooks(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodGet, "/api/v1/webhooks", nil, nil, &out)
	return out, err
}

// WebhookSpec describes a webhook endpoint to create. URL must be
// public HTTPS (SSRF rules server-side: private/loopback/metadata
// targets are refused). Payloads carry only id + configured
// Fields; hidden columns never leave, even if configured.
type WebhookSpec struct {
	Name   string
	URL    string
	Events []string
	Tables []string
	Fields []string
	// AdminPassword: Audit8 M1 step-up, required to create.
	AdminPassword string
}

// CreateWebhook creates an endpoint (admin) and returns
// {"webhook", "signing_secret", "warning_*"} — the secret is
// shown exactly once; copy it now, never log it.
func (c *Client) CreateWebhook(ctx context.Context, spec WebhookSpec) (map[string]any, error) {
	body := map[string]any{"name": spec.Name, "url": spec.URL}
	if spec.Events != nil {
		body["events"] = spec.Events
	}
	if spec.Tables != nil {
		body["tables"] = spec.Tables
	}
	if spec.Fields != nil {
		body["fields"] = spec.Fields
	}
	if spec.AdminPassword != "" {
		body["admin_password"] = spec.AdminPassword
	}
	var out map[string]any
	err := c.requestJSON(ctx, http.MethodPost, "/api/v1/webhooks", nil, body, &out)
	return out, err
}

// GetWebhook returns {"webhook", "deliveries"} for one endpoint.
func (c *Client) GetWebhook(ctx context.Context, webhookID any) (map[string]any, error) {
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodGet, "/api/v1/webhooks/"+id,
		nil, nil, &out)
	return out, err
}

// UpdateWebhook patches name/url/events/tables/fields/enabled
// (admin). Unknown keys are refused client-side.
func (c *Client) UpdateWebhook(ctx context.Context, webhookID any,
	changes map[string]any) (map[string]any, error) {
	allowed := map[string]bool{
		"name": true, "url": true, "events": true,
		"tables": true, "fields": true, "enabled": true,
		"admin_password": true,
	}
	if len(changes) == 0 {
		return nil, validationErrorf("changes khali nahi ho sakta")
	}
	for key := range changes {
		if !allowed[key] {
			return nil, validationErrorf(
				"update_webhook key %q allowed nahi hai", key)
		}
	}
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	var data struct {
		Webhook map[string]any `json:"webhook"`
	}
	err = c.requestJSON(ctx, http.MethodPatch, "/api/v1/webhooks/"+id,
		nil, changes, &data)
	return data.Webhook, err
}

// DeleteWebhook deletes one endpoint (admin). Audit9 L6 step-up:
// pass the acting admin's password as adminPassword.
func (c *Client) DeleteWebhook(ctx context.Context, webhookID any,
	adminPassword ...string) (map[string]any, error) {
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if len(adminPassword) > 0 && adminPassword[0] != "" {
		body["admin_password"] = adminPassword[0]
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodDelete, "/api/v1/webhooks/"+id,
		nil, body, &out)
	return out, err
}

// RotateWebhookSecret issues a new signing secret, shown once;
// the old one stops immediately. Audit9 L6 step-up: pass the
// acting admin's password as adminPassword.
func (c *Client) RotateWebhookSecret(ctx context.Context, webhookID any,
	adminPassword ...string) (map[string]any, error) {
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if len(adminPassword) > 0 && adminPassword[0] != "" {
		body["admin_password"] = adminPassword[0]
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodPost,
		"/api/v1/webhooks/"+id+"/rotate-secret", nil, body, &out)
	return out, err
}

// TestWebhook enqueues a test delivery and makes one bounded
// attempt now; it returns {"delivery": {...}} (failures stay
// queued). On an enabled endpoint this is a real delivery
// attempt to the configured URL.
func (c *Client) TestWebhook(ctx context.Context, webhookID any,
	adminPassword ...string) (map[string]any, error) {
	id, err := checkID(webhookID, "webhook id")
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if len(adminPassword) > 0 && adminPassword[0] != "" {
		body["admin_password"] = adminPassword[0]
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodPost,
		"/api/v1/webhooks/"+id+"/test", nil, body, &out)
	return out, err
}

// --- files ---------------------------------------------------------

// Server extension allowlist (storage.py); checked client-side so
// the error is clear before uploading bytes.
var allowedExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".webp": true, ".pdf": true, ".txt": true, ".csv": true,
	".md": true, ".zip": true, ".docx": true, ".xlsx": true,
}

var unsafeFilenameChars = regexp.MustCompile(`[\r\n"\\/]`)

// UploadFile uploads one file and returns the file record
// {id, ...}. Wire format (server contract, Task 35): raw bytes
// as the body of POST /api/v1/files?filename=<name> — NOT
// multipart. The server re-checks extension + magic bytes and
// quotas; the filename extension must be in the allowlist
// (png/jpg/gif/webp/pdf/txt/csv/md/zip/docx/xlsx).
func (c *Client) UploadFile(ctx context.Context, filename string,
	content []byte) (map[string]any, error) {
	safeName := strings.TrimSpace(unsafeFilenameChars.ReplaceAllString(filename, "_"))
	ext := strings.ToLower(path.Ext(safeName))
	if !allowedExts[ext] {
		return nil, validationErrorf(
			"filename extension %q allowed nahi hai; "+
				"chalega: png/jpg/jpeg/gif/webp/pdf/txt/csv/md/zip/docx/xlsx",
			ext)
	}
	params := url.Values{}
	params.Set("filename", safeName)
	raw, _, err := c.requestRaw(ctx, http.MethodPost, "/api/v1/files",
		params, bytes.NewReader(content), "application/octet-stream")
	if err != nil {
		return nil, err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.OK == nil || !*env.OK {
		return nil, &ProtocolError{&Error{
			MessageEn: "Upload response JSON envelope nahi hai",
		}}
	}
	c.captureAuth(env.Data)
	var data struct {
		File map[string]any `json:"file"`
	}
	dec := json.NewDecoder(bytes.NewReader(env.Data))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil || data.File == nil {
		var flat map[string]any
		dec = json.NewDecoder(bytes.NewReader(env.Data))
		dec.UseNumber()
		if err := dec.Decode(&flat); err != nil {
			return nil, &ProtocolError{&Error{
				MessageEn: "Upload data decode nahi hua",
			}}
		}
		return flat, nil
	}
	return data.File, nil
}

// UploadFileFromPath uploads a local file; filename defaults to
// the path's base name.
// maxUploadBytes mirrors the server per-file default (10 MiB).
const maxUploadBytes = 10 * 1024 * 1024

func (c *Client) UploadFileFromPath(ctx context.Context, filePath string) (map[string]any, error) {
	// Audit9 platform L7: size cap BEFORE reading the whole
	// file; bounded read too (file may grow after stat).
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxUploadBytes {
		return nil, validationErrorf(
			"file bahut badi hai (>%d bytes) / upload exceeds the %d-byte cap",
			maxUploadBytes, maxUploadBytes)
	}
	fh, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	content, err := io.ReadAll(io.LimitReader(fh, maxUploadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxUploadBytes {
		return nil, validationErrorf(
			"file bahut badi hai (>%d bytes) / upload exceeds the %d-byte cap",
			maxUploadBytes, maxUploadBytes)
	}
	return c.UploadFile(ctx, filepath.Base(filePath), content)
}

// FilePage is one ListFiles result. Total is nil until the
// server sends it (known gap, Task 35) — never faked.
type FilePage struct {
	Files  []map[string]any `json:"files"`
	Limit  *int             `json:"limit"`
	Offset *int             `json:"offset"`
	Total  *int             `json:"total"`
}

// ListFiles lists my files. limit 0 means 50.
func (c *Client) ListFiles(ctx context.Context, limit, offset int) (*FilePage, error) {
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > maxLimit {
		return nil, validationErrorf("limit 1..%d ho, mila %d", maxLimit, limit)
	}
	if offset < 0 {
		return nil, validationErrorf("offset negative nahi ho sakta")
	}
	params := url.Values{}
	params.Set("offset", strconv.Itoa(offset))
	params.Set("limit", strconv.Itoa(limit))
	var page FilePage
	if err := c.requestJSON(ctx, http.MethodGet, "/api/v1/files",
		params, nil, &page); err != nil {
		return nil, err
	}
	if page.Limit == nil {
		page.Limit = &limit
	}
	if page.Offset == nil {
		page.Offset = &offset
	}
	return &page, nil
}

// DownloadFile returns the raw bytes of one file.
func (c *Client) DownloadFile(ctx context.Context, fileID any) ([]byte, error) {
	id, err := checkID(fileID, "file id")
	if err != nil {
		return nil, err
	}
	raw, _, err := c.requestRaw(ctx, http.MethodGet,
		"/api/v1/files/"+id, nil, nil, "")
	return raw, err
}

// DownloadTo downloads into dest and returns the path written.
func (c *Client) DownloadTo(ctx context.Context, fileID any, dest string) (string, error) {
	content, err := c.DownloadFile(ctx, fileID)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(dest, content, 0o600); err != nil {
		return "", err
	}
	return dest, nil
}

// DeleteFile deletes one of my files.
func (c *Client) DeleteFile(ctx context.Context, fileID any) (map[string]any, error) {
	id, err := checkID(fileID, "file id")
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = c.requestJSON(ctx, http.MethodDelete, "/api/v1/files/"+id,
		nil, nil, &out)
	return out, err
}

// --- realtime (SSE) ------------------------------------------------

// Subscribe streams realtime events from
// GET /api/v1/events?table=<table> (server contract, Task 35;
// table is required — the server has no all-tables stream).
// Events are row.created / row.updated / row.deleted with
// Data = {"table": ..., "row": {...}}. Heartbeat comment frames
// are skipped. Cancel ctx to close the connection; the channel
// then closes. The stream is long-lived: the client's request
// timeout does not apply, ctx is the bound.
func (c *Client) Subscribe(ctx context.Context, table string) (<-chan Event, error) {
	if err := checkTable(table); err != nil {
		return nil, err
	}
	params := url.Values{}
	params.Set("table", table)
	req, err := c.newRequest(ctx, http.MethodGet, "/api/v1/events", params, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	// Long-lived stream: clone the client without the request
	// timeout so a slow dukaan day does not cut realtime.
	streamClient := *c.httpClient
	streamClient.Timeout = 0
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, &NetworkError{&Error{
			MessageEn: fmt.Sprintf(
				"GharBase server tak nahi pahunch paye / cannot reach %s: %v",
				c.baseURL, err),
			MessageHinglish: "GharBase server tak nahi pahunch paye. " +
				"Server chal raha hai kya, ye check karo.",
		}}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, redirectRefused(resp)
	}
	c.storeCookies(resp)
	if resp.StatusCode != http.StatusOK {
		raw, readErr := readCapped(resp.Body, resp.StatusCode)
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, redirectError(resp.StatusCode)
		}
		var env envelope
		_ = json.Unmarshal(raw, &env)
		return nil, errorFromEnvelope(
			resp.StatusCode, env.Error, resp.Header.Get("Retry-After"))
	}
	events := make(chan Event, 16)
	go func() {
		defer close(events)
		defer resp.Body.Close()
		parseSSE(ctx, resp.Body, events)
	}()
	return events, nil
}

// parseSSE parses an SSE byte stream (spec: fields, comments,
// multi-line data:, blank line dispatches; a trailing event
// without a final blank line is dropped). A line or event over
// the 1 MiB cap drops the stream (channel closes) instead of
// buffering without bound. retry: hints are clamped to
// 250ms..30s in Event.Retry.
func parseSSE(ctx context.Context, body io.Reader, out chan<- Event) {
	reader := bufio.NewReaderSize(body, 64*1024)
	name := "message"
	var dataLines []string
	id := ""
	var retry *int
	eventBytes := 0
	dispatch := func() bool {
		if len(dataLines) == 0 && name == "message" {
			return true
		}
		text := strings.Join(dataLines, "\n")
		var data any
		if text != "" {
			dec := json.NewDecoder(strings.NewReader(text))
			dec.UseNumber()
			if err := dec.Decode(&data); err != nil {
				data = text
			}
		}
		select {
		case out <- Event{Name: name, Data: data, ID: id, Retry: retry}:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for {
		rawLine, err := readLineCapped(reader)
		if len(rawLine) > maxSseBytes {
			return // oversize line: drop the stream
		}
		line := strings.TrimRight(rawLine, "\r\n")
		switch {
		case line == "":
			if !dispatch() {
				return
			}
			name, dataLines, retry, eventBytes = "message", nil, nil, 0
		case strings.HasPrefix(line, ":"):
			// heartbeat comment
		default:
			field, value, _ := strings.Cut(line, ":")
			value = strings.TrimPrefix(value, " ")
			eventBytes += len(value) + 1
			if eventBytes > maxSseBytes {
				return // oversize event: drop the stream
			}
			switch field {
			case "data":
				dataLines = append(dataLines, value)
			case "event":
				if value != "" {
					name = value
				} else {
					name = "message"
				}
			case "id":
				if !strings.ContainsRune(value, '\x00') {
					id = value
				}
			case "retry":
				retry = clampRetry(value)
			}
		}
		if err != nil {
			return
		}
	}
}

// readLineCapped reads one line, stopping just past the SSE cap
// so a never-ending line cannot grow memory without bound.
func readLineCapped(reader *bufio.Reader) (string, error) {
	var buf []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		buf = append(buf, fragment...)
		if len(buf) > maxSseBytes {
			return string(buf), err
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return string(buf), err
	}
}
