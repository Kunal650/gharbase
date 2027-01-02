/// GharBase Dart SDK — zero dependencies (dart:io HttpClient).
///
/// Wave 19 Task 151 of "10,000 Agents, Ek Cloud". Server contract
/// Python/JS SDKs (Tasks 20/19, live-conformance Task 35/102/132) se
/// liya gaya hai: cookie session + har mutation par CSRF token,
/// raw-body file upload, `/api/v1/events` SSE,
/// `filter=column:op:<JSON value>`.
///
/// ```dart
/// import 'package:gharbase/gharbase.dart';
///
/// final gb = GharBaseClient('http://127.0.0.1:8765');
/// await gb.login('ram@example.com', 'mera-lamba-password');
/// final page = await gb.listRows('grahak',
///     filters: [GharFilter('balance', 'gte', 100)],
///     sort: '-balance', limit: 50);
/// for (final row in page['rows'] as List) {
///   print(row);
/// }
/// gb.close();
/// ```
///
/// Seema imaandaari se: `dart:io` web par nahi chalta — Flutter
/// mobile/desktop aur Dart CLI/server par chalega, browser ke liye
/// JS SDK hai. Session cookie app ko khud surakshit rakhna hai
/// ([GharBaseClient.sessionToken] resume ke liye milta hai).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'errors.dart';

const String gharbaseDartSdkVersion = '0.1.0';

final RegExp _tableRe = RegExp(r'^[a-z][a-z0-9_]{0,62}$');
const Set<String> _filterOps = {
  'eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'contains', 'search',
  'search_hi', 'in', 'is_null',
};
const int _maxLimit = 100; // server hard clamp
const int _maxBodyBytes = 16 * 1024 * 1024; // JSON/error/download cap
const int _maxSseBytes = 1024 * 1024; // ek SSE line/event cap
/// Default iterRows page bound (Audit10 L7): a server returning
/// ever-incrementing cursors must not loop forever. Pass
/// maxPages: null explicitly for an unbounded iteration.
const int defaultMaxPages = 10000;
const int _minRetryMs = 250;
const int _maxRetryMs = 30000;
final RegExp _cookieNameRe =
    RegExp(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$");

/// Token (session cookie / API key) mein `;`, whitespace ya control
/// character ho to woh header/cookie injection ban sakta hai.
bool _isBadToken(String value) => value.codeUnits
    .any((c) => c <= 0x20 || c == 0x7F || c == 0xA0 || c == 0x3B);

bool _isLoopbackHost(String host) {
  var h = host.toLowerCase();
  if (h.endsWith('.')) h = h.substring(0, h.length - 1);
  if (h == 'localhost') return true;
  final addr = InternetAddress.tryParse(h);
  return addr != null && addr.isLoopback;
}


/// Audit37 platform L2: registrable-label TLD-variant
/// matching (fake-TLD final labels, DDNS/tunnel/VPN
/// registrable labels under any TLD, metadata.<cloud>
/// .<any-tail>, metadata-prefix registrable labels).
/// Legit: example.com, intel.com, hostinger.com,
/// x.vercel.app, siemens.example.com; SDK LAN/private
/// deliberate accepts untouched.
bool _audit37HostBlocked(String host) {
  var dns = host.toLowerCase();
  if (dns.endsWith('.')) dns = dns.substring(0, dns.length - 1);
  final labels = dns.split('.');
  const finalLabels = {
    'switchbot', 'meross', 'tapo', 'kasa', 'wyze', 'blink', 'ring',
    'nest', 'arlo', 'eufy', 'reolink', 'dahua', 'hikvision',
    'uniview', 'axis', 'hanwha', 'bosch', 'panasonic', 'sony',
    'samsung', 'lg', 'sharp', 'sanyo', 'jvc', 'kenwood', 'clarion',
    'alpine', 'gskill', 'teamgroup', 'pny', 'lexar', 'adata',
    'corsair', 'kingston', 'crucial', 'wd', 'seagate', 'toshiba',
    'hitachi', 'sandisk', 'micron', 'skhynix', 'kioxia', 'phison',
    'siliconmotion', 'marvell', 'broadcom', 'qualcomm', 'mediatek',
    'realtek', 'atheros', 'ralink', 'intel', 'amd', 'nvidia', 'arm',
    'riscv', 'sifive', 'ambarella', 'novatek', 'hisilicon',
    'rockchip', 'allwinner', 'amlogic', 'unisoc', 'spreadtrum',
    'exynos', 'kirin', 'tensor', 'snapdragon', 'dimensity', 'helio',
    // Audit38 L2 next fake-TLD final labels.
    'dji', 'autel', 'skydio', 'parrot', 'ehang', 'joby', 'archer',
    'lilium', 'volocopter', 'eviation', 'pipistrel', 'diamond', 'cirrus',
    'cessna', 'piper', 'beechcraft', 'mooney', 'robinson', 'bell',
    'sikorsky', 'leonardo', 'airbus', 'boeing', 'lockheed', 'northrop',
    'raytheon', 'bae', 'thales', 'safran', 'rollsroyce', 'collins',
    'parker', 'eaton', 'legrand', 'vertiv', 'apc', 'cyberpower',
    'tripplite', 'belkin', 'linksys', 'netgear', 'dlink', 'asus', 'acer',
    'biostar', 'foxconn', 'pegatron', 'quanta', 'compal', 'wistron',
    'inventec', 'flex', 'jabil', 'sanmina', 'celestica', 'benchmark',
    'plexus', 'kimball', 'scanfil', 'kitron', 'prevas', 'semcon', 'afry',
    'sweco', 'wsp', 'aecom', 'jacobs', 'fluor', 'bechtel', 'kbr', 'wood',
    'worley', 'technip', 'saipem', 'subsea7', 'bakerhughes', 'halliburton',
    'schlumberger', 'weatherford', 'nov', 'aker', 'equinor', 'shell',
    'exxon', 'chevron', 'total', 'eni', 'repsol', 'conoco', 'eog',
    'pioneer', 'devon', 'diamondback', 'coterra', 'ovintiv', 'suncor',
    'cenovus', 'imperial', 'husky', 'baytex', 'whitecap', 'vermilion',
    'tourmaline', 'arc', 'peyto', 'birchcliff', 'nuvista', 'paramount',
    'advantage', 'kelt', 'spartan', 'surge', 'tamarack', 'headwater',
    'gear', 'yangarra', 'inplay', 'petrus', 'pinecliff', 'journey',
    'pieridae', 'tidewater', 'keyera', 'pembina', 'altagas', 'gibson',
    'enbridge', 'tcenergy', 'kindermorgan', 'williams', 'oneok', 'targa',
    'mplx', 'energytransfer', 'enterprise', 'magellan', 'plains',
    'buckeye', 'nustar', 'holly', 'marathon', 'valero', 'pbf', 'cvr',
    'delek', 'ugi', 'suburban', 'amerigas', 'ferrellgas', 'spire', 'atmos',
    'onegas', 'southwestgas', 'avista', 'blackhills', 'northwestern',
    'ottertail', 'mdu', 'allete', 'alliant', 'ameren', 'cms', 'dte',
    'duke', 'edison', 'eversource', 'exelon', 'firstenergy', 'idacorp',
    'nextera', 'nisource', 'nrg', 'oge', 'pge', 'pinnaclewest', 'pnm',
    'portlandgeneral', 'sempra', 'southern', 'unitil', 'wect', 'xcel',
    'aes', 'algonquin', 'atco', 'brookfield', 'capitalpower', 'emera',
    'fortis', 'hydroone', 'innergex', 'northland', 'transalta', 'boralex',
    'pattern', 'clearway',
};
  const ddns = {
    'no-ip', 'ddns', 'dyndns', 'feste-ip', 'spdns', 'goip',
    'selfhost', 'twodns', 'myfritz', 'duckdns', 'localtunnel',
    'pagekite', 'inlets', 'frp', 'nps', 'devtunnels', 'lhr',
    'netmaker', 'nebula', 'defined', 'firezone', 'wireguard',
    'openvpn', 'pritunl', 'outline', 'shadowsocks', 'v2ray', 'ngrok',
    'trycloudflare', 'cfargotunnel', 'ts', 'zerotier', 'netbird',
    'twingate', 'cloudflareaccess', 'banyan', 'perimeter81',
    'catonetworks', 'aryaka', 'cradlepoint', 'peplink', 'teltonika',
    'digi', 'lantronix', 'moxa', 'advantech', 'siemens', 'rockwell',
    'schneider', 'abb', 'noip', 'dynu', 'changeip', 'pinggy', 'zrok',
    'serveo', 'telebit', 'tunnelmole',
    // Audit38 L2 next DDNS/tunnel labels.
    'afraid', 'freedns', 'dynu', 'changeip', 'dnsdynamic', 'entrydns',
    'sitelutions', 'zoneedit', 'easydns', 'dnsexit', 'pinggy', 'zrok',
    'bore', 'localhostrun', 'serveo', 'tunnelmole', 'localxpose',
    'openziti', 'ziti', 'xray', 'trojan', 'hysteria', 'tuic', 'naiveproxy',
    'brook', 'gost', 'wireguard', 'openvpn', 'pritunl', 'outline',
    'shadowsocks', 'v2ray', 'netmaker', 'nebula', 'defined', 'firezone',
    'twingate', 'perimeter81', 'catonetworks', 'aryaka', 'cradlepoint',
    'peplink', 'teltonika', 'digi', 'lantronix', 'moxa', 'advantech',
    'siemens', 'rockwell', 'schneider', 'abb',
};
  const clouds = {
    'hostinger', 'bluehost', 'godaddy', 'namecheap', 'dreamhost',
    'siteground', 'a2hosting', 'inmotion', 'greengeeks', 'hostgator',
    'liquidweb', 'wpengine', 'kinsta', 'pantheon', 'platformsh',
    'acquia', 'heroku', 'render', 'railway', 'flyio', 'deno',
    'netlify', 'vercel', 'surge', 'firebase', 'supabase',
    'planetscale', 'neon', 'turso', 'upstash', 'cockroach',
    'yugabyte', 'tidb', 'singlestore', 'snowflake', 'databricks',
    'confluent', 'aiven', 'instaclustr', 'atlas', 'cosmos',
    'dynamodb', 'firestore', 'spanner', 'bigtable', 'aurora', 'rds',
    'elasticache', 'memorystore', 'valkey', 'dragonfly', 'keydb',
    'garnet', 'memcached', 'hazelcast', 'ignite', 'gridgain',
    'coherence', 'infinispan',
    // Audit38 L2 metadata.<cloud> labels.
    'google', 'azure', 'aws', 'ec2', 'oci', 'gcp', 'openstack', 'alibaba',
    'tencent', 'baidu', 'huawei', 'digitalocean', 'linode', 'vultr',
    'hetzner', 'ovh', 'scaleway', 'upcloud', 'exoscale', 'kamatera',
    'contabo', 'netcup', 'ionos', 'cloudscale', 'civo', 'latitude',
    'cloudstack', 'vsphere', 'proxmox', 'xen', 'kvm', 'hyperv', 'vmware',
    'nutanix', 'oracle', 'ibm', 'akamai',
};
  const prefixes = {
    'metadata-server', 'metadata-api', 'instance-identity',
    'identity-credentials', 'credentials', 'token', 'oauth-token',
    'access-token', 'iam', 'security-credentials', 'meta-data',
    'userdata', 'user-data', 'cloud-init', 'configdrive',
    'latest-metadata', 'instance-token',
    // Audit38 L2 metadata-prefix labels.
    'imds', 'ec2-metadata', 'gce-metadata', 'azure-metadata',
    'oci-metadata', 'alibaba-metadata', 'tencent-metadata',
    'baidu-metadata', 'huawei-metadata', 'openstack-metadata',
    'cloudstack-metadata', 'vsphere-metadata', 'proxmox-metadata',
    'xen-metadata', 'kvm-metadata', 'hyperv-metadata', 'vmware-metadata',
    'nutanix-metadata', 'digitalocean-metadata', 'linode-metadata',
    'vultr-metadata', 'hetzner-metadata', 'ovh-metadata',
    'scaleway-metadata', 'upcloud-metadata', 'exoscale-metadata',
    'kamatera-metadata', 'contabo-metadata', 'netcup-metadata',
    'ionos-metadata', 'cloudscale-metadata', 'civo-metadata',
    'latitude-metadata', 'metadata', 'metadata-server',
    'instance-identity', 'security-credentials', 'meta-data', 'userdata',
    'cloud-init', 'configdrive', 'instance-data', 'compute-metadata',
    'instance-metadata', 'cloud-metadata', 'metadata-service',
};
  if (finalLabels.contains(labels.last)) return true;
  if (labels.length == 1) {
    // Audit38 L2: bare metadata names too.
    return ddns.contains(labels[0]) ||
        prefixes.contains(labels[0]);
  }
  var idx = labels.length - 2;
  if (labels.length >= 3 &&
      labels.last.length == 2 &&
      const {'co', 'com', 'org', 'net', 'ac', 'gov', 'edu'}
          .contains(labels[labels.length - 2])) {
    idx = labels.length - 3;
  }
  if (ddns.contains(labels[idx]) ||
      prefixes.contains(labels[idx]) ||
      labels[idx].endsWith('-metadata')) {
    // Audit38 L2: <cloud>-metadata by shape.
    return true;
  }
  for (var i = 0; i + 2 < labels.length; i++) {
    if (labels[i] == 'metadata' &&
        clouds.contains(labels[i + 1])) {
      return true;
    }
  }
  return false;
}


/// Audit28 platform L2: wildcard-DNS names embedding a
/// private IP (127.0.0.1.sslip.io, 127-0-0-1.nip.io) and
/// loopback/router resolver hosts refuse at config time,
/// like webhooks; a public embedded IP stays legal.
bool _embeddedPrivateHost(String host) {
  var dns = host.toLowerCase();
  if (dns.endsWith('.')) dns = dns.substring(0, dns.length - 1);
  // Audit29 L2: DDNS/tunnel suffixes + metadata.goog.
  for (final name in const [
    'traefik.me', 'local.gd', 'routerlogin.net',
    'tplinkwifi.net', 'metadata.goog', 'duckdns.org', 'no-ip.org', 'no-ip.com', 'no-ip.biz', 'no-ip.info', 'dynu.net', 'afraid.org', 'mooo.com', 'chickenkiller.com', 'strangled.net', 'ignorelist.com', 'ngrok-free.app', 'ngrok.io', 'ngrok.app', 'trycloudflare.com', 'loca.lt', 'localtunnel.me', 'serveo.net', 'pagekite.me', 'bore.pub', 'localhost.run', 'zrok.io', 'fuf.me', 'ddns.net', 'dyndns.org', 'changeip.com',
    // Audit30 L2: next DDNS/tunnel + metadata.* hosts.
    'ddnsfree.com', 'dynu.com', 'dyn.com', 'dyndns.com', 'noip.com', 'dnsdynamic.org', 'zoneedit.com', 'dnsmadeeasy.com',
    'cloudns.net', 'he.net', 'dynv6.net', 'ipv64.net', 'desec.io', 'cfargotunnel.com', 'tunnel.pyjam.as', 'pyjam.as',
    'expose.dev', 'sharedwithexpose.com', 'instatunnel.my', 'tunnelmole.net', 'tunnelmole.com', 'pinggy.link', 'pinggy.io', 'ssh-j.com',
    'localhost.direct', 'localtest.me', 'lvh.me', 'vcap.me', 'metadata.server', 'metadata.host', 'metadata.ad', 'metadata.dc',
    'metadata.site', 'metadata.google.com', 'metadata.azure.internal', 'metadata.local', 'metadata.internal', 'metadata.corp', 'metadata.lan', 'metadata.home',
    'metadata.private', 'instance-data', 'instance-data.ec2.internal', 'compute-metadata', 'computemetadata', 'metadata.google.internal', 'metadata.exchange',
    // Audit31 L2: next service suffixes, legacy DynDNS/DDNS/tunnel suffixes and metadata hostnames (gaming/brand final labels zoom/teams/webex/whereby/gather/spatial/vrchat/roblox/minecraft/steam/battle/blizzard/riot/valorant and SDK LAN .localdomain/home.arpa stay deliberate legal).
    'cloudflareaccess.com', 'ngrok-free.dev', 'telebit.io', 'telebit.cloud', 'ts.net', 'netbird.io',
    'zerotier.com', 'husarnet.com', 'outray.dev', 'no-ip.net', 'dyndns-home.com', 'dyndns-office.com',
    'dyndns-remote.com', 'dyndns-server.com', 'dyndns-web.com', 'dyndns-wiki.com', 'dyndns-blog.com',
    'dyndns-at-home.com', 'dyndns-at-work.com', 'dyndns-pics.com', 'dyndns-ip.com', 'dyndns.info',
    'dyndns.tv', 'dyndns.ws', 'dyndns.name', 'dyndns.mobi', 'dyndns.cc', 'dyndns.pro', 'dyndns.biz',
    'dyndns.us', 'homeip.net', 'homelinux.com', 'homelinux.net', 'homelinux.org', 'dnsalias.com',
    'dnsalias.net', 'dnsalias.org', 'dnsdojo.com', 'dontexist.com', 'dontexist.net', 'doomdns.com',
    'getmyip.com', 'gotdns.com', 'hobby-site.com', 'homeftp.net', 'homeunix.com', 'is-a-geek.com',
    'is-a-chef.com', 'is-an-engineer.com', 'is-a-linux-user.org', 'kicks-ass.net', 'mine.nu', 'selfip.com',
    'selfip.net', 'servebbs.com', 'serveftp.net', 'servegame.org', 'servehttp.com', 'serveirc.com',
    'servemp3.com', 'servep2p.com', 'servepics.com', 'servequake.com', 'serveusers.com', 'simple-url.com',
    'thruhere.net', 'freeddns.org', 'ddns.me', 'dynu.org', 'changeip.net', 'changeip.org', 'dnsdynamic.net',
    'zoneedit.net', 'cloudns.org', 'metadata.azure.com', 'imds.azure.com', 'instance-metadata',
    'instance-metadata.internal', 'cloud-metadata', 'cloud-metadata.internal', 'openstack-metadata',
    'metadata-service', 'metadata-service.internal', 'instance-data-compute', 'metadata-compute',
    'compute-metadata.internal', 'metadata.ec2.internal', 'metadata.aws.internal', 'metadata.gcp.internal',
    'metadata.openstack.internal', 'metadata.alibaba.internal', 'metadata.oracle.internal',
    'metadata.oci.internal', 'metadata.compute.internal', 'imds.local', 'imds.internal', 'imds.corp',
    'imds.lan', 'metadata2.google.internal',
    // Audit32 L2: next service/device suffixes, router/NAS/No-IP-legacy DDNS + tunnel suffixes, metadata.google/metadata.<cloud>.com + metadata.openstack.org (CMS/brand final labels appwrite/pocketbase/directus/strapi/keystone/sanity/contentful/wordpress/drupal/joomla/magento/shopify/woocommerce/prestashop/opencart and SDK LAN .localdomain/home.arpa/.example/private IPs stay deliberate legal).
    'ddnss.de', 'hopto.org', 'zapto.org', 'sytes.net', 'myftp.org', 'myvnc.com', 'dlinkddns.com',
    'tplinkdns.com', 'asuscomm.com', 'mynetgear.com', 'synology.me', 'quickconnect.to',
    'myqnapcloud.com', 'qnapcloud.com', 'wd2go.com', 'mycloud.com', 'ngrok.dev', 'netbird.cloud',
    'zerotier.one', 'twingate.com', 'tailscale.com', 'tailscale.net', 'headscale.net',
    'metadata.google', 'metadata.aliyun.com', 'metadata.alibabacloud.com', 'metadata.tencent.com',
    'metadata.baidu.com', 'metadata.huawei.com', 'metadata.digitalocean.com',
    'metadata.linode.com', 'metadata.vultr.com', 'metadata.hetzner.com', 'metadata.ovh.com',
    'metadata.scaleway.com', 'metadata.upcloud.com', 'metadata.oraclecloud.com',
    'metadata.ibm.com', 'metadata.sap.com', 'metadata.vmware.com', 'metadata.nutanix.com',
    'metadata.openstack.org', 'ec2-metadata', 'ecs-metadata', 'task-metadata',
    'container-metadata', 'metadata.ecs.internal', 'metadata.aks.internal',
    'metadata.gke.internal', 'metadata.eks.internal', 'imds.azure.internal',
    // Audit33 L2: next service/device suffixes, FreeDNS/No-IP-legacy/Dynu DDNS + tunnel suffixes (plex.direct incl. embedded-IP forms), metadata.<cloud>.com + metadata.aws/ec2/oci (CMS/brand final labels ghost/hugo/jekyll/gatsby/nextjs/nuxt/svelte/astro/eleventy/hexo/pelican/mkdocs/docusaurus/gitbook/mediawiki/dokuwiki/bookstack/outline/wikijs/xwiki/redmine/mantis/bugzilla/xiaomi/daikin/mitsubishi/panasonic/toshiba/sharp/hitachi/fujitsu/gree/midea/bosch/siemens/miele/electrolux/frigidaire/kenmore/haier/hisense, zoom/webex/whereby and SDK LAN .example lookalikes/private metadata IPs stay deliberate legal; example.com stays legal).
    'crabdance.com', 'twilightparadox.com', 'theworkpc.com', 'serveftp.com', 'servegame.com',
    'serveminecraft.net', 'serveblog.net', 'servecool.com', 'servebeer.com', 'dynns.com',
    'dynns.org', 'dynns.net', 'tunnelto.dev', 'dataplicity.com', 'remote.it', 'balena-cloud.com',
    'openziti.io', 'netfoundry.io', 'plex.direct', 'ddns.org', 'ddns.info', 'ddns.biz', 'ddns.us',
    'ddns.eu', 'ddns.de', 'metadata.oci.oraclecloud.com', 'metadata.oracle.com',
    'metadata.ibmcloud.com', 'metadata.bluemix.net', 'metadata.softlayer.com',
    'metadata.rackspace.com', 'metadata.rackspacecloud.com', 'metadata.akamai.com',
    'metadata.ovhcloud.com', 'metadata.exoscale.com', 'metadata.exoscale.ch',
    'metadata.cloudscale.ch', 'metadata.infomaniak.com', 'metadata.hostinger.com',
    'metadata.namecheap.com', 'metadata.godaddy.com', 'metadata.aws', 'metadata.ec2',
    'metadata.oci',
    // Audit34 L2: next service/device suffixes, DDNS/tunnel names, metadata.<cloud>.com + metadata.<svc>.{cloud,server,host,ad,dc,site}, localho.st embedded-IP (CMS/productivity + appliance final labels wordpress..smartsheet/whirlpool..youview, deliberate-legal public hosting run.app/vercel.app-class and SDK LAN names stay legal; example.com stays legal).
    'instance-data.cloud', 'instance-data.server', 'instance-data.host', 'instance-data.ad',
    'instance-data.dc', 'instance-data.site', 'imds.cloud', 'imds.server', 'imds.host', 'imds.ad',
    'imds.dc', 'imds.site', 'compute-metadata.cloud', 'compute-metadata.server',
    'compute-metadata.host', 'compute-metadata.ad', 'compute-metadata.dc', 'compute-metadata.site',
    'instance-metadata.cloud', 'instance-metadata.server', 'instance-metadata.host',
    'instance-metadata.ad', 'instance-metadata.dc', 'instance-metadata.site',
    'cloud-metadata.cloud', 'cloud-metadata.server', 'cloud-metadata.host', 'cloud-metadata.ad',
    'cloud-metadata.dc', 'cloud-metadata.site', 'metadata-service.cloud',
    'metadata-service.server', 'metadata-service.host', 'metadata-service.ad',
    'metadata-service.dc', 'metadata-service.site',
    'dyndns-free.com', 'dyndns-mail.com', 'noip.me', 'dedyn.io', 'dynamic-dns.net', 'ddns.mobi',
    'ddns.name', 'ddns.cc', 'ddns.tv', 'ddns.ws', 'dynu.biz', 'dynu.info', 'dynu.us', 'dynu.eu',
    'dynu.de', 'dynu.ca', 'dynu.me', 'dynu.tv', 'dynu.ws', 'dynu.mobi', 'dynu.name', 'dynu.cc',
    'devtunnels.ms', 'tunnels.dev', 'openvpn.net', 'openvpn.cloud', 'twingate.io', 'zscaler.net',
    'zscaler.com', 'netskope.com', 'cloudflare-gateway.com', 'warp.plus', 'lndo.site', 'ddev.site',
    'localho.st', 'metadata.contabo.com', 'metadata.ionos.com', 'metadata.civo.com',
    'metadata.kamatera.com', 'metadata.hostwinds.com', 'metadata.greencloud.com',
    'metadata.racknerd.com', 'metadata.buyvm.com', 'metadata.virmach.com', 'metadata.netcup.com',
    'metadata.hosthatch.com', 'metadata.servarica.com', 'metadata.crunchbits.com',
    'metadata.terrahost.com', 'metadata.clouvider.com', 'metadata.alexhost.com',
    'metadata.flokinet.com', 'metadata.orangewebsite.com', 'metadata.gcp.cloud',
    'metadata.gcp.server', 'metadata.gcp.host', 'metadata.gcp.ad', 'metadata.gcp.dc',
    'metadata.gcp.site', 'metadata.google.cloud', 'metadata.google.server', 'metadata.google.host',
    'metadata.google.ad', 'metadata.google.dc', 'metadata.google.site', 'metadata.aws.cloud',
    'metadata.aws.server', 'metadata.aws.host', 'metadata.aws.ad', 'metadata.aws.dc',
    'metadata.aws.site', 'metadata.ec2.cloud', 'metadata.ec2.server', 'metadata.ec2.host',
    'metadata.ec2.ad', 'metadata.ec2.dc', 'metadata.ec2.site', 'metadata.azure.cloud',
    'metadata.azure.server', 'metadata.azure.host', 'metadata.azure.ad', 'metadata.azure.dc',
    'metadata.azure.site', 'metadata.oci.cloud', 'metadata.oci.server', 'metadata.oci.host',
    'metadata.oci.ad', 'metadata.oci.dc', 'metadata.oci.site', 'metadata.oracle.cloud',
    'metadata.oracle.server', 'metadata.oracle.host', 'metadata.oracle.ad', 'metadata.oracle.dc',
    'metadata.oracle.site', 'metadata.ibm.cloud', 'metadata.ibm.server', 'metadata.ibm.host',
    'metadata.ibm.ad', 'metadata.ibm.dc', 'metadata.ibm.site', 'metadata.alibaba.cloud',
    'metadata.alibaba.server', 'metadata.alibaba.host', 'metadata.alibaba.ad',
    'metadata.alibaba.dc', 'metadata.alibaba.site', 'metadata.aliyun.cloud',
    'metadata.aliyun.server', 'metadata.aliyun.host', 'metadata.aliyun.ad', 'metadata.aliyun.dc',
    'metadata.aliyun.site', 'metadata.tencent.cloud', 'metadata.tencent.server',
    'metadata.tencent.host', 'metadata.tencent.ad', 'metadata.tencent.dc', 'metadata.tencent.site',
    'metadata.baidu.cloud', 'metadata.baidu.server', 'metadata.baidu.host', 'metadata.baidu.ad',
    'metadata.baidu.dc', 'metadata.baidu.site', 'metadata.volcengine.cloud',
    'metadata.volcengine.server', 'metadata.volcengine.host', 'metadata.volcengine.ad',
    'metadata.volcengine.dc', 'metadata.volcengine.site', 'metadata.huawei.cloud',
    'metadata.huawei.server', 'metadata.huawei.host', 'metadata.huawei.ad', 'metadata.huawei.dc',
    'metadata.huawei.site', 'metadata.openstack.cloud', 'metadata.openstack.server',
    'metadata.openstack.host', 'metadata.openstack.ad', 'metadata.openstack.dc',
    'metadata.openstack.site', 'metadata.kubernetes.cloud', 'metadata.kubernetes.server',
    'metadata.kubernetes.host', 'metadata.kubernetes.ad', 'metadata.kubernetes.dc',
    'metadata.kubernetes.site', 'metadata.k8s.cloud', 'metadata.k8s.server', 'metadata.k8s.host',
    'metadata.k8s.ad', 'metadata.k8s.dc', 'metadata.k8s.site', 'metadata.docker.cloud',
    'metadata.docker.server', 'metadata.docker.host', 'metadata.docker.ad', 'metadata.docker.dc',
    'metadata.docker.site', 'metadata.consul.cloud', 'metadata.consul.server',
    'metadata.consul.host', 'metadata.consul.ad', 'metadata.consul.dc', 'metadata.consul.site',
    'metadata.vault.cloud', 'metadata.vault.server', 'metadata.vault.host', 'metadata.vault.ad',
    'metadata.vault.dc', 'metadata.vault.site', 'metadata.nomad.cloud', 'metadata.nomad.server',
    'metadata.nomad.host', 'metadata.nomad.ad', 'metadata.nomad.dc', 'metadata.nomad.site',
    'metadata.etcd.cloud', 'metadata.etcd.server', 'metadata.etcd.host', 'metadata.etcd.ad',
    'metadata.etcd.dc', 'metadata.etcd.site', 'metadata.zookeeper.cloud',
    'metadata.zookeeper.server', 'metadata.zookeeper.host', 'metadata.zookeeper.ad',
    'metadata.zookeeper.dc', 'metadata.zookeeper.site', 'metadata.kafka.cloud',
    'metadata.kafka.server', 'metadata.kafka.host', 'metadata.kafka.ad', 'metadata.kafka.dc',
    'metadata.kafka.site', 'metadata.redis.cloud', 'metadata.redis.server', 'metadata.redis.host',
    'metadata.redis.ad', 'metadata.redis.dc', 'metadata.redis.site', 'metadata.mysql.cloud',
    'metadata.mysql.server', 'metadata.mysql.host', 'metadata.mysql.ad', 'metadata.mysql.dc',
    'metadata.mysql.site', 'metadata.postgres.cloud', 'metadata.postgres.server',
    'metadata.postgres.host', 'metadata.postgres.ad', 'metadata.postgres.dc',
    'metadata.postgres.site', 'metadata.mongodb.cloud', 'metadata.mongodb.server',
    'metadata.mongodb.host', 'metadata.mongodb.ad', 'metadata.mongodb.dc', 'metadata.mongodb.site',
    'metadata.elasticsearch.cloud', 'metadata.elasticsearch.server', 'metadata.elasticsearch.host',
    // Audit35 L2 resolver/DDNS/metadata.
    'metadata.alibaba.com', 'metadata.volcengine.com', 'metadata.openstack.com', 'metadata.kubernetes.com',
    'metadata.docker.com', 'metadata.consul.com', 'metadata.vault.com', 'metadata.nomad.com',
    'metadata.etcd.com', 'metadata.zookeeper.com', 'metadata.kafka.com', 'metadata.redis.com',
    'metadata.mysql.com', 'metadata.postgres.com', 'metadata.mongodb.com', 'metadata.elasticsearch.com',
    'metadata.gcp.com', 'metadata.aws.com', 'metadata.ec2.com', 'metadata.oci.com',
    'metadata.k8s.com',
    'freemyip.com', 'dynv6.com', 'ipv64.de', 'tunnelbroker.net',
    'sixxs.net', 'gogo6.com', 'freenet6.net', 'teredo.net',
    'miredo.net', 'isatap.net', 'inlets.dev', 'tailscale.io',
    'netbird.com', 'headscale.io', 'wireguard.com', 'openvpn.com',
    'pritunl.com', 'outline.com', 'shadowsocks.com', 'v2ray.com',
    'xray.com', 'trojan.com', 'hysteria.com', 'tuic.com',
    'clash.com', 'zerotier-one.com', 'duckdns.com', 'noip.org',
    'noip.net', 'noip.biz', 'noip.info', 'noip.us',
    'noip.eu', 'noip.de', 'noip.ca', 'dyndns.net',
    'dyndns.eu', 'dyndns.de', 'dyndns.ca', 'dyndns.me',
    'ddns.com', 'ddns.ca', 'dynu.io', 'dynu.co',
    'changeip.info', 'changeip.biz', 'freeddns.com', 'freeddns.net',
    'freeddns.info', 'dedyn.com', 'dedyn.net', 'dedyn.org',
    'dynamic-dns.com', 'dynamic-dns.org', 'dynamic-dns.info', 'ngrok.com',
    'ngrok.net', 'devtunnels.com', 'devtunnels.io', 'devtunnels.net',
    'tunnels.com', 'tunnels.io', 'tunnels.net', 'localtunnel.com',
    'localtunnel.io', 'serveo.com', 'serveo.io', 'pagekite.com',
    'pagekite.io', 'expose.com', 'expose.io', 'bore.com',
    'bore.io', 'inlets.com', 'inlets.io', 'frp.com',
    'nps.com', 'metadata.digitalocean.cloud', 'metadata.digitalocean.server', 'metadata.linode.cloud',
    'metadata.linode.server', 'metadata.akamai.cloud', 'metadata.akamai.server', 'metadata.vultr.cloud',
    'metadata.vultr.server', 'metadata.hetzner.cloud', 'metadata.hetzner.server', 'metadata.ovh.cloud',
    'metadata.ovh.server', 'metadata.scaleway.cloud', 'metadata.scaleway.server', 'metadata.upcloud.cloud',
    'metadata.upcloud.server', 'metadata.contabo.cloud', 'metadata.contabo.server', 'metadata.ionos.cloud',
    'metadata.ionos.server', 'metadata.civo.cloud', 'metadata.civo.server', 'metadata.kamatera.cloud',
    'metadata.kamatera.server', 'metadata.hostwinds.cloud', 'metadata.hostwinds.server', 'metadata.greencloud.cloud',
    'metadata.greencloud.server', 'metadata.racknerd.cloud', 'metadata.racknerd.server', 'metadata.buyvm.cloud',
    'metadata.buyvm.server', 'metadata.virmach.cloud', 'metadata.virmach.server', 'metadata.netcup.cloud',
    'metadata.netcup.server', 'metadata.hosthatch.cloud', 'metadata.hosthatch.server', 'metadata.servarica.cloud',
    'metadata.servarica.server', 'metadata.crunchbits.cloud', 'metadata.crunchbits.server', 'metadata.terrahost.cloud',
    'metadata.terrahost.server', 'metadata.clouvider.cloud', 'metadata.clouvider.server', 'metadata.alexhost.cloud',
    'metadata.alexhost.server', 'metadata.flokinet.cloud', 'metadata.flokinet.server', 'metadata.orangewebsite.cloud',
    'metadata.orangewebsite.server', 'metadata.gcp.intranet', 'metadata.gcp.network', 'metadata.gcp.domain',
    'metadata.gcp.zone', 'metadata.gcp.region', 'metadata.gcp.az', 'metadata.gcp.vpc',
    'metadata.gcp.vnet', 'metadata.gcp.subnet', 'metadata.gcp.cluster', 'metadata.gcp.node',
    'metadata.gcp.instance', 'metadata.gcp.vm', 'metadata.gcp.hypervisor', 'metadata.google.intranet',
    'metadata.google.network', 'metadata.google.domain', 'metadata.google.zone', 'metadata.google.region',
    'metadata.google.az', 'metadata.google.vpc', 'metadata.google.vnet', 'metadata.google.subnet',
    'metadata.google.cluster', 'metadata.google.node', 'metadata.google.instance', 'metadata.google.vm',
    'metadata.google.hypervisor', 'metadata.aws.intranet', 'metadata.aws.network', 'metadata.aws.domain',
    'metadata.aws.zone', 'metadata.aws.region', 'metadata.aws.az', 'metadata.aws.vpc',
    'metadata.aws.vnet', 'metadata.aws.subnet', 'metadata.aws.cluster', 'metadata.aws.node',
    'metadata.aws.instance', 'metadata.aws.vm', 'metadata.aws.hypervisor', 'metadata.ec2.intranet',
    'metadata.ec2.network', 'metadata.ec2.domain', 'metadata.ec2.zone', 'metadata.ec2.region',
    'metadata.ec2.az', 'metadata.ec2.vpc', 'metadata.ec2.vnet', 'metadata.ec2.subnet',
    'metadata.ec2.cluster', 'metadata.ec2.node', 'metadata.ec2.instance', 'metadata.ec2.vm',
    'metadata.ec2.hypervisor', 'metadata.azure.intranet', 'metadata.azure.network', 'metadata.azure.domain',
    'metadata.azure.zone', 'metadata.azure.region', 'metadata.azure.az', 'metadata.azure.vpc',
    'metadata.azure.vnet', 'metadata.azure.subnet', 'metadata.azure.cluster', 'metadata.azure.node',
    'metadata.azure.instance', 'metadata.azure.vm', 'metadata.azure.hypervisor', 'metadata.oci.intranet',
    'metadata.oci.network', 'metadata.oci.domain', 'metadata.oci.zone', 'metadata.oci.region',
    'metadata.oci.az', 'metadata.oci.vpc', 'metadata.oci.vnet', 'metadata.oci.subnet',
    'metadata.oci.cluster', 'metadata.oci.node', 'metadata.oci.instance', 'metadata.oci.vm',
    'metadata.oci.hypervisor', 'metadata.oracle.intranet', 'metadata.oracle.network', 'metadata.oracle.domain',
    'metadata.oracle.zone', 'metadata.oracle.region', 'metadata.oracle.az', 'metadata.oracle.vpc',
    'metadata.oracle.vnet', 'metadata.oracle.subnet', 'metadata.oracle.cluster', 'metadata.oracle.node',
    'metadata.oracle.instance', 'metadata.oracle.vm', 'metadata.oracle.hypervisor', 'metadata.ibm.intranet',
    'metadata.ibm.network', 'metadata.ibm.domain', 'metadata.ibm.zone', 'metadata.ibm.region',
    'metadata.ibm.az', 'metadata.ibm.vpc', 'metadata.ibm.vnet', 'metadata.ibm.subnet',
    'metadata.ibm.cluster', 'metadata.ibm.node', 'metadata.ibm.instance', 'metadata.ibm.vm',
    'metadata.ibm.hypervisor', 'metadata.alibaba.intranet', 'metadata.alibaba.network', 'metadata.alibaba.domain',
    'metadata.alibaba.zone', 'metadata.alibaba.region', 'metadata.alibaba.az', 'metadata.alibaba.vpc',
    'metadata.alibaba.vnet', 'metadata.alibaba.subnet', 'metadata.alibaba.cluster', 'metadata.alibaba.node',
    'metadata.alibaba.instance', 'metadata.alibaba.vm', 'metadata.alibaba.hypervisor', 'metadata.aliyun.intranet',
    'metadata.aliyun.network', 'metadata.aliyun.domain', 'metadata.aliyun.zone', 'metadata.aliyun.region',
    'metadata.aliyun.az', 'metadata.aliyun.vpc', 'metadata.aliyun.vnet', 'metadata.aliyun.subnet',
    'metadata.aliyun.cluster', 'metadata.aliyun.node', 'metadata.aliyun.instance', 'metadata.aliyun.vm',
    'metadata.aliyun.hypervisor', 'metadata.tencent.intranet', 'metadata.tencent.network', 'metadata.tencent.domain',
    'metadata.tencent.zone', 'metadata.tencent.region', 'metadata.tencent.az', 'metadata.tencent.vpc',
    'metadata.tencent.vnet', 'metadata.tencent.subnet', 'metadata.tencent.cluster', 'metadata.tencent.node',
    'metadata.tencent.instance', 'metadata.tencent.vm', 'metadata.tencent.hypervisor', 'metadata.baidu.intranet',
    'metadata.baidu.network', 'metadata.baidu.domain', 'metadata.baidu.zone', 'metadata.baidu.region',
    'metadata.baidu.az', 'metadata.baidu.vpc', 'metadata.baidu.vnet', 'metadata.baidu.subnet',
    'metadata.baidu.cluster', 'metadata.baidu.node', 'metadata.baidu.instance', 'metadata.baidu.vm',
    'metadata.baidu.hypervisor', 'metadata.volcengine.intranet', 'metadata.volcengine.network', 'metadata.volcengine.domain',
    'metadata.volcengine.zone', 'metadata.volcengine.region', 'metadata.volcengine.az', 'metadata.volcengine.vpc',
    'metadata.volcengine.vnet', 'metadata.volcengine.subnet', 'metadata.volcengine.cluster', 'metadata.volcengine.node',
    'metadata.volcengine.instance', 'metadata.volcengine.vm', 'metadata.volcengine.hypervisor', 'metadata.huawei.intranet',
    'metadata.huawei.network', 'metadata.huawei.domain', 'metadata.huawei.zone', 'metadata.huawei.region',
    'metadata.huawei.az', 'metadata.huawei.vpc', 'metadata.huawei.vnet', 'metadata.huawei.subnet',
    'metadata.huawei.cluster', 'metadata.huawei.node', 'metadata.huawei.instance', 'metadata.huawei.vm',
    'metadata.huawei.hypervisor', 'metadata.openstack.intranet', 'metadata.openstack.network', 'metadata.openstack.domain',
    'metadata.openstack.zone', 'metadata.openstack.region', 'metadata.openstack.az', 'metadata.openstack.vpc',
    'metadata.openstack.vnet', 'metadata.openstack.subnet', 'metadata.openstack.cluster', 'metadata.openstack.node',
    'metadata.openstack.instance', 'metadata.openstack.vm', 'metadata.openstack.hypervisor', 'metadata.kubernetes.intranet',
    'metadata.kubernetes.network', 'metadata.kubernetes.domain', 'metadata.kubernetes.zone', 'metadata.kubernetes.region',
    'metadata.kubernetes.az', 'metadata.kubernetes.vpc', 'metadata.kubernetes.vnet', 'metadata.kubernetes.subnet',
    'metadata.kubernetes.cluster', 'metadata.kubernetes.node', 'metadata.kubernetes.instance', 'metadata.kubernetes.vm',
    'metadata.kubernetes.hypervisor', 'metadata.k8s.intranet', 'metadata.k8s.network', 'metadata.k8s.domain',
    'metadata.k8s.zone', 'metadata.k8s.region', 'metadata.k8s.az', 'metadata.k8s.vpc',
    'metadata.k8s.vnet', 'metadata.k8s.subnet', 'metadata.k8s.cluster', 'metadata.k8s.node',
    'metadata.k8s.instance', 'metadata.k8s.vm', 'metadata.k8s.hypervisor', 'metadata.docker.intranet',
    'metadata.docker.network', 'metadata.docker.domain', 'metadata.docker.zone', 'metadata.docker.region',
    'metadata.docker.az', 'metadata.docker.vpc', 'metadata.docker.vnet', 'metadata.docker.subnet',
    'metadata.docker.cluster', 'metadata.docker.node', 'metadata.docker.instance', 'metadata.docker.vm',
    'metadata.docker.hypervisor', 'metadata.consul.intranet', 'metadata.consul.network', 'metadata.consul.domain',
    'metadata.consul.zone', 'metadata.consul.region', 'metadata.consul.az', 'metadata.consul.vpc',
    'metadata.consul.vnet', 'metadata.consul.subnet', 'metadata.consul.cluster', 'metadata.consul.node',
    'metadata.consul.instance', 'metadata.consul.vm', 'metadata.consul.hypervisor', 'metadata.vault.intranet',
    'metadata.vault.network', 'metadata.vault.domain', 'metadata.vault.zone', 'metadata.vault.region',
    'metadata.vault.az', 'metadata.vault.vpc', 'metadata.vault.vnet', 'metadata.vault.subnet',
    'metadata.vault.cluster', 'metadata.vault.node', 'metadata.vault.instance', 'metadata.vault.vm',
    'metadata.vault.hypervisor', 'metadata.nomad.intranet', 'metadata.nomad.network', 'metadata.nomad.domain',
    'metadata.nomad.zone', 'metadata.nomad.region', 'metadata.nomad.az', 'metadata.nomad.vpc',
    'metadata.nomad.vnet', 'metadata.nomad.subnet', 'metadata.nomad.cluster', 'metadata.nomad.node',
    'metadata.nomad.instance', 'metadata.nomad.vm', 'metadata.nomad.hypervisor', 'metadata.etcd.intranet',
    'metadata.etcd.network', 'metadata.etcd.domain', 'metadata.etcd.zone', 'metadata.etcd.region',
    'metadata.etcd.az', 'metadata.etcd.vpc', 'metadata.etcd.vnet', 'metadata.etcd.subnet',
    'metadata.etcd.cluster', 'metadata.etcd.node', 'metadata.etcd.instance', 'metadata.etcd.vm',
    'metadata.etcd.hypervisor', 'metadata.zookeeper.intranet', 'metadata.zookeeper.network', 'metadata.zookeeper.domain',
    'metadata.zookeeper.zone', 'metadata.zookeeper.region', 'metadata.zookeeper.az', 'metadata.zookeeper.vpc',
    'metadata.zookeeper.vnet', 'metadata.zookeeper.subnet', 'metadata.zookeeper.cluster', 'metadata.zookeeper.node',
    'metadata.zookeeper.instance', 'metadata.zookeeper.vm', 'metadata.zookeeper.hypervisor', 'metadata.kafka.intranet',
    'metadata.kafka.network', 'metadata.kafka.domain', 'metadata.kafka.zone', 'metadata.kafka.region',
    'metadata.kafka.az', 'metadata.kafka.vpc', 'metadata.kafka.vnet', 'metadata.kafka.subnet',
    'metadata.kafka.cluster', 'metadata.kafka.node', 'metadata.kafka.instance', 'metadata.kafka.vm',
    'metadata.kafka.hypervisor', 'metadata.redis.intranet', 'metadata.redis.network', 'metadata.redis.domain',
    'metadata.redis.zone', 'metadata.redis.region', 'metadata.redis.az', 'metadata.redis.vpc',
    'metadata.redis.vnet', 'metadata.redis.subnet', 'metadata.redis.cluster', 'metadata.redis.node',
    'metadata.redis.instance', 'metadata.redis.vm', 'metadata.redis.hypervisor', 'metadata.mysql.intranet',
    'metadata.mysql.network', 'metadata.mysql.domain', 'metadata.mysql.zone', 'metadata.mysql.region',
    'metadata.mysql.az', 'metadata.mysql.vpc', 'metadata.mysql.vnet', 'metadata.mysql.subnet',
    'metadata.mysql.cluster', 'metadata.mysql.node', 'metadata.mysql.instance', 'metadata.mysql.vm',
    'metadata.mysql.hypervisor', 'metadata.postgres.intranet', 'metadata.postgres.network', 'metadata.postgres.domain',
    'metadata.postgres.zone', 'metadata.postgres.region', 'metadata.postgres.az', 'metadata.postgres.vpc',
    'metadata.postgres.vnet', 'metadata.postgres.subnet', 'metadata.postgres.cluster', 'metadata.postgres.node',
    'metadata.postgres.instance', 'metadata.postgres.vm', 'metadata.postgres.hypervisor', 'metadata.mongodb.intranet',
    'metadata.mongodb.network', 'metadata.mongodb.domain', 'metadata.mongodb.zone', 'metadata.mongodb.region',
    'metadata.mongodb.az', 'metadata.mongodb.vpc', 'metadata.mongodb.vnet', 'metadata.mongodb.subnet',
    'metadata.mongodb.cluster', 'metadata.mongodb.node', 'metadata.mongodb.instance', 'metadata.mongodb.vm',
    'metadata.mongodb.hypervisor', 'metadata.elasticsearch.intranet', 'metadata.elasticsearch.network', 'metadata.elasticsearch.domain',
    'metadata.elasticsearch.zone', 'metadata.elasticsearch.region', 'metadata.elasticsearch.az', 'metadata.elasticsearch.vpc',
    'metadata.elasticsearch.vnet', 'metadata.elasticsearch.subnet', 'metadata.elasticsearch.cluster', 'metadata.elasticsearch.node',
    'metadata.elasticsearch.instance', 'metadata.elasticsearch.vm', 'metadata.elasticsearch.hypervisor', 'instance-data.intranet',
    'instance-data.network', 'instance-data.domain', 'instance-data.zone', 'instance-data.region',
    'instance-data.az', 'instance-data.vpc', 'instance-data.vnet', 'instance-data.subnet',
    'instance-data.cluster', 'instance-data.node', 'instance-data.instance', 'instance-data.vm',
    'instance-data.hypervisor', 'imds.intranet', 'imds.network', 'imds.domain',
    'imds.zone', 'imds.region', 'imds.az', 'imds.vpc',
    'imds.vnet', 'imds.subnet', 'imds.cluster', 'imds.node',
    'imds.instance', 'imds.vm', 'imds.hypervisor', 'compute-metadata.intranet',
    'compute-metadata.network', 'compute-metadata.domain', 'compute-metadata.zone', 'compute-metadata.region',
    'compute-metadata.az', 'compute-metadata.vpc', 'compute-metadata.vnet', 'compute-metadata.subnet',
    'compute-metadata.cluster', 'compute-metadata.node', 'compute-metadata.instance', 'compute-metadata.vm',
    'compute-metadata.hypervisor', 'instance-metadata.intranet', 'instance-metadata.network', 'instance-metadata.domain',
    'instance-metadata.zone', 'instance-metadata.region', 'instance-metadata.az', 'instance-metadata.vpc',
    'instance-metadata.vnet', 'instance-metadata.subnet', 'instance-metadata.cluster', 'instance-metadata.node',
    'instance-metadata.instance', 'instance-metadata.vm', 'instance-metadata.hypervisor', 'cloud-metadata.intranet',
    'cloud-metadata.network', 'cloud-metadata.domain', 'cloud-metadata.zone', 'cloud-metadata.region',
    'cloud-metadata.az', 'cloud-metadata.vpc', 'cloud-metadata.vnet', 'cloud-metadata.subnet',
    'cloud-metadata.cluster', 'cloud-metadata.node', 'cloud-metadata.instance', 'cloud-metadata.vm',
    'cloud-metadata.hypervisor', 'metadata-service.intranet', 'metadata-service.network', 'metadata-service.domain',
    'metadata-service.zone', 'metadata-service.region', 'metadata-service.az', 'metadata-service.vpc',
    'metadata-service.vnet', 'metadata-service.subnet', 'metadata-service.cluster', 'metadata-service.node',
    'metadata-service.instance', 'metadata-service.vm', 'metadata-service.hypervisor',
    'metadata.elasticsearch.ad', 'metadata.elasticsearch.dc', 'metadata.elasticsearch.site',
    // Audit36 L2 resolver/DDNS/metadata + fritz.box.
    'no-ip.us', 'no-ip.eu', 'no-ip.de', 'no-ip.ca', 'no-ip.me', 'no-ip.tv', 'feste-ip.net',
    'spdns.de', 'goip.de', 'selfhost.de', 'twodns.de', 'ddns-home.de', 'myfritz.net',
    'banyan.com', 'perimeter81.com', 'catonetworks.com', 'aryaka.com', 'cradlepoint.com',
    'peplink.com', 'teltonika.com', 'digi.com', 'lantronix.com', 'moxa.com', 'advantech.com',
    'siemens.com', 'rockwell.com', 'schneider.com', 'abb.com', 'duckdns.net',
    'localtunnel.net', 'pagekite.net', 'inlets.net', 'frp.io', 'nps.io', 'devtunnels.dev',
    'lhr.life', 'netmaker.io', 'nebula.io', 'defined.net', 'firezone.dev', 'wireguard.io',
    'openvpn.io', 'pritunl.io', 'outline.io', 'shadowsocks.io', 'v2ray.io', 'fritz.box',
    'metadata.hostinger.com', 'metadata.hostinger.cloud', 'metadata.hostinger.server',
    'metadata.bluehost.com', 'metadata.bluehost.cloud', 'metadata.bluehost.server',
    'metadata.godaddy.com', 'metadata.godaddy.cloud', 'metadata.godaddy.server',
    'metadata.namecheap.com', 'metadata.namecheap.cloud', 'metadata.namecheap.server',
    'metadata.dreamhost.com', 'metadata.dreamhost.cloud', 'metadata.dreamhost.server',
    'metadata.siteground.com', 'metadata.siteground.cloud', 'metadata.siteground.server',
    'metadata.a2hosting.com', 'metadata.a2hosting.cloud', 'metadata.a2hosting.server',
    'metadata.inmotion.com', 'metadata.inmotion.cloud', 'metadata.inmotion.server',
    'metadata.greengeeks.com', 'metadata.greengeeks.cloud', 'metadata.greengeeks.server',
    'metadata.hostgator.com', 'metadata.hostgator.cloud', 'metadata.hostgator.server',
    'metadata.liquidweb.com', 'metadata.liquidweb.cloud', 'metadata.liquidweb.server',
    'metadata.wpengine.com', 'metadata.wpengine.cloud', 'metadata.wpengine.server',
    'metadata.kinsta.com', 'metadata.kinsta.cloud', 'metadata.kinsta.server',
    'metadata.pantheon.com', 'metadata.pantheon.cloud', 'metadata.pantheon.server',
    'metadata.platformsh.com', 'metadata.platformsh.cloud', 'metadata.platformsh.server',
    'metadata.acquia.com', 'metadata.acquia.cloud', 'metadata.acquia.server',
    'metadata.heroku.com', 'metadata.heroku.cloud', 'metadata.heroku.server',
    'metadata.render.com', 'metadata.render.cloud', 'metadata.render.server',
    'metadata.railway.com', 'metadata.railway.cloud', 'metadata.railway.server',
    'metadata.flyio.com', 'metadata.flyio.cloud', 'metadata.flyio.server', 'metadata.deno.com',
    'metadata.deno.cloud', 'metadata.deno.server', 'metadata.netlify.com',
    'metadata.netlify.cloud', 'metadata.netlify.server', 'metadata.vercel.com',
    'metadata.vercel.cloud', 'metadata.vercel.server', 'metadata.surge.com',
    'metadata.surge.cloud', 'metadata.surge.server', 'metadata.firebase.com',
    'metadata.firebase.cloud', 'metadata.firebase.server', 'metadata.supabase.com',
    'metadata.supabase.cloud', 'metadata.supabase.server', 'metadata.planetscale.com',
    'metadata.planetscale.cloud', 'metadata.planetscale.server', 'metadata.neon.com',
    'metadata.neon.cloud', 'metadata.neon.server', 'metadata.turso.com',
    'metadata.turso.cloud', 'metadata.turso.server', 'metadata.upstash.com',
    'metadata.upstash.cloud', 'metadata.upstash.server', 'metadata.cockroach.com',
    'metadata.cockroach.cloud', 'metadata.cockroach.server', 'metadata.yugabyte.com',
    'metadata.yugabyte.cloud', 'metadata.yugabyte.server', 'metadata.tidb.com',
    'metadata.tidb.cloud', 'metadata.tidb.server', 'metadata.singlestore.com',
    'metadata.singlestore.cloud', 'metadata.singlestore.server', 'metadata.snowflake.com',
    'metadata.snowflake.cloud', 'metadata.snowflake.server', 'metadata.databricks.com',
    'metadata.databricks.cloud', 'metadata.databricks.server', 'metadata.confluent.com',
    'metadata.confluent.cloud', 'metadata.confluent.server', 'metadata.aiven.com',
    'metadata.aiven.cloud', 'metadata.aiven.server', 'metadata.instaclustr.com',
    'metadata.instaclustr.cloud', 'metadata.instaclustr.server', 'metadata.atlas.com',
    'metadata.atlas.cloud', 'metadata.atlas.server', 'metadata.cosmos.com',
    'metadata.cosmos.cloud', 'metadata.cosmos.server', 'metadata.dynamodb.com',
    'metadata.dynamodb.cloud', 'metadata.dynamodb.server', 'metadata.firestore.com',
    'metadata.firestore.cloud', 'metadata.firestore.server', 'metadata.spanner.com',
    'metadata.spanner.cloud', 'metadata.spanner.server', 'metadata.bigtable.com',
    'metadata.bigtable.cloud', 'metadata.bigtable.server', 'metadata.aurora.com',
    'metadata.aurora.cloud', 'metadata.aurora.server', 'metadata.rds.com',
    'metadata.rds.cloud', 'metadata.rds.server', 'metadata.elasticache.com',
    'metadata.elasticache.cloud', 'metadata.elasticache.server', 'metadata.memorystore.com',
    'metadata.memorystore.cloud', 'metadata.memorystore.server', 'metadata.valkey.com',
    'metadata.valkey.cloud', 'metadata.valkey.server', 'metadata.dragonfly.com',
    'metadata.dragonfly.cloud', 'metadata.dragonfly.server', 'metadata.keydb.com',
    'metadata.keydb.cloud', 'metadata.keydb.server', 'metadata.garnet.com',
    'metadata.garnet.cloud', 'metadata.garnet.server', 'metadata.memcached.com',
    'metadata.memcached.cloud', 'metadata.memcached.server', 'metadata.hazelcast.com',
    'metadata.hazelcast.cloud', 'metadata.hazelcast.server', 'metadata.ignite.com',
    'metadata.ignite.cloud', 'metadata.ignite.server', 'metadata.gridgain.com',
    'metadata.gridgain.cloud', 'metadata.gridgain.server', 'metadata.coherence.com',
    'metadata.coherence.cloud', 'metadata.coherence.server', 'metadata.infinispan.com',
    'metadata.infinispan.cloud', 'metadata.infinispan.server',
  ]) {
    if (dns == name || dns.endsWith('.$name')) return true;
  }
  for (final suffix in const ['.sslip.io', '.nip.io', '.xip.io']) {
    if (!dns.endsWith(suffix)) continue;
    // Audit30 L2: suffix-label spellings
    // (127.0.0.1.app.sslip.io, 127-0-0-1-app.sslip.io).
    final tokens =
        dns.substring(0, dns.length - suffix.length)
            .split(RegExp(r'[.-]'));
    bool numeric(String part) =>
        RegExp(r'^(?:0x[0-9a-f]+|[0-9]+)$').hasMatch(part);
    final runs = <List<String>>[];
    var current = <String>[];
    for (final token in tokens) {
      if (numeric(token)) {
        current.add(token);
      } else if (current.isNotEmpty) {
        runs.add(current);
        current = <String>[];
      }
    }
    if (current.isNotEmpty) runs.add(current);
    var run = <String>[];
    for (var i = runs.length - 1; i >= 0; i--) {
      final candidate = runs[i];
      if ((i == runs.length - 1 &&
              tokens.isNotEmpty &&
              numeric(tokens.last)) ||
          candidate.length >= 2 ||
          candidate.first.startsWith('0x') ||
          candidate.first.length >= 7) {
        run = candidate;
        break;
      }
    }
    // Audit32 L2: bare wildcard-DNS, no numeric token.
    if (run.isEmpty) return runs.isEmpty;
    final tail = run.length > 4 ? run.sublist(run.length - 4) : run;
    final values = tail.map((part) {
      if (part.startsWith('0x')) {
        return int.tryParse(part.substring(2), radix: 16) ?? -1;
      }
      if (part.length > 1 &&
          part.startsWith('0') &&
          !part.contains('8') &&
          !part.contains('9')) {
        return int.tryParse(part, radix: 8) ?? -1;
      }
      return int.tryParse(part) ?? -1;
    }).toList();
    final limits = [
      [4294967295],
      [255, 16777215],
      [255, 255, 65535],
      [255, 255, 255, 255]
    ][values.length - 1];
    for (var i = 0; i < values.length; i++) {
      if (values[i] < 0 || values[i] > limits[i]) return true;
    }
    final packed = values.length == 1
        ? values[0]
        : values.length == 2
            ? (values[0] << 24) | values[1]
            : values.length == 3
                ? (values[0] << 24) | (values[1] << 16) | values[2]
                : (values[0] << 24) |
                    (values[1] << 16) |
                    (values[2] << 8) |
                    values[3];
    final a = packed >> 24, b = (packed >> 16) & 255;
    final c = (packed >> 8) & 255;
    return a == 0 || a == 10 || a == 127 || a >= 240 ||
        (a == 100 && b >= 64 && b <= 127) ||
        (a == 169 && b == 254) ||
        (a == 172 && b >= 16 && b <= 31) ||
        (a == 192 &&
            (b == 168 ||
                (b == 0 && (c == 0 || c == 2)) ||
                (b == 88 && c == 99))) ||
        (a == 198 &&
            (b == 18 || b == 19 || (b == 51 && c == 100))) ||
        (a == 203 && b == 0 && c == 113);
  }
  return false;
}

/// Base URL sakht validate + normalize karo. Raw URL error mein
/// kabhi nahi jata (userinfo password leak na ho).
String _validateBaseUrl(String raw) {
  ValidationError bad() => ValidationError(
      'baseUrl http(s)://host[:port] hona chahiye, bina userinfo, '
      'path, query ya fragment ke');
  // Audit25 platform L7: backslash refuses explicitly,
  // like JS/Python/Ruby.
  if (raw.isEmpty ||
      raw.contains('?') ||
      raw.contains('#') ||
      raw.contains(r'\') ||
      raw.codeUnits.any((c) => c <= 0x20 || c == 0x7F)) {
    throw bad();
  }
  // Audit22 platform M3: refuse a typed IDN/deviation host.
  // This SDK has no vetted IDNA2008 in its dependency-free
  // contract, and toLowerCase folds e.g. the Kelvin sign to
  // plain "k" -- a different domain than configured, so
  // credentials/API key would go to its owner. Judge the raw
  // authority (parsers may normalise first); legit ASCII and
  // xn-- punycode hosts work, write the xn-- form for IDN.
  final schemeEnd = raw.indexOf('://');
  if (schemeEnd >= 0) {
    var authority = raw.substring(schemeEnd + 3).split('/').first;
    // Audit24 platform L6: any '@' in the authority is
    // userinfo, empty included (https://@host) -- Uri
    // reports empty userInfo for it, so judge the raw form.
    if (authority.contains('@')) throw bad();
    final userAt = authority.lastIndexOf('@');
    if (userAt >= 0) authority = authority.substring(userAt + 1);
    final String rawHost;
    if (authority.startsWith('[')) {
      final end = authority.indexOf(']');
      rawHost = end >= 0 ? authority.substring(1, end) : authority;
    } else {
      rawHost = authority.split(':').first;
    }
    if (rawHost.codeUnits.any((c) => c > 0x7F || c == 0x25)) {
      throw ValidationError(
          'baseUrl host ka punycode (xn--) roop likho; typed '
          'IDN/deviation spelling dusre domain par ja sakti hai');
    }
  }
  final parsed = Uri.tryParse(raw);
  if (parsed == null ||
      (parsed.scheme != 'http' && parsed.scheme != 'https') ||
      parsed.host.isEmpty ||
      parsed.userInfo.isNotEmpty ||
      (parsed.path.isNotEmpty && parsed.path != '/')) {
    throw bad();
  }
  if (parsed.hasPort && (parsed.port < 1 || parsed.port > 65535)) {
    throw bad();
  }
  // Fuzz round 37 (Task 532): bound the DNS name (total
  // <=253, label 1..63, no leading/trailing hyphen).
  // IPv6 literals (colon) are not DNS names; skip them.
  if (!parsed.host.contains(':')) {
    final dns = parsed.host.endsWith('.')
        ? parsed.host.substring(0, parsed.host.length - 1)
        : parsed.host;
    final labels = dns.split('.');
    // Audit25 platform L7: numeric final label is not a
    // DNS TLD (example.123; JS refuses it). IPv4 stays legal.
    // Audit26 platform L3: hex-numeric final label
    // (example.0x7f) and alternative-root suffixes
    // refuse too, like webhooks.
    final lastLabel = labels.last.toLowerCase();
    // Audit27 platform L2: next alternative roots and
    // binary/octal/scientific/plus final labels.
    if (InternetAddress.tryParse(dns) == null &&
        (RegExp(r'^(?:0x[0-9a-f]*|0b[01]*|0o[0-7]*|00x[0-9a-f]+|\+[0-9]+|[0-9]+(?:e[+-]?[0-9]*)?)$', caseSensitive: false)
                .hasMatch(lastLabel) ||
            const {'gnu', 'zkey', 'bazar', 'coin', 'emc',
              'lib', 'ncp', 'root', 'tor', 'freenet', 'ipfs', 'p2p', 'web3', 'nft', 'x', 'dao', 'blockchain', 'bitcoin', 'sol', 'hns', 'kred', 'luxe', 'bbs', 'chan', 'cyb', 'epic', 'fur', 'geek', 'gopher', 'indy', 'libre', 'micro', 'neo', 'null', 'o', 'oss', 'oz', 'parody', 'pirate', 'ti', 'uu', 'ku', 'te', 'velo', 'dns', 'glue', 'onion-service', 'hidden-service', 'i2p-service', 'garlic', 'meshnet', 'yggdrasil', 'cjdns', 'hyperboria', 'dn42', 'chaosnet', 'uucp', 'bitnet',
              // Audit28 L2 next roots/services.
              'mesh', 'ygg', 'chaos', 'earn', 'pod', 'node', 'namespace', 'cluster', 'svc', 'k8s', 'kubernetes', 'mesos', 'nomad', 'vault', 'etcd', 'zookeeper', 'rabbitmq', 'kafka', 'redis', 'postgres', 'mysql', 'mongo', 'elasticsearch',
              // Audit29 L2 next roots/services (.ar/.box stay legal).
              'avax', 'bnb', 'matic', 'polygon', 'arb', 'base', 'sui', 'apt', 'near', 'dot', 'ksm',
              'atom', 'osmo', 'inj', 'sei', 'tia', 'hbar', 'algo', 'xtz', 'tezos', 'flow', 'icp',
              'kas', 'ton', 'trx', 'xrp', 'doge', 'ltc', 'bch', 'zec', 'xmr', 'dash', 'fil',
              'storj', 'sia', 'lokinet', 'loki', 'snode', 'oxen', 'hyphanet', 'retroshare',
              'tribler', 'ipns', 'libp2p', 'multiaddr', 'peer', 'dweb', 'dat', 'hyper', 'ssb',
              'scuttlebutt', 'nostr', 'npub', 'relay', 'matrix', 'mastodon', 'fediverse',
              'activitypub', 'atproto', 'bsky', 'bluesky', 'deployment', 'ingress', 'endpoint',
              'configmap', 'statefulset', 'daemonset', 'replicaset', 'cronjob', 'container',
              'sidecar', 'istio', 'envoy', 'linkerd', 'memcached', 'nats', 'pulsar', 'activemq',
              'artemis', 'cassandra', 'scylla', 'couchdb', 'couchbase', 'neo4j', 'arangodb',
              'influxdb', 'clickhouse', 'duckdb', 'sqlite', 'mariadb', 'percona', 'oracle',
              'sqlserver', 'mssql', 'db2', 'sybase', 'informix', 'firebird', 'telekom', 'vodafone',
              'airtel', 'jio', 'bsnl', 'tplink', 'dlink', 'netgear', 'asus', 'linksys', 'zyxel',
              'mikrotik', 'ubiquiti', 'unifi', 'openwrt', 'pfsense', 'opnsense', 'synology',
              'qnap', 'mycloud', 'seagate', 'buffalo', 'drobo',
              // Audit30 L2 next roots/services (real/public
              // .sky/.ee/.orange/.site/.vet/.sc/.aws/.sites/
              // .etc/.ad/.three/.o2/.tim/.act/.den/.dc/
              // .exchange/.mail/.fly/.render/.pages legal).
              'anon', 'darknet', 'deepweb', 'gnunet', 'handshake', 'ens', 'unstoppable', 'ada',
              'xlm', 'op', 'lens', 'farcaster', 'warpcast', 'lemmy', 'kbin', 'misskey',
              'pleroma', 'akkoma', 'pixelfed', 'peertube', 'writefreely', 'bookwyrm', 'funkwhale', 'owncast',
              'jitsi', 'nextcloud', 'owncloud', 'seafile', 'syncthing', 'resilio', 'opensearch', 'solr',
              'sphinx', 'manticore', 'typesense', 'meilisearch', 'algolia', 'pinecone', 'weaviate', 'qdrant',
              'milvus', 'chroma', 'lancedb', 'cockroach', 'cockroachdb', 'yugabyte', 'tidb', 'vitess',
              'planetscale', 'neon', 'supabase', 'firebase', 'firestore', 'dynamodb', 'cosmosdb', 'spanner',
              'bigtable', 'timescale', 'questdb', 'druid', 'pinot', 'kudu', 'hbase', 'accumulo',
              'janusgraph', 'tigergraph', 'memgraph', 'falkordb', 'surrealdb', 'edgedb', 'gel', 'prisma',
              'drizzle', 'hasura', 'postgraphile', 'graphql', 'grpc', 'thrift', 'avro', 'protobuf',
              'zeromq', 'zmq', 'mqtt', 'amqp', 'stomp', 'xmpp', 'sip', 'webrtc',
              'rtsp', 'rtmp', 'fritz', 'fritzbox', 'speedport', 'easybox', 'connectbox', 'homehub',
              'superhub', 'virginmedia', 'talktalk', 'plusnet', 'freebox', 'livebox', 'bbox', 'sfr',
              'movistar', 'windtre', 'fastweb', 'hathway', 'excitel', 'tikona', 'gtpl', 'spectra',
              'airtelxstream', 'jiogigafiber', 'bsnlftth', 'mtnl', 'railwire', 'alliance', 'wishnet', 'meghbela',
              'siti', 'fastway', 'intra', 'office', 'workgroup', 'domain', 'forest', 'sharepoint',
              'owa', 'vpn', 'remote', 'gateway', 'router', 'modem', 'firewall', 'proxy',
              'cache', 'smtp', 'imap', 'pop3', 'ftp', 'sftp', 'ssh', 'telnet',
              'rdp', 'vnc', 'citrix', 'vmware', 'esxi', 'vsphere', 'hyperv', 'proxmox',
              'xenserver', 'openstack', 'swarm', 'marathon', 'rancher', 'openshift', 'terraform', 'ansible',
              'puppet', 'chef', 'salt', 'jenkins', 'gitlab', 'github', 'bitbucket', 'jira',
              'confluence', 'bamboo', 'teamcity', 'circleci', 'travis', 'azure', 'gcp', 'googlecloud',
              'amazonaws', 'cloudfront', 'azurewebsites', 'herokuapp', 'netlify', 'vercel', 'firebaseapp', 'appspot',
              'cloudfunctions', 'workers', 'r2', 'deta', 'railway', 'koyeb', 'cyclic', 'glitch',
              'repl', 'replit', 'codepen', 'jsfiddle', 'stackblitz', 'codesandbox', 'gitpod', 'turso',
              'upstash', 'elastic', 'hls',
              // Audit31 L2 service suffixes.
              'wpad', 'isatap', 'broadcasthost', 'teredo', '6to4', 'nat64', 'dns64', 'dhcp', 'bootp', 'pxe',
              'tftp', 'nfs', 'smb', 'cifs', 'afp', 'webdav', 'caldav', 'carddav', 'ldap', 'ldaps',
              'kerberos', 'radius', 'tacacs', 'snmp', 'syslog', 'ntp', 'mdns', 'llmnr', 'netbios', 'wins',
              'samba', 'cups', 'ipp', 'airprint', 'chromecast', 'airplay', 'dlna', 'upnp', 'ssdp', 'zigbee',
              'zwave', 'matter', 'homekit', 'alexa', 'smartthings', 'hubitat', 'homeassistant', 'hass',
              'openhab', 'domoticz', 'pihole', 'adguard', 'unbound', 'powerdns', 'adhoc', 'dht',
              'bittorrent', 'hypercore', 'element', 'signal', 'telegram', 'whatsapp', 'threema', 'briar',
              'session', 'simplex', 'tox', 'jami', 'bigbluebutton', 'fidonet', 'gemini', 'spartan', 'nex',
              'finger', 'whois', 'daytime', 'chargen', 'echo', 'discard', 'quote', 'systat', 'netstat',
              'systat2', 'time2',
              // Audit32 L2 service/device suffixes.
              'lpd', 'printer', 'scanner', 'fax', 'voip', 'sips', 'h323', 'mgcp', 'rtp', 'srtp',
              'turn', 'stun', 'ice', 'dtls', 'quic', 'capnp', 'msgpack', 'bson', 'cbor', 'soap',
              'websocket', 'socketio', 'postgresql', 'mongodb', 'duplicati', 'restic', 'borg',
              'rsync', 'rclone', 'minio', 'ceph', 'gluster', 'iscsi', 'esphome', 'tasmota',
              'shelly', 'sonoff', 'tuya', 'smartlife', 'yeelight', 'lifx', 'nanoleaf', 'govee',
              'wiz', 'hue', 'tradfri', 'ring', 'nest', 'arlo', 'wyze', 'blink', 'eufy', 'reolink',
              'hikvision', 'dahua', 'axis', 'frigate', 'blueiris', 'zoneminder', 'motioneye',
              'shinobi', 'scrypted', 'homebridge', 'hoobs', 'hyperion', 'wled', 'ledfx', 'xlights',
              'falcon', 'kulp',
              // Audit33 L2 service/device suffixes (+i2p parity).
              'snmptrap', 'cast', 'miracast', 'bluetooth', 'thread', 'ifttt', 'zapier', 'nodered',
              'jeedom', 'fhem', 'iobroker', 'technitium', 'blocky', 'dnsmasq', 'squid', 'privoxy',
              'jabber', 'irc', 'znc', 'mumble', 'murmur', 'teamspeak', 'mattermost', 'rocket',
              'zulip', 'bacnet', 'modbus', 'opcua', 'profinet', 'ethercat', 'canopen', 'knx',
              'dali', 'enocean', 'insteon', 'lutron', 'crestron', 'control4', 'aqara', 'mijia',
              'roomba', 'irobot', 'ecovacs', 'roborock', 'dreame', 'lockly', 'august', 'schlage',
              'kwikset', 'ultraloq', 'ecobee', 'honeywell', 'sensi', 'emerson', 'venstar',
              'aprilaire', 'carrier', 'trane', 'lennox', 'goodman', 'rheem', 'york', 'asustor',
              'terramaster', 'lacie', 'sandisk', 'kingston', 'crucial', 'belkin', 'amplifi',
              'eero', 'orbi', 'velop', 'deco', 'archer', 'nighthawk', 'ruckus', 'aruba', 'meraki',
              'libsql', 'trino', 'presto', 'spark', 'hadoop', 'hdfs', 'hive', 'impala',
              'aerospike', 'gitea', 'forgejo', 'gogs', 'sourcehut', 'pagure', 'phabricator',
              'gerrit', 'appveyor', 'concourse', 'drone', 'woodpecker', 'argocd', 'flux',
              'spinnaker', 'rundeck', 'pulumi', 'vagrant', 'packer', 'redpanda', 'airflow',
              'prefect', 'dagster', 'luigi', 'supervisor', 'monit', 'nagios', 'zabbix', 'icinga',
              'sensu', 'prometheus', 'grafana', 'graphite', 'telegraf', 'victoriametrics',
              'thanos', 'tempo', 'jaeger', 'zipkin', 'splunk', 'graylog', 'fluentd', 'fluentbit',
              'logstash', 'kibana', 'filebeat', 'metricbeat', 'dovecot', 'postfix', 'exim',
              'sendmail', 'zimbra', 'mailcow', 'mailu', 'modoboa', 'iredmail', 'exchange',
              'autodiscover', 'activesync', 'onedrive', 'openmeetings', 'gotomeeting', 'bluejeans',
              'chime', 'roku', 'firetv', 'appletv', 'androidtv', 'googletv', 'shield', 'mibox',
              'i2p',
              // Audit34 L2 service/device suffixes (docker stays SDK LAN, webhook refuses).
              'wemo', 'kasa', 'tapo', 'meross', 'switchbot', 'amcrest', 'lorex', 'swann', 'hanwha',
              'uniview', 'tiandy', 'geovision', 'vivotek', 'mobotix', 'pelco', 'avigilon',
              'milestone', 'genetec', 'fortinet', 'fortigate', 'paloalto', 'sonicwall',
              'watchguard', 'sophos', 'checkpoint', 'juniper', 'cisco', 'arista', 'canon', 'epson',
              'brother', 'lexmark', 'ricoh', 'xerox', 'kyocera', 'konica', 'zebra', 'datalogic',
              'cognex', 'keyence', 'wago', 'beckhoff', 'abb', 'schneider', 'rockwell', 'omron',
              'fanuc', 'kuka', 'yaskawa', 'dobot', 'vespa', 'riak', 'leveldb', 'rocksdb',
              'snowflake', 'bigquery', 'redshift', 'databricks', 'kinesis', 'pubsub', 'eventhub',
              'servicebus', 'sqs', 'sns', 'coap', 'podman', 'containerd', 'portainer',
              'helm', 'kustomize', 'skaffold', 'buildkite', 'earthly', 'dagger', 'bazel', 'gradle',
              'maven', 'nuget', 'npm', 'yarn', 'pnpm', 'bun', 'deno', 'datadog', 'newrelic',
              'dynatrace', 'appdynamics', 'sumologic', 'loggly', 'papertrail', 'vector', 'sentry',
              'rollbar', 'bugsnag', 'honeybadger', 'logrocket', 'fullstory', 'hotjar', 'mixpanel',
              'amplitude', 'segment', 'heap', 'pendo', 'slack', 'discord', 'guilded', 'revolt',
              'wire', 'viber', 'wechat', 'kakao', 'zalo', 'plex', 'jellyfin', 'emby', 'kodi',
              'vlc', 'ffmpeg', 'obs', 'twitch', 'youtube', 'vimeo', 'bilibili', 'kick', 'rumble',
              'navidrome', 'airsonic', 'subsonic', 'mopidy', 'volumio', 'sonos', 'bose', 'denon',
              // Audit35 L2 service/device suffixes.
              'homey', 'vera', 'fibaro', 'aeotec', 'zooz', 'inovelli',
              'caseta', 'leviton', 'geeni', 'feit', 'cync', 'sony',
              'jvc', 'kenwood', 'integra', 'anthem', 'arcam', 'nad',
              'cambridge', 'rotel', 'parasound', 'emotiva', 'svs', 'klipsch',
              'polk', 'paradigm', 'focal', 'kef', 'elac', 'wharfedale',
              'tannoy', 'harbeth', 'spendor', 'proac', 'atc', 'pmc',
              'genelec', 'krk', 'mackie', 'presonus', 'behringer', 'focusrite',
              'motu', 'rme', 'antelope', 'audient', 'ssl', 'neve',
              'hassio', 'lexar', 'adata', 'corsair', 'edgerouter', 'edgeswitch',
              'airmax', 'airfiber', 'nanostation', 'routeros', 'chr', 'omada',
              'vigi', 'readynas', 'rog', 'zenwifi', 'lyra', 'covr',
              'nebula', 'multy', 'engenius', 'cambium', 'cnmaestro', 'cnwave',
              'epmp', 'radwin', 'siklu', 'etherhaul', 'wireguard', 'pritunl',
              'outline', 'shadowsocks', 'v2ray', 'xray', 'trojan', 'hysteria',
              'tuic', 'naiveproxy', 'singbox', 'clash', 'mihomo', 'surge',
              'quantumult', 'loon', 'stash', 'shadowrocket', 'openvpnas', 'fortimanager',
              'fortianalyzer', 'panorama', 'prismaaccess', 'gskill', 'teamgroup', 'pny',
              'western-digital', 'definitive', 'bowers', 'wilkins', 'qacoustics', 'monitor-audio',
              'adam-audio', 'universal-audio', 'apollo', 'empirical-labs', 'distressor', 'pultec',
              'fairchild', 'hanwha-techwin', 'samsung',
              'marantz', 'yamaha', 'onkyo', 'pioneer', 'jbl',
              // Audit36 L2 service/device + LAN/alt-root suffixes.
              'sengled', 'ewelink', 'loxone', 'savant', 'elan', 'urc', 'rti', 'alarmdotcom',
              'adt', 'vivint', 'simplisafe', 'wisenet', 'idis', 'exacq', 'nightowl', 'zmodo',
              'resideo', 'daikin', 'mitsubishi', 'fujitsu', 'haier', 'midea', 'gree', 'aux',
              'hisense', 'tcl', 'vizio', 'harman', 'devialet', 'naim', 'linn', 'bluesound',
              'wiim', 'auralic', 'lumin', 'ddwrt', 'untangle', 'barracuda', 'extreme',
              'brocade', 'dell', 'hpe', 'lenovo', 'supermicro', 'gigabyte', 'asrock', 'msi',
              'evga', 'zotac', 'sapphire', 'xfx', 'powercolor', 'lg', 'bosch', 'panasonic',
              'toshiba', 'hitachi', 'priv', 'home', 'lan', 'local', 'internal', 'intranet',
              'corp', 'arpa', 'onion', 'bit', 'eth', 'crypto', 'zil', 'wallet', 'private',
              'localdomain',
              }
                .contains(lastLabel))) {
      throw bad();
    }
    if (InternetAddress.tryParse(dns) == null &&
        _embeddedPrivateHost(dns)) {
      throw bad();
    }
    if (InternetAddress.tryParse(dns) == null &&
        _audit37HostBlocked(dns)) {
      throw bad();
    }
    if (dns.length > 253 ||
        labels.any((label) =>
            label.isEmpty ||
            label.length > 63 ||
            // Audit28 platform L2: LDH labels only.
            !RegExp(r'^[A-Za-z0-9-]+$').hasMatch(label) ||
            // Audit24 L6: underscore hosts refuse (JS/Python parity).
            label.contains('_') ||
            label.startsWith('-') ||
            label.endsWith('-'))) {
      throw bad();
    }
  }
  if (parsed.scheme == 'http' && !_isLoopbackHost(parsed.host)) {
    throw ValidationError(
        'http:// sirf loopback (localhost/127.x/::1) par chalega; '
        'dusre host ke liye https:// use karo');
  }
  final host = parsed.host.contains(':')
      ? '[${parsed.host.toLowerCase()}]'
      : parsed.host.toLowerCase();
  final port = parsed.hasPort ? ':${parsed.port}' : '';
  return '${parsed.scheme}://$host$port';
}

/// SSE `retry:` hint 250ms..30s mein bandho (reconnect storm na ho).
int? _clampRetry(String value) {
  final parsed = int.tryParse(value);
  if (parsed == null) {
    if (RegExp(r'^-?[0-9]+$').hasMatch(value)) {
      return value.startsWith('-') ? _minRetryMs : _maxRetryMs;
    }
    return null;
  }
  if (parsed < _minRetryMs) return _minRetryMs;
  if (parsed > _maxRetryMs) return _maxRetryMs;
  return parsed;
}

class _StoredCookie {
  const _StoredCookie(this.value, this.path, this.secure, this.expiresAt);

  final String value;
  final String path;
  final bool secure;
  final DateTime? expiresAt;
}

/// Ek table filter: column, operator, value.
/// Operators: eq/ne/gt/gte/lt/lte/contains/search/search_hi/in/is_null.
/// `search` = har shabd exact mile; `search_hi` = Hindi samajhkar
/// khoj (synonym/nukta-fold/Hinglish) — sirf is mode mein fold hota
/// hai, exact search nukta ka farq rakhta hai.
class GharFilter {
  const GharFilter(this.column, this.op, this.value);

  final String column;
  final String op;
  final Object? value;

  String encode() {
    // Audit4 L1: column seedha filter grammar mein jata hai, isliye
    // identifier regex zaroori hai (colon/comma wala column dusra
    // filter ghusa sakta tha). searchHi bhi yahin se guzarta hai.
    if (!_tableRe.hasMatch(column)) {
      throw ValidationError(
          'Invalid filter column "$column": must match '
          '^[a-z][a-z0-9_]{0,62}\$');
    }
    if (!_filterOps.contains(op)) {
      throw ValidationError(
          'Unknown filter operator $op; allowed: $_filterOps');
    }
    try {
      return '$column:$op:${jsonEncode(value)}';
    } on JsonUnsupportedObjectError catch (e) {
      throw ValidationError('Filter value JSON nahi ban paya: $e');
    }
  }
}

/// Ek Server-Sent Event. [data] JSON parse ho to Map/List, warna text.
class GharBaseEvent {
  const GharBaseEvent({
    this.event = 'message',
    this.data,
    this.id,
    this.retry,
  });

  final String event;
  final Object? data;
  final String? id;
  final int? retry;

  @override
  String toString() => 'GharBaseEvent($event, $data)';
}

String _checkTable(String table) {
  if (!_tableRe.hasMatch(table)) {
    throw ValidationError(
        'Invalid table name "$table": must match ^[a-z][a-z0-9_]{0,62}\$');
  }
  return table;
}

String _checkId(Object id, [String what = 'id']) {
  final text = id.toString().trim();
  if (text.isEmpty || text.contains('/') || text.contains(r'\') ||
      text == '.' || text == '..') {
    throw ValidationError('Invalid $what: $id');
  }
  return Uri.encodeComponent(text);
}

void _checkPagination(int? limit, int offset) {
  if (limit != null && (limit < 1 || limit > _maxLimit)) {
    throw ValidationError('limit must be in 1..$_maxLimit, got $limit');
  }
  if (offset < 0) {
    throw ValidationError('offset must be non-negative, got $offset');
  }
}

Map<String, Object?> _asMap(Object? data) =>
    data is Map ? data.cast<String, Object?>() : <String, Object?>{};

/// Audit4 L8: server ke Content-Disposition filename ko surakshit
/// basename banao — path separators aur control characters hatao,
/// taaki app use directory se jode to traversal na ho.
String _safeFilename(String? raw, String fallback) {
  if (raw == null) return fallback;
  final base = raw.replaceAll(r'\', '/').split('/').last;
  final cleaned =
      base.replaceAll(RegExp(r'[\x00-\x1F\x7F]'), '').trim();
  if (cleaned.isEmpty || cleaned == '.' || cleaned == '..') {
    return fallback;
  }
  return cleaned;
}

/// Ek GharBase server ka client (single origin).
///
/// Auth cookie + CSRF hai: [setup]/[login] session cookie aur
/// response ka `csrf_token` rakh lete hain; har mutating request
/// `X-CSRF-Token` bhejta hai. [logout] dono saaf karta hai.
/// MFA account par [login] bina code ke [MfaRequiredError] deta hai
/// (session bana hi nahi hota) — [completeMfaLogin] se dusra kadam
/// pura karo, ya `mfaCode:`/`mfaCodeProvider:` do.
/// `sessionToken:` se purana session resume hota hai (CSRF pehli
/// mutation se pehle `/auth/me` se aa jata hai).
/// `apiKey:` sirf table routes par `Authorization: Bearer` jata hai
/// (server contract; dusri jagah 403 milega isliye scope rakha hai).
/// Audit4 L2 exact scope: key har table route par jati hai — tables
/// list/create, table describe/permissions, rows CRUD, reference
/// options, export.csv aur CSV import (preview samet). Server har
/// route par key ke read/write/admin scope ki jaanch karta hai, is
/// liye admin-scope key table bana/permissions badal sakti hai;
/// sirf row kaam chahiye to key ko utna hi scope do. Auth, files,
/// webhooks aur events par key kabhi nahi jati.
class GharBaseClient {
  GharBaseClient(
    String baseUrl, {
    this.timeout = const Duration(seconds: 15),
    String? sessionToken,
    this.sessionCookie = 'gb_session',
    this.apiKey,
    this.language = 'hi',
    HttpClient? httpClient,
  })  : baseUrl = _validateBaseUrl(baseUrl),
        _http = httpClient ?? HttpClient() {
    if (!_cookieNameRe.hasMatch(sessionCookie)) {
      throw ValidationError('sessionCookie naam galat hai');
    }
    if (language.contains('\r') || language.contains('\n')) {
      throw ValidationError('language mein CR/LF nahi ho sakta');
    }
    if (apiKey != null && apiKey!.isEmpty) apiKey = null;
    if (apiKey != null && _isBadToken(apiKey!)) {
      throw ValidationError('apiKey mein whitespace/;/control nahi ho sakta');
    }
    if (sessionToken != null) {
      if (sessionToken.isEmpty || _isBadToken(sessionToken)) {
        throw ValidationError(
            'sessionToken mein whitespace/;/control nahi ho sakta');
      }
      if (sessionCookie.startsWith('__Host-') && !_isHttps) {
        throw ValidationError('__Host- cookie http par nahi chalegi');
      }
      _cookies[sessionCookie] = _StoredCookie(sessionToken, '/',
          sessionCookie.startsWith('__Host-'), null);
    }
  }

  /// Normalized origin (userinfo/path/query/fragment kabhi nahi).
  final String baseUrl;
  final Duration timeout;
  final String sessionCookie;

  /// API key (sirf table routes). [logout] aur MFA-required login
  /// par saaf ho jati hai; [clearApiKey]/[setApiKey] se badlo.
  String? apiKey;
  final String language;
  final HttpClient _http;
  final Map<String, _StoredCookie> _cookies = {};
  String? _csrfToken;

  bool get _isHttps => baseUrl.startsWith('https://');
  String get _host => Uri.parse(baseUrl).host;
  String get _plainCookie => sessionCookie.startsWith('__Host-')
      ? sessionCookie.substring(7)
      : sessionCookie;
  String get _hostCookie => '__Host-$_plainCookie';

  /// API key turant band karo (logout/MFA par khud bhi hota hai).
  void clearApiKey() {
    apiKey = null;
  }

  /// Nayi API key lagao; null/khali = band.
  void setApiKey(String? key) {
    if (key != null && key.isNotEmpty && _isBadToken(key)) {
      throw ValidationError('apiKey mein whitespace/;/control nahi ho sakta');
    }
    apiKey = (key == null || key.isEmpty) ? null : key;
  }

  /// Login ke baad ka user (server se jaisa aaya), warna null.
  Map<String, Object?>? user;

  /// Current session token (resume ke liye), logout par null.
  /// Password jaisa rakho.
  String? get sessionToken {
    final names =
        _isHttps ? [_hostCookie, _plainCookie] : [_plainCookie, _hostCookie];
    for (final name in names) {
      final cookie = _liveCookie(name);
      if (cookie != null) return cookie.value;
    }
    return null;
  }

  _StoredCookie? _liveCookie(String name) {
    final cookie = _cookies[name];
    if (cookie == null) return null;
    final expiry = cookie.expiresAt;
    if (expiry != null && !expiry.isAfter(DateTime.now())) {
      _cookies.remove(name);
      return null;
    }
    return cookie;
  }

  /// HTTP client band karo. Kaam khatm par zaroor bulao.
  void close({bool force = false}) => _http.close(force: force);

  @override
  String toString() => 'GharBaseClient($baseUrl)';

  // -- plumbing --------------------------------------------------------

  String? _cookieHeaderFor(String path) {
    // Sirf ek canonical session cookie jati hai: https par
    // __Host- pehle, http par plain pehle. Path/Secure/Expires
    // ka samman hota hai.
    final names =
        _isHttps ? [_hostCookie, _plainCookie] : [_plainCookie, _hostCookie];
    for (final name in names) {
      final cookie = _liveCookie(name);
      if (cookie == null) continue;
      if (cookie.secure && !_isHttps) continue;
      final cookiePath = cookie.path;
      final pathOk = path == cookiePath ||
          (path.startsWith(cookiePath) &&
              (cookiePath.endsWith('/') ||
                  (path.length > cookiePath.length &&
                      path[cookiePath.length] == '/')));
      if (!pathOk) continue;
      return '$name=${cookie.value}';
    }
    return null;
  }

  void _applyHeaders(HttpClientRequest request, String path,
      {Map<String, String>? extra}) {
    request.headers.set(HttpHeaders.acceptHeader, 'application/json');
    request.headers.set(HttpHeaders.acceptLanguageHeader, language);
    request.headers.set(HttpHeaders.userAgentHeader,
        'GharBase-Dart-SDK/$gharbaseDartSdkVersion');
    final cookieHeader = _cookieHeaderFor(path);
    if (cookieHeader != null) {
      request.headers.set(HttpHeaders.cookieHeader, cookieHeader);
    }
    // API key sirf table routes par (server contract, Task 33).
    final key = apiKey;
    if (key != null && path.startsWith('/api/v1/tables')) {
      request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $key');
    }
    if (_csrfToken != null) {
      request.headers.set('X-CSRF-Token', _csrfToken!);
    }
    extra?.forEach(request.headers.set);
  }

  void _storeCookies(HttpHeaders headers, int status) {
    // Redirect/error jawab se cookie kabhi mat rakho.
    if ((status >= 300 && status < 400) || status >= 400) return;
    final raw = headers[HttpHeaders.setCookieHeader];
    if (raw == null) return;
    for (final line in raw) {
      final parts = line.split(';');
      final first = parts.first;
      final eq = first.indexOf('=');
      if (eq <= 0) continue;
      final name = first.substring(0, eq).trim();
      // Sirf session cookie (plain ya __Host- variant) rakho.
      if (name != _plainCookie && name != _hostCookie) continue;
      final value = first.substring(eq + 1).trim();
      final attrs = <String, String>{};
      for (final part in parts.skip(1)) {
        final attrEq = part.indexOf('=');
        if (attrEq < 0) {
          attrs[part.trim().toLowerCase()] = '';
        } else {
          attrs[part.substring(0, attrEq).trim().toLowerCase()] =
              part.substring(attrEq + 1).trim();
        }
      }
      final now = DateTime.now();
      int? maxAge;
      final maxAgeRaw = attrs['max-age'];
      if (maxAgeRaw != null) maxAge = int.tryParse(maxAgeRaw);
      DateTime? expires;
      final expiresRaw = attrs['expires'];
      if (expiresRaw != null) {
        try {
          expires = HttpDate.parse(expiresRaw);
        } on Object {
          expires = null; // galat Expires ignore karo
        }
      }
      final delete = value.isEmpty ||
          (maxAge != null && maxAge <= 0) ||
          (maxAge == null && expires != null && !expires.isAfter(now));
      if (delete) {
        _cookies.remove(name);
        continue;
      }
      if (_isBadToken(value)) continue;
      final domain = attrs['domain'];
      if (domain != null) {
        var d = domain.toLowerCase();
        if (d.startsWith('.')) d = d.substring(1);
        if (d != _host.toLowerCase()) continue;
      }
      final pathAttr = attrs['path'];
      final cookiePath =
          (pathAttr != null && pathAttr.startsWith('/')) ? pathAttr : '/';
      final secure = attrs.containsKey('secure');
      if (name == _hostCookie &&
          (!_isHttps || !secure || cookiePath != '/')) {
        continue; // __Host- sirf https + Secure + Path=/
      }
      final expiresAt = (maxAge != null && maxAge > 0)
          ? now.add(Duration(seconds: maxAge))
          : expires;
      _cookies[name] = _StoredCookie(value, cookiePath, secure, expiresAt);
    }
  }

  int? _retryAfter(HttpHeaders headers) {
    final raw = headers.value(HttpHeaders.retryAfterHeader);
    return raw == null ? null : int.tryParse(raw);
  }

  void _captureAuth(Object? data) {
    if (data is Map) {
      final csrf = data['csrf_token'];
      if (csrf is String && csrf.isNotEmpty) _csrfToken = csrf;
      final u = data['user'];
      if (u is Map) user = u.cast<String, Object?>();
    }
  }

  Future<void> _ensureCsrf() async {
    if (_csrfToken != null || sessionToken == null) return;
    try {
      await me();
    } on GharBaseError {
      // Asli request asli error dikhayegi.
    }
  }

  Uri _uri(String path, [Map<String, Object?>? query]) {
    final uri = Uri.parse('$baseUrl$path');
    if (query == null || query.isEmpty) return uri;
    return uri.replace(queryParameters: query);
  }

  Duration _remaining(DateTime? deadline) {
    if (deadline == null) return timeout;
    final left = deadline.difference(DateTime.now());
    if (left <= Duration.zero) {
      throw TimeoutException('GharBase request timeout');
    }
    return left;
  }

  /// Body cap + overall deadline ke saath padho. Timeout body ko
  /// bhi bandhta hai (sirf headers ko nahi); cap se bada jawab
  /// [PayloadTooLargeError] deta hai.
  Future<Uint8List> _readBody(HttpClientResponse response,
      {DateTime? deadline, int? status}) async {
    final Duration limit;
    try {
      limit = _remaining(deadline);
    } on TimeoutException {
      final sub = response.listen((_) {});
      await sub.cancel();
      throw NetworkError(
          'GharBase server tak nahi pahunch paye / cannot reach '
          '$baseUrl: timeout');
    }
    final completer = Completer<Uint8List>();
    final builder = BytesBuilder();
    var total = 0;
    late StreamSubscription<List<int>> sub;
    Timer? timer;
    void fail(Object error) {
      if (completer.isCompleted) return;
      timer?.cancel();
      sub.cancel();
      completer.completeError(error);
    }

    sub = response.listen(
      (chunk) {
        total += chunk.length;
        if (total > _maxBodyBytes) {
          fail(PayloadTooLargeError(
              'Response body 16 MiB cap se bada hai / response too large',
              status: status));
          return;
        }
        builder.add(chunk);
      },
      onError: (Object e) {
        fail(NetworkError(
            'GharBase server tak nahi pahunch paye / cannot reach '
            '$baseUrl: $e'));
      },
      onDone: () {
        if (completer.isCompleted) return;
        timer?.cancel();
        completer.complete(builder.takeBytes());
      },
    );
    timer = Timer(limit, () {
      fail(NetworkError(
          'GharBase server tak nahi pahunch paye / cannot reach '
          '$baseUrl: timeout (body adhoora)'));
    });
    return completer.future;
  }

  Future<HttpClientResponse> _send(
    String method,
    String path, {
    Map<String, Object?>? query,
    List<int>? bodyBytes,
    String? contentType,
    Map<String, String>? extraHeaders,
    DateTime? deadline,
  }) async {
    try {
      final request =
          await _http.openUrl(method, _uri(path, query)).timeout(_remaining(deadline));
      // Redirect follow mat karo: session/CSRF dusri jagah nahi jana
      // chahiye, aur server ka jawab jaisa hai waisa dikhe.
      request.followRedirects = false;
      _applyHeaders(request, path, extra: extraHeaders);
      if (bodyBytes != null) {
        if (contentType != null) {
          request.headers.set(HttpHeaders.contentTypeHeader, contentType);
        }
        request.headers.contentLength = bodyBytes.length;
        request.add(bodyBytes);
      }
      final response =
          await request.close().timeout(_remaining(deadline));
      // Audit4 H1: 3xx typed error hai, cookie store nahi hoti.
      // Drain bhi deadline se bandha hai (timeout body ko bhi
      // bandhta hai, Audit4 M5).
      if (response.statusCode >= 300 && response.statusCode < 400) {
        await response.drain<void>().timeout(_remaining(deadline));
        throw ProtocolError(
            'Server ne redirect bheja; suraksha ke liye roka gaya / '
            'server sent a redirect; refused for safety',
            code: 'redirect_refused', status: response.statusCode);
      }
      _storeCookies(response.headers, response.statusCode);
      return response;
    } on TimeoutException catch (e) {
      throw NetworkError(
          'GharBase server tak nahi pahunch paye / cannot reach '
          '$baseUrl: $e');
    } on SocketException catch (e) {
      throw NetworkError(
          'GharBase server tak nahi pahunch paye / cannot reach '
          '$baseUrl: $e');
    } on HttpException catch (e) {
      throw NetworkError(
          'GharBase server tak nahi pahunch paye / cannot reach '
          '$baseUrl: $e');
    }
  }

  Future<Object?> _requestJson(
    String method,
    String path, {
    Object? body,
    Map<String, Object?>? query,
    bool? mutating,
  }) async {
    final isMutating = mutating ??
        (const {'POST', 'PATCH', 'PUT', 'DELETE'}.contains(method) &&
            path != '/api/v1/auth/login' &&
            path != '/api/v1/auth/login/mfa' &&
            path != '/api/v1/setup');
    if (isMutating) await _ensureCsrf();
    final deadline = DateTime.now().add(timeout);
    final response = await _send(
      method,
      path,
      query: query,
      bodyBytes:
          body == null ? null : utf8.encode(jsonEncode(body)),
      contentType:
          body == null ? null : 'application/json; charset=utf-8',
      deadline: deadline,
    );
    final status = response.statusCode;
    final bytes =
        await _readBody(response, deadline: deadline, status: status);
    if (status >= 300 && status < 400) {
      throw ProtocolError(
          'Redirect follow nahi hota (HTTP $status)', status: status);
    }
    if (bytes.isEmpty) {
      if (status >= 200 && status < 300) return null;
      throw errorFromEnvelope(status, null,
          retryAfter: _retryAfter(response.headers));
    }
    Object? payload;
    try {
      payload = jsonDecode(utf8.decode(bytes));
    } on FormatException catch (e) {
      if (status >= 400) {
        throw errorFromEnvelope(status, null,
            retryAfter: _retryAfter(response.headers));
      }
      throw ProtocolError(
          'Server ne JSON envelope nahi bheja (HTTP $status): $e',
          status: status);
    }
    if (payload is! Map || !payload.containsKey('ok')) {
      throw ProtocolError(
          'Response GharBase envelope {ok, data|error} nahi hai',
          status: status);
    }
    if (payload['ok'] == true) {
      if (status >= 400) {
        throw ProtocolError('Envelope ok=true lekin HTTP $status',
            status: status);
      }
      _captureAuth(payload['data']);
      return payload['data'];
    }
    throw errorFromEnvelope(status, payload['error'],
        retryAfter: _retryAfter(response.headers));
  }

  Map<String, Object?> _unwrap(Object? data, String key) {
    final map = _asMap(data);
    final inner = map[key];
    return inner is Map ? inner.cast<String, Object?>() : map;
  }

  // -- auth ------------------------------------------------------------

  /// Public health: `{status, service}`.
  Future<Map<String, Object?>> health() async =>
      _asMap(await _requestJson('GET', '/api/v1/health'));

  /// `{"needs_setup": bool}` — pehla admin bana hai ya nahi.
  Future<Map<String, Object?>> setupStatus() async =>
      _asMap(await _requestJson('GET', '/api/v1/setup/status'));

  /// Pehla admin banao (one-time token server console par chhapa
  /// hota hai). Naya admin login ho jata hai; user return hota hai.
  Future<Map<String, Object?>> setup(
      String email, String password, String setupToken) async {
    // Audit4 L5: login ki tarah setup bhi pehle stale auth saaf
    // karta hai; fail setup purana session/user nahi chhodta aur
    // setup request purani cookie/CSRF nahi le jati.
    _clearAuthState();
    final data = await _requestJson('POST', '/api/v1/setup', body: {
      'email': email,
      'password': password,
      'setup_token': setupToken,
    });
    return _unwrap(data, 'user');
  }

  void _clearAuthState() {
    _cookies.clear();
    _csrfToken = null;
    user = null;
  }

  String _checkMfaCode(Object code) {
    // Audit4 L12: sirf String ya 6-digit int chalega. bool/double/
    // list/map ko stringify karke server tak nahi bhejte.
    final String text;
    if (code is int) {
      if (code < 0 || code > 999999) {
        throw ValidationError(
            'MFA code 6-digit int ya string ho / MFA code must be '
            'a 6-digit int or a string');
      }
      text = code.toString().padLeft(6, '0');
    } else if (code is String) {
      text = code.trim();
    } else {
      throw ValidationError(
          'MFA code string ya int ho / MFA code must be a string '
          'or an int, got ${code.runtimeType}');
    }
    if (text.isEmpty) {
      throw ValidationError(
          'MFA code khali nahi ho sakta / MFA code is required');
    }
    return text;
  }

  /// Login karo; session cookie rakhi jati hai. User return hota hai.
  ///
  /// MFA account par password kadam akela session NAHI banata. Bina
  /// code ke [MfaRequiredError] milega (challenge token ke saath;
  /// local auth saaf kar diya jata hai taaki purana session is login
  /// jaisa na lage) aur [completeMfaLogin] se pura karo. Ya
  /// [mfaCode] do (TOTP/recovery, server maange tabhi lagega) ya
  /// [mfaCodeProvider] — challenge map lekar code dene wala function
  /// (null/khali diya to [MfaRequiredError] phir milega). Koi bypass
  /// nahi: session tabhi jab server dusra kadam pass kare.
  Future<Map<String, Object?>> login(
    String email,
    String password, {
    Object? mfaCode,
    FutureOr<String?> Function(Map<String, Object?> challenge)?
        mfaCodeProvider,
  }) async {
    if (mfaCode != null && mfaCodeProvider != null) {
      throw ValidationError(
          'mfaCode ya mfaCodeProvider, dono nahi / pass one');
    }
    final checkedCode = mfaCode == null ? null : _checkMfaCode(mfaCode);
    // Audit3 L2: har login koshish pehle local auth gira deti hai,
    // taaki fail account-switch purane user ko me() mein na dikhaye.
    _clearAuthState();
    final data = await _requestJson('POST', '/api/v1/auth/login',
        body: {'email': email, 'password': password});
    final map = _asMap(data);
    if (map['mfa_required'] == true) {
      final challenge = map['challenge_token'];
      if (challenge is! String || challenge.isEmpty) {
        throw ProtocolError(
            'Server ne mfa_required bheja par challenge_token nahi',
            status: 200);
      }
      _clearAuthState();
      clearApiKey(); // MFA-pending mein API key bhi band
      final required = MfaRequiredError(
        (map['message_hi'] as String?) ??
            (map['message_hinglish'] as String?) ??
            'Password sahi hai. Ab authenticator app ka code dalo.',
        challengeToken: challenge,
        expiresAt: map['expires_at'] as num?,
        messageHi: map['message_hi'] as String?,
        messageHinglish: map['message_hinglish'] as String?,
        messageEn: 'Password accepted; MFA code required.',
      );
      String? code = checkedCode;
      if (code == null && mfaCodeProvider != null) {
        final provided = await mfaCodeProvider({
          'challenge_token': challenge,
          'expires_at': map['expires_at'],
          'message_hi': map['message_hi'],
          'message_hinglish': map['message_hinglish'],
        });
        if (provided == null || provided.trim().isEmpty) throw required;
        code = _checkMfaCode(provided);
      }
      if (code == null) throw required;
      return completeMfaLogin(challenge, code);
    }
    return _unwrap(data, 'user');
  }

  /// Login ka dusra kadam: challenge + TOTP/recovery code -> session.
  /// Galat/khatm challenge par [AuthError] (`mfa_invalid`); session
  /// nahi banta aur local auth saaf rehta hai. Challenge short-lived
  /// aur attempt-capped hai — mar jaye to [login] se phir shuru karo.
  Future<Map<String, Object?>> completeMfaLogin(
      String challengeToken, Object code) async {
    if (challengeToken.trim().isEmpty) {
      throw ValidationError(
          'challenge_token khali nahi ho sakta / challenge_token is required');
    }
    final checked = _checkMfaCode(code);
    _clearAuthState();
    final data = await _requestJson('POST', '/api/v1/auth/login/mfa',
        body: {'challenge_token': challengeToken.trim(), 'code': checked});
    return _unwrap(data, 'user');
  }

  /// Logout server par bhi, local cookie/CSRF/API key bhi saaf
  /// (hamesha, server error par bhi).
  Future<void> logout() async {
    try {
      await _requestJson('POST', '/api/v1/auth/logout', body: {});
    } finally {
      _clearAuthState();
      clearApiKey();
    }
  }

  /// Current user; login na ho to [AuthError]. CSRF bhi refresh hota hai.
  Future<Map<String, Object?>> me() async =>
      _unwrap(await _requestJson('GET', '/api/v1/auth/me'), 'user');

  // -- table admin -----------------------------------------------------

  /// Is user ko dikhne wali tables ke naam.
  Future<List<Object?>> listTables() async {
    final data = _asMap(await _requestJson('GET', '/api/v1/tables'));
    final tables = data['tables'];
    return tables is List ? tables : const [];
  }

  /// Table banao (admin). Columns jaise
  /// `{'name': 'balance', 'type': 'int', 'required': true}`;
  /// types: text/int/real/bool/datetime/json/reference.
  Future<Map<String, Object?>> createTable(
      String name, List<Map<String, Object?>> columns) async {
    _checkTable(name);
    final data = await _requestJson('POST', '/api/v1/tables',
        body: {'name': name, 'columns': columns});
    return _unwrap(data, 'table');
  }

  Future<Map<String, Object?>> describeTable(String name) async {
    _checkTable(name);
    return _unwrap(
        await _requestJson('GET', '/api/v1/tables/$name'), 'table');
  }

  /// Admin: table kholo/band karo. Rules: admin/member/public.
  Future<Map<String, Object?>> setTablePermissions(
    String name, {
    String? readRule,
    String? writeRule,
    bool? ownerOnly,
    String? adminPassword,
  }) async {
    _checkTable(name);
    final body = <String, Object?>{
      if (readRule != null) 'read_rule': readRule,
      if (writeRule != null) 'write_rule': writeRule,
      if (ownerOnly != null) 'owner_only': ownerOnly,
      // Audit8 M1: widening needs the admin password (step-up).
      if (adminPassword != null) 'admin_password': adminPassword,
    };
    final data = await _requestJson(
        'PATCH', '/api/v1/tables/$name/permissions',
        body: body);
    return _unwrap(data, 'table');
  }

  // -- table CRUD ------------------------------------------------------

  /// Ek page: `{"rows", "limit", "offset", "total", "next_cursor"}`.
  /// Gehri paging ke liye pichle page ka `next_cursor` [cursor] mein
  /// do (keyset seek, har gehrai par same cost), bade [offset] ki
  /// jagah. [filters] [GharFilter] list hai; value ka type bacha
  /// rehta hai (int int, Hindi text text, `in` list, `is_null` bool).
  Future<Map<String, Object?>> listRows(
    String table, {
    List<GharFilter>? filters,
    String? sort,
    int? limit = 50,
    int offset = 0,
    String? cursor,
  }) async {
    _checkTable(table);
    _checkPagination(limit, offset);
    if (cursor != null && offset != 0) {
      throw ValidationError(
          'offset ya cursor, dono nahi / pass either offset or cursor');
    }
    final query = <String, Object?>{'offset': '$offset'};
    if (cursor != null) query['cursor'] = cursor;
    if (limit != null) query['limit'] = '$limit';
    if (sort != null) query['sort'] = sort;
    if (filters != null && filters.isNotEmpty) {
      query['filter'] = filters.map((f) => f.encode()).toList();
    }
    return _asMap(await _requestJson(
        'GET', '/api/v1/tables/$table/rows',
        query: query));
  }

  /// Saari matching rows, page apne-aap (cursor jab server de,
  /// warna offset fallback).
  ///
  /// Audit10 L7: bounded by [maxPages] (default 10,000 pages;
  /// pass null explicitly for unbounded) so a buggy/hostile
  /// server returning ever-incrementing cursors cannot loop
  /// forever (seenCursors is bounded by the same cap).
  Stream<Map<String, Object?>> iterRows(
    String table, {
    int pageSize = 100,
    List<GharFilter>? filters,
    String? sort,
    int? maxPages = defaultMaxPages,
  }) async* {
    if (maxPages != null && maxPages < 1) {
      throw ValidationError(
          'maxPages positive int ya null hona chahiye / '
          'maxPages must be a positive int or null');
    }
    var offset = 0;
    String? cursor;
    final seenCursors = <String>{};
    var pages = 0;
    while (true) {
      if (maxPages != null && pages >= maxPages) {
        throw ProtocolError(
            'iterRows $maxPages pages se aage gaya / '
            'pagination page bound exceeded (maxPages)');
      }
      pages += 1;
      final page = await listRows(table,
          filters: filters,
          sort: sort,
          limit: pageSize,
          offset: offset,
          cursor: cursor);
      final rows = page['rows'];
      final list = rows is List ? rows : const [];
      for (final row in list) {
        if (row is Map) yield row.cast<String, Object?>();
      }
      if (list.isEmpty) return;
      final next = page['next_cursor'];
      if (next is String && next.isNotEmpty) {
        // Audit4 L7: dohraaya cursor matlab server aage nahi badh
        // raha; hamesha ke loop ki jagah saaf error do.
        if (!seenCursors.add(next)) {
          throw ProtocolError(
              'Server ne dohraaya next_cursor bheja; paging roki');
        }
        cursor = next;
        offset = 0;
        continue;
      }
      if (page.containsKey('next_cursor')) return;
      offset += list.length;
      final total = page['total'];
      if ((total is num && offset >= total) || list.length < pageSize) {
        return;
      }
    }
  }

  Future<Map<String, Object?>> getRow(String table, Object rowId) async {
    _checkTable(table);
    final data = await _requestJson(
        'GET', '/api/v1/tables/$table/rows/${_checkId(rowId, 'row id')}');
    return _unwrap(data, 'row');
  }

  Future<Map<String, Object?>> insertRow(
      String table, Map<String, Object?> values) async {
    _checkTable(table);
    final data = await _requestJson(
        'POST', '/api/v1/tables/$table/rows',
        body: values);
    return _unwrap(data, 'row');
  }

  Future<Map<String, Object?>> updateRow(
      String table, Object rowId, Map<String, Object?> values) async {
    _checkTable(table);
    if (values.isEmpty) {
      throw ValidationError('values non-empty map hona chahiye');
    }
    final data = await _requestJson(
        'PATCH', '/api/v1/tables/$table/rows/${_checkId(rowId, 'row id')}',
        body: values);
    return _unwrap(data, 'row');
  }

  Future<Map<String, Object?>> deleteRow(String table, Object rowId) async {
    _checkTable(table);
    return _asMap(await _requestJson(
        'DELETE', '/api/v1/tables/$table/rows/${_checkId(rowId, 'row id')}'));
  }

  // -- reference options / Hindi search --------------------------------

  /// `reference` column ke picker options: sirf tumhe dikhne wali
  /// rows; hidden column kabhi search/show nahi hota. [selected]
  /// current value ko pehle pin karta hai, sirf jab woh dikhti bhi ho.
  Future<Map<String, Object?>> referenceOptions(
    String table,
    String column, {
    String? query,
    int limit = 100,
    int? selected,
  }) async {
    _checkTable(table);
    if (!_tableRe.hasMatch(column)) {
      throw ValidationError('Invalid column name "$column"');
    }
    if (limit < 1 || limit > 500) {
      throw ValidationError('limit 1..500 ka int ho');
    }
    if (selected != null && selected < 1) {
      throw ValidationError('selected positive int ho');
    }
    final q = <String, Object?>{'limit': '$limit'};
    if (query != null && query.isNotEmpty) q['q'] = query;
    if (selected != null) q['selected'] = '$selected';
    return _asMap(await _requestJson(
        'GET', '/api/v1/tables/$table/reference-options/$column',
        query: q));
  }

  /// Hindi samajhkar khoj: किताब se पुस्तक/kitab/book bhi milega,
  /// क़िला/किला fold honge — sirf is mode mein; exact `search`
  /// nukta ka farq rakhta hai.
  Future<Map<String, Object?>> searchHi(
    String table,
    String column,
    String term, {
    List<GharFilter>? filters,
    String? sort,
    int? limit = 50,
    int offset = 0,
    String? cursor,
  }) {
    if (term.trim().isEmpty) {
      throw ValidationError(
          'search_hi ko asal shabd chahiye / term is required');
    }
    return listRows(table,
        filters: [GharFilter(column, 'search_hi', term), ...?filters],
        sort: sort,
        limit: limit,
        offset: offset,
        cursor: cursor);
  }

  // -- CSV import/export ------------------------------------------------

  /// CSV import dry-run: .csv pehle upload jail mein hona chahiye
  /// ([uploadFile]). Kuch likha nahi jata; plan return hota hai.
  Future<Map<String, Object?>> previewCsvImport(
    String table,
    String fileId, {
    Map<String, Object?>? mapping,
  }) async {
    _checkTable(table);
    final data = await _requestJson(
        'POST', '/api/v1/tables/$table/import/preview',
        body: {
          'file_id': fileId,
          if (mapping != null) 'mapping': mapping,
        });
    return _unwrap(data, 'import');
  }

  /// Jailed .csv import karo. [mode] `all_or_nothing` (default: ek
  /// row galat to kuch nahi) ya `skip_errors`. Rows tumhari hongi;
  /// hidden column import nahi hota.
  Future<Map<String, Object?>> importCsv(
    String table,
    String fileId, {
    Map<String, Object?>? mapping,
    String mode = 'all_or_nothing',
  }) async {
    _checkTable(table);
    if (mode != 'all_or_nothing' && mode != 'skip_errors') {
      throw ValidationError('mode all_or_nothing ya skip_errors ho');
    }
    final data = await _requestJson(
        'POST', '/api/v1/tables/$table/import',
        body: {
          'file_id': fileId,
          'mode': mode,
          if (mapping != null) 'mapping': mapping,
        });
    return _unwrap(data, 'import');
  }

  /// Formula-safe CSV export. Return:
  /// `{"body": Uint8List, "text": String, "filename",
  /// "exported_rows", "total_rows", "truncated"}` — truncation
  /// (10,000-row / 16 MiB cap) dikhta hai, chhupta nahi. Hidden
  /// column member ko export nahi hota.
  Future<Map<String, Object?>> exportCsv(String table) async {
    _checkTable(table);
    final path = '/api/v1/tables/$table/export.csv';
    final deadline = DateTime.now().add(timeout);
    final response = await _send('GET', path, deadline: deadline);
    final status = response.statusCode;
    final bytes =
        await _readBody(response, deadline: deadline, status: status);
    if (status >= 300 && status < 400) {
      throw ProtocolError(
          'Redirect follow nahi hota (HTTP $status)', status: status);
    }
    if (status >= 400) {
      throw _errorFromRaw(status, bytes, response.headers);
    }
    int? intHeader(String name) {
      final raw = response.headers.value(name);
      return raw == null ? null : int.tryParse(raw);
    }

    final disposition =
        response.headers.value('content-disposition') ?? '';
    final match = RegExp(r'filename="([^"]+)"').firstMatch(disposition);
    var text = utf8.decode(bytes, allowMalformed: true);
    if (text.startsWith('\uFEFF')) text = text.substring(1);
    return {
      'body': bytes,
      'text': text,
      'filename': _safeFilename(match?.group(1), '$table.csv'),
      'exported_rows': intHeader('x-gharbase-exported-rows'),
      'total_rows': intHeader('x-gharbase-total-rows'),
      'truncated':
          (response.headers.value('x-gharbase-truncated') ?? '')
                  .toLowerCase() ==
              'true',
    };
  }

  GharBaseError _errorFromRaw(
      int status, List<int> bytes, HttpHeaders headers) {
    Object? error;
    try {
      final payload = jsonDecode(utf8.decode(bytes));
      if (payload is Map) error = payload['error'];
    } on FormatException {
      error = null;
    }
    return errorFromEnvelope(status, error,
        retryAfter: _retryAfter(headers));
  }

  // -- webhooks admin (admin session only) ------------------------------

  /// `{"webhooks": [...], "counts": {...}}` — secret/payload kabhi
  /// list nahi hote. API key webhook manage nahi kar sakti.
  Future<Map<String, Object?>> listWebhooks() async =>
      _asMap(await _requestJson('GET', '/api/v1/webhooks'));

  /// Webhook banao (admin). URL public HTTPS hona chahiye (SSRF
  /// bandish server par). `signing_secret` sirf ek baar dikhta hai —
  /// abhi copy karo, log kabhi mat karo. Hidden column payload mein
  /// kabhi nahi jata, configure karne par bhi nahi.
  Future<Map<String, Object?>> createWebhook(
    String name,
    String url, {
    List<String>? events,
    List<String>? tables,
    List<String>? fields,
    String? adminPassword,
  }) async {
    return _asMap(await _requestJson('POST', '/api/v1/webhooks', body: {
      'name': name,
      'url': url,
      if (events != null) 'events': events,
      if (tables != null) 'tables': tables,
      if (fields != null) 'fields': fields,
      // Audit8 M1: creating an exfil endpoint needs step-up.
      if (adminPassword != null) 'admin_password': adminPassword,
    }));
  }

  Future<Map<String, Object?>> getWebhook(Object webhookId) async =>
      _asMap(await _requestJson(
          'GET', '/api/v1/webhooks/${_checkId(webhookId, 'webhook id')}'));

  /// name/url/events/tables/fields/enabled badlo (admin). Galat key
  /// client par hi ruk jati hai.
  Future<Map<String, Object?>> updateWebhook(
      Object webhookId, Map<String, Object?> changes) async {
    const allowed = {
      'name', 'url', 'events', 'tables', 'fields', 'enabled',
      'admin_password'
    };
    final unknown = changes.keys.where((k) => !allowed.contains(k)).toList();
    if (unknown.isNotEmpty || changes.isEmpty) {
      throw ValidationError(
          'updateWebhook keys $allowed mein se hon; galat: $unknown');
    }
    final data = await _requestJson(
        'PATCH', '/api/v1/webhooks/${_checkId(webhookId, 'webhook id')}',
        body: changes);
    return _unwrap(data, 'webhook');
  }

  /// Audit9 L6: delete/rotate/test par step-up -- adminPassword do.
  Future<Map<String, Object?>> deleteWebhook(Object webhookId,
          {String? adminPassword}) async =>
      _asMap(await _requestJson('DELETE',
          '/api/v1/webhooks/${_checkId(webhookId, 'webhook id')}',
          body: {
            if (adminPassword != null) 'admin_password': adminPassword,
          }));

  /// Naya signing secret, ek baar dikhta hai; purana turant band.
  Future<Map<String, Object?>> rotateWebhookSecret(Object webhookId,
          {String? adminPassword}) async =>
      _asMap(await _requestJson(
          'POST',
          '/api/v1/webhooks/${_checkId(webhookId, 'webhook id')}/rotate-secret',
          body: {
            if (adminPassword != null) 'admin_password': adminPassword,
          }));

  /// Test delivery queue karo aur ek bounded koshish abhi karo.
  Future<Map<String, Object?>> testWebhook(Object webhookId,
          {String? adminPassword}) async =>
      _asMap(await _requestJson(
          'POST',
          '/api/v1/webhooks/${_checkId(webhookId, 'webhook id')}/test',
          body: {
            if (adminPassword != null) 'admin_password': adminPassword,
          }));

  // -- files -------------------------------------------------------------

  // Server extension allowlist (storage.py); client par pehle check
  // taaki error saaf mile, bytes bhejne se pehle.
  static const Set<String> allowedExtensions = {
    '.png', '.jpg', '.jpeg', '.gif', '.webp', '.pdf',
    '.txt', '.csv', '.md', '.zip', '.docx', '.xlsx',
  };

  /// Ek file upload karo; file record `{id, ...}` return hota hai.
  /// Wire format: raw bytes `POST /api/v1/files?filename=<name>` —
  /// multipart NAHI. Server extension + magic bytes + quota phir
  /// check karta hai.
  Future<Map<String, Object?>> uploadFile(
      List<int> bytes, String filename) async {
    final safeName =
        filename.replaceAll(RegExp(r'[\r\n"\\/]'), '_').trim();
    final dot = safeName.lastIndexOf('.');
    final ext = dot < 0 ? '' : safeName.substring(dot).toLowerCase();
    if (!allowedExtensions.contains(ext)) {
      throw ValidationError(
          'filename extension "${ext.isEmpty ? '(none)' : ext}" allowed '
          'nahi hai; chalega: $allowedExtensions');
    }
    await _ensureCsrf();
    final deadline = DateTime.now().add(timeout);
    final response = await _send(
      'POST',
      '/api/v1/files',
      query: {'filename': safeName},
      bodyBytes: bytes,
      contentType: 'application/octet-stream',
      deadline: deadline,
    );
    final status = response.statusCode;
    final raw =
        await _readBody(response, deadline: deadline, status: status);
    if (status >= 300 && status < 400) {
      throw ProtocolError(
          'Redirect follow nahi hota (HTTP $status)', status: status);
    }
    Object? payload;
    try {
      payload = jsonDecode(utf8.decode(raw));
    } on FormatException {
      if (status >= 400) throw _errorFromRaw(status, raw, response.headers);
      throw ProtocolError('Upload response JSON envelope nahi hai',
          status: status);
    }
    if (payload is Map && payload['ok'] == true) {
      return _unwrap(payload['data'], 'file');
    }
    throw errorFromEnvelope(
        status, payload is Map ? payload['error'] : null,
        retryAfter: _retryAfter(response.headers));
  }

  /// File padhkar upload karo (dart:io File).
  Future<Map<String, Object?>> uploadFileFromPath(String path,
      {String? filename, int maxUploadBytes = 10 * 1024 * 1024}) async {
    // Audit9 platform L7: size cap BEFORE reading whole file
    // (server per-file default 10 MiB); bounded read too, in
    // case the file grows between stat and read.
    final file = File(path);
    if (await file.length() > maxUploadBytes) {
      throw ValidationError(
          'File bahut badi hai (>$maxUploadBytes bytes) / upload '
          'exceeds the $maxUploadBytes-byte cap');
    }
    final chunks = <int>[];
    await for (final chunk in file.openRead()) {
      chunks.addAll(chunk);
      if (chunks.length > maxUploadBytes) {
        throw ValidationError(
            'File bahut badi hai (>$maxUploadBytes bytes) / upload '
            'exceeds the $maxUploadBytes-byte cap');
      }
    }
    return uploadFile(
        Uint8List.fromList(chunks), filename ?? file.uri.pathSegments.last);
  }

  /// `{"files": [...], "limit", "offset", "total"}` — server total
  /// nahi bhejta to `total` null rehta hai, nakli number nahi banta.
  Future<Map<String, Object?>> listFiles(
      {int? limit = 50, int offset = 0}) async {
    _checkPagination(limit, offset);
    final query = <String, Object?>{'offset': '$offset'};
    if (limit != null) query['limit'] = '$limit';
    final data = _asMap(
        await _requestJson('GET', '/api/v1/files', query: query));
    data.putIfAbsent('limit', () => limit);
    data.putIfAbsent('offset', () => offset);
    data.putIfAbsent('total', () => null);
    return data;
  }

  /// Ek file ke raw bytes (envelope nahi).
  Future<Uint8List> downloadFile(Object fileId) async {
    final deadline = DateTime.now().add(timeout);
    final response = await _send(
        'GET', '/api/v1/files/${_checkId(fileId, 'file id')}',
        deadline: deadline);
    final status = response.statusCode;
    final bytes =
        await _readBody(response, deadline: deadline, status: status);
    if (status >= 300 && status < 400) {
      throw ProtocolError(
          'Redirect follow nahi hota (HTTP $status)', status: status);
    }
    if (status >= 400) {
      throw _errorFromRaw(status, bytes, response.headers);
    }
    return bytes;
  }

  /// File [destPath] par likho; likha gaya path return hota hai.
  Future<String> downloadTo(Object fileId, String destPath) async {
    final bytes = await downloadFile(fileId);
    await File(destPath).writeAsBytes(bytes, flush: true);
    return destPath;
  }

  Future<Map<String, Object?>> deleteFile(Object fileId) async =>
      _asMap(await _requestJson(
          'DELETE', '/api/v1/files/${_checkId(fileId, 'file id')}'));

  // -- realtime (SSE) ----------------------------------------------------

  /// Realtime events ka stream: `GET /api/v1/events?table=<table>`
  /// (table zaroori hai — server par all-tables stream nahi hai).
  /// Events `row.created`/`row.updated`/`row.deleted`,
  /// `data = {"table": ..., "row": {...}}`. Heartbeat comment frames
  /// chhod diye jate hain. Subscription cancel karne se connection
  /// band ho jata hai. Permission flip/logout par server stream
  /// band kar deta hai — phir dobara subscribe karo.
  Stream<GharBaseEvent> subscribe(String table) {
    _checkTable(table);
    late StreamController<GharBaseEvent> controller;
    final parser = _SseParser();
    HttpClientResponse? response;
    StreamSubscription<String>? sub;
    var cancelled = false;

    Future<void> start() async {
      try {
        // Stream long-lived hai: yahan timeout nahi lagta.
        final request = await _http.openUrl(
            'GET', _uri('/api/v1/events', {'table': table}));
        request.followRedirects = false;
        _applyHeaders(request, '/api/v1/events',
            extra: {'Accept': 'text/event-stream'});
        response = await request.close();
        // _storeCookies 3xx/error par kuch store nahi karta
        // (Audit4 H1/M2); galat status ka body cap ke saath
        // padho (M6), aur 3xx stream nahi hai — typed
        // redirect_refused error (H1/L10).
        _storeCookies(response!.headers, response!.statusCode);
        if (response!.statusCode != 200) {
          final bytes = await _readBody(response!,
              status: response!.statusCode);
          if (response!.statusCode >= 300 &&
              response!.statusCode < 400) {
            throw ProtocolError(
                'Server ne redirect bheja; suraksha ke liye roka gaya / '
                'server sent a redirect; refused for safety',
                code: 'redirect_refused',
                status: response!.statusCode);
          }
          throw _errorFromRaw(
              response!.statusCode, bytes, response!.headers);
        }
        // Audit4 L10: redirect follow nahi hota, isliye 3xx body ko
        // SSE samajhkar parse mat karo. Sirf 200 +
        // text/event-stream asal stream hai.
        final contentType =
            (response!.headers.contentType?.mimeType ?? '')
                .toLowerCase();
        if (response!.statusCode != 200 ||
            contentType != 'text/event-stream') {
          final status = response!.statusCode;
          try {
            final socket = await response!.detachSocket();
            socket.destroy();
          } on Object {
            // Connection pehle hi band hai; kuch nahi karna.
          }
          throw ProtocolError(
              'Events stream 200 text/event-stream nahi hai '
              '(HTTP $status, $contentType)',
              status: status);
        }
        if (cancelled) {
          await response!.detachSocket().then((s) => s.destroy());
          return;
        }
        // LineSplitter unbounded line jama karta hai, isliye khud
        // buffer karo: 1 MiB se lambi line/event par stream error.
        var buffer = '';
        var pos = 0; // Audit9 platform L6: offset, not
        // substring-per-line (quadratic on tiny lines)
        sub = response!.transform(utf8.decoder).listen(
          (chunk) {
            buffer += chunk;
            try {
              var newline = buffer.indexOf('\n', pos);
              while (newline >= 0) {
                var line = buffer.substring(pos, newline);
                pos = newline + 1;
                if (line.endsWith('\r')) {
                  line = line.substring(0, line.length - 1);
                }
                final event = parser.addLine(line);
                if (event != null && !controller.isClosed) {
                  controller.add(event);
                }
                newline = buffer.indexOf('\n', pos);
              }
              if (pos > 0) {
                buffer = buffer.substring(pos);
                pos = 0;
              }
              if (buffer.length > _maxSseBytes) {
                throw ProtocolError(
                    'SSE line 1 MiB cap se badi hai');
              }
            } on GharBaseError catch (e) {
              if (!controller.isClosed) {
                controller.addError(e);
                controller.close();
              }
              sub?.cancel();
            }
          },
          onError: (Object e) {
            if (!controller.isClosed) controller.addError(e);
          },
          onDone: () {
            if (!controller.isClosed) controller.close();
          },
        );
      } on GharBaseError catch (e) {
        if (!controller.isClosed) {
          controller.addError(e);
          await controller.close();
        }
      } on SocketException catch (e) {
        if (!controller.isClosed) {
          controller.addError(NetworkError(
              'GharBase server tak nahi pahunch paye / cannot reach '
              '$baseUrl: $e'));
          await controller.close();
        }
      } on HttpException catch (e) {
        if (!controller.isClosed) {
          controller.addError(NetworkError(
              'GharBase server tak nahi pahunch paye / cannot reach '
              '$baseUrl: $e'));
          await controller.close();
        }
      }
    }

    controller = StreamController<GharBaseEvent>(
      onListen: () {
        start();
      },
      onCancel: () async {
        cancelled = true;
        await sub?.cancel();
        final r = response;
        if (r != null) {
          try {
            final socket = await r.detachSocket();
            socket.destroy();
          } on Object {
            // Connection pehle hi band hai; kuch nahi karna.
          }
        }
      },
    );

    return controller.stream;
  }
}

/// SSE line parser (spec: fields, comments, multi-line `data:`,
/// blank line dispatch; bina final blank line wala event girta hai).
class _SseParser {
  String _eventName = 'message';
  List<String> _dataLines = [];
  String? _eventId;
  int? _retryMs;
  int _eventBytes = 0;

  GharBaseEvent? addLine(String line) {
    if (utf8.encode(line).length > _maxSseBytes) {
      throw ProtocolError('SSE line 1 MiB cap se badi hai');
    }
    if (line.isEmpty) {
      GharBaseEvent? out;
      if (_dataLines.isNotEmpty || _eventName != 'message') {
        final text = _dataLines.join('\n');
        Object? data;
        if (text.isEmpty) {
          data = null;
        } else {
          try {
            data = jsonDecode(text);
          } on FormatException {
            data = text;
          }
        }
        out = GharBaseEvent(
            event: _eventName, data: data, id: _eventId, retry: _retryMs);
      }
      _eventName = 'message';
      _dataLines = [];
      _retryMs = null;
      _eventBytes = 0;
      return out;
    }
    if (line.startsWith(':')) return null; // heartbeat comment
    final colon = line.indexOf(':');
    final field = colon < 0 ? line : line.substring(0, colon);
    var value = colon < 0 ? '' : line.substring(colon + 1);
    if (value.startsWith(' ')) value = value.substring(1);
    _eventBytes += utf8.encode(value).length + 1;
    if (_eventBytes > _maxSseBytes) {
      throw ProtocolError('SSE event 1 MiB cap se bada hai');
    }
    switch (field) {
      case 'data':
        _dataLines.add(value);
      case 'event':
        _eventName = value.isEmpty ? 'message' : value;
      case 'id':
        if (!value.contains('\u0000')) _eventId = value;
      case 'retry':
        _retryMs = _clampRetry(value);
    }
    return null;
  }
}
