"""SSRF-safe webhook outbox for GharBase (Wave 15 Task 117).

Honest scope
------------
Webhooks are the one place GharBase deliberately talks to the
internet, so the rules are narrow and fail closed:

- **Admin-configured HTTPS URLs only.** No HTTP, no userinfo, no
  fragment, port 443 only, no localhost / ``.local`` / ``.internal``
  style names, no single-label intranet names, no numeric-IP tricks
  (decimal/octal/hex forms are refused, not reinterpreted).
- **Every resolved address must be a public unicast IP.** At create
  time an IP-literal URL is checked directly; at delivery time the
  hostname is resolved and *all* answers must be public — one
  private/loopback/link-local/metadata answer refuses the whole
  delivery. IPv4-mapped, 6to4 and NAT64 well-known
  (``64:ff9b::/96``) embeddings are unwrapped and the embedded
  IPv4 is checked too, so ``64:ff9b::a9fe:a9fe`` (NAT64 for
  169.254.169.254) is refused. Teredo (``2001::/32``) and
  ISATAP-embedded (``::5efe:a.b.c.d``) forms are refused whole
  (Audit10 platform M4: the Teredo *server* half and the ISATAP
  embedded IPv4 were never judged, so a private embedded
  address looked public). The NAT64 local-use prefix
  ``64:ff9b:1::/48`` is refused whole (Audit5 M6): its RFC 6052
  /48 embedding does not put the IPv4 in the last 32 bits, and a
  local-use translator prefix is never a legitimate public
  webhook target anyway -- even a public embedded IPv4 is
  refused there.
- **DNS rebinding cannot swap the target.** The default transport
  connects to a validated IP directly and wraps TLS with SNI +
  certificate hostname verification for the original hostname. The
  hostname is never re-resolved by the HTTP layer.
- **Redirects are never followed.** A 3xx is just a failed delivery
  (recorded, retried like other failures); the ``Location`` header
  is never requested, so a public receiver cannot bounce GharBase
  into the LAN.
- **Signed payloads.** Each endpoint gets a signing secret shown
  exactly once at create/rotate. The secret itself is never stored:
  it is derived with HMAC-SHA256 from the server secret + a stored
  random salt, so a stolen ``webhooks.db`` alone does not reveal it
  (the server secret lives in ``config.json``, which is never
  backed up). Deliveries carry
  ``X-GharBase-Signature: t=<unix>,v1=<hex>`` where the hex is
  HMAC-SHA256 over ``"<t>.<raw body>"`` — verify with
  :func:`verify_signature` and reject old timestamps.
- **Only configured fields leave.** A delivery's ``data`` contains
  the row ``id`` plus the endpoint's configured ``fields`` that are
  present in the row — nothing else. Hidden columns are stripped
  even if configured (the app passes the hidden set at enqueue).
  ``owner_id`` is sent only if explicitly configured.
- **Outbox, not fire-and-forget.** Deliveries persist in
  ``webhooks.db`` with bounded retries and exponential backoff;
  a crashed claim is reclaimable. ``webhooks.db`` is excluded from
  backups (like ``email.db``): after a restore, endpoints must be
  re-created and receivers given fresh secrets — a restored backup
  must never resurrect outbound calls to yesterday's URLs.
- **Audit without secrets.** Create/update/delete/rotate/test and
  every delivery outcome are audit-logged with endpoint id, host,
  event, table, attempt and status code only — never the URL query
  string, payload, row values, or secret.

Audit5 L1-L3: resolver/transport attempt threads are bounded by a
semaphore pool (``MAX_ATTEMPT_THREADS``) -- an abandoned (timed-out)
thread keeps its slot until it actually exits, so hanging DNS /
transports cannot accumulate threads without bound; later attempts
wait only until their own deadline, then fail as ``timeout`` with no
new thread. Pool active/abandoned/rejected counts are in ``counts()``.
Poisoned stored rows (invalid ``events_json``/``tables_json``/
``fields_json``, non-dict ``payload_json``/``data``) are isolated per
endpoint/delivery: that endpoint is skipped/dropped, others proceed.
URL paths/queries must be ASCII (percent-encode anything else);
signing secrets must decode to >=16 bytes and signature headers are
strictly validated (hex ``v1``, digit ``t``) with no TypeError path.

Honest limits: delivery is at-least-once (receivers must dedupe on
the delivery id); every attempt has a total wall-clock deadline
(Audit4 M1: connect+TLS+trickling read+DNS together, and one
``deliver_due`` run has its own budget so the job queue cannot be
stalled by slow receivers; Audit5 M4: the deadline watchdog
shuts the socket down before closing it, because a bare
``close()`` does not interrupt a ``recv`` blocked in another
thread -- e.g. ``http.client`` parsing trickled response
headers); the outbox is byte-capped as well as
count-capped (Audit4 M3); narrowing an endpoint's fields/tables/
events or changing its URL drops its pending *and* claimed
(``sending``) deliveries (Audit5 M5: a stale claim must never be
reclaimed and sent to the new URL under the new config), and the
payload is re-filtered against the current config + hidden columns
at delivery time (Audit4 M4). Audit18 platform M2: a claimed
delivery re-reads its endpoint immediately before transport (and
once before DNS), so a disable/delete/URL-change/secret-rotation/
narrowing that lands while the attempt is still in DNS drops it
typed, count no attempt, instead of sending row data to the old
host signed with the old secret; disable/rotate also mark claimed
rows dropped at edit time, like narrowing drops them.
The honest residual is an attempt already on the wire (or in the instant between that final
re-read and the wire) when the admin edits: it cannot be recalled,
but its conditional finish then writes nothing. DNS
answers are validated at
delivery time, so a hostname that later turns private simply stops
receiving (failures recorded, endpoint auto-disabled after repeated
dead deliveries); the dashboard Webhooks page (admin only, Task 149)
drives this same admin API.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import socket
import sqlite3
import ssl
import threading
import unicodedata
import time
import uuid
from email.utils import parsedate_to_datetime
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, Sequence

log = logging.getLogger("gharbase.webhooks")
from urllib.parse import urlsplit

try:
    from .identity import chmod_sqlite_files, prepare_private_sqlite
except ImportError:  # standalone module use (copied out of the package)
    from identity import chmod_sqlite_files, prepare_private_sqlite

__all__ = [
    "WebhookError", "WebhookNotFound", "WebhookTransportError",
    "WebhookRequest", "WebhookResponse", "WebhookService",
    "validate_webhook_url", "is_public_ip", "verify_signature",
    "sign_payload", "default_resolver", "default_transport",
    "EVENTS", "MAX_ENDPOINTS", "MAX_ATTEMPT_THREADS",
    "MIN_SECRET_BYTES",
]

EVENTS = ("row.created", "row.updated", "row.deleted")
TEST_EVENT = "webhook.test"
MAX_ENDPOINTS = 20
MAX_URL_LENGTH = 2048
MAX_NAME_LENGTH = 80
MAX_TABLES = 50
MAX_FIELDS = 50
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_PENDING_PER_ENDPOINT = 1000
# Audit4 M3: count cap alone allowed ~1.2GiB of pending payloads
# (20 endpoints x 1000 x 64KiB). The whole outbox (pending +
# history payload bytes) shares one budget; delivered/dead history
# is pruned oldest-first to make room, then new enqueues drop.
MAX_OUTBOX_BYTES = 32 * 1024 * 1024
MAX_HISTORY_ROWS = 5000
MAX_ATTEMPTS = 8
# Delay before attempt 2..8 (seconds); attempt 1 is immediate.
BACKOFF_SECONDS = (30, 120, 600, 1800, 7200, 21600, 43200)
AUTO_DISABLE_DEAD = 20
CLAIM_STALE_SECONDS = 300
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 10.0
# Audit4 M1: total per-attempt deadline (DNS+connect+TLS+read,
# across all IPs) and per-deliver_due-run budget. Both sit well
# inside the 60s job timeout so a trickling receiver or hanging
# DNS can never zombie the queue.
ATTEMPT_DEADLINE_SECONDS = 15.0
DELIVER_DUE_BUDGET_SECONDS = 25.0
RESPONSE_READ_CAP = 4096
# Audit5 L1: hard bound on resolver/transport attempt threads per
# service, including abandoned ones still running past deadline.
MAX_ATTEMPT_THREADS = 8
# Audit10 platform L1: every DNS answer is validated public before
# connecting (mixed/private answers refuse the whole delivery), so
# the answer list itself is capped -- more than this many answers
# refuses the delivery instead of truncating the check. Connecting
# still pins at most MAX_PINNED_IPS validated addresses.
MAX_DNS_ANSWERS = 64
MAX_PINNED_IPS = 16
# Audit5 L3: a whsec_ secret decoding to fewer bytes is not a secret.
MIN_SECRET_BYTES = 16
USER_AGENT = "GharBase-Webhooks/1"

_TABLE_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}\Z")
_FIELD_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}\Z")
# Audit24 platform L5: special-use/local suffixes refused
# at config time too, not only by the delivery IP check:
# home.arpa (RFC 8375), .alt (RFC 9476), .localdomain,
# and the local-service naming suffixes .consul/.docker
# (decided explicitly: refused, like .lan/.home).
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".intranet",
                     ".lan", ".home", ".corp", ".invalid", ".test",
                     ".example", ".onion", ".home.arpa", ".alt",
                     ".localdomain", ".consul", ".docker",
                     # Audit25 platform L2: next special-use /
                     # alternative-root suffixes refused at
                     # config time too (.arpa covers
                     # in-addr.arpa/home.arpa; .private,
                     # Tor/I2P/Freenet-style .exit/.i2p, and
                     # blockchain/alternative roots .bit/.eth/
                     # .crypto/.wallet/.zil, dynamic/free
                     # naming .dyn/.free). Delivery-time
                     # is_public_ip remains the backstop.
                     ".private", ".arpa", ".exit", ".i2p",
                     ".bit", ".eth", ".crypto", ".wallet",
                     ".zil", ".dyn", ".free",
                     # Audit26 platform L3: next alternative
                     # roots (Namecoin/GNUnet-style).
                     ".gnu", ".zkey", ".bazar", ".coin",
                     ".emc", ".lib", ".ncp", ".root",
                     # Audit27 platform L2: next alternative
                     # roots (OpenNIC/blockchain/overlay) and
                     # cluster-service naming suffixes, plus
                     # router/loopback-resolver host suffixes
                     # (exact hosts in _BLOCKED_HOSTS below).
                     ".tor", ".freenet", ".ipfs", ".p2p", ".web3", ".nft",
                     ".x", ".dao", ".blockchain", ".bitcoin", ".sol", ".hns",
                     ".kred", ".luxe", ".bbs", ".chan", ".cyb", ".epic",
                     ".fur", ".geek", ".gopher", ".indy", ".libre", ".micro",
                     ".neo", ".null", ".o", ".oss", ".oz", ".parody",
                     ".pirate", ".ti", ".uu", ".ku", ".te", ".velo",
                     ".dns", ".glue", ".onion-service", ".hidden-service", ".i2p-service", ".garlic",
                     ".meshnet", ".yggdrasil", ".cjdns", ".hyperboria", ".dn42", ".chaosnet",
                     ".uucp", ".bitnet", ".svc", ".k8s", ".kubernetes", ".mesos",
                     ".nomad", ".vault", ".etcd", ".zookeeper",
                     ".lvh.me", ".localtest.me", ".vcap.me",
                     ".fritz.box", ".speedport.ip",
                     ".mshome.net",
                     # Audit28 platform L2: next alternative-
                     # root / cluster-service suffixes
                     # (mesh/ygg/chaos/earn overlay roots;
                     # pod/node/namespace/cluster and
                     # rabbitmq/kafka/redis/postgres/mysql/
                     # mongo/elasticsearch service naming;
                     # svc/k8s/kubernetes/mesos/nomad/vault/
                     # etcd/zookeeper already above).
                     ".mesh", ".ygg", ".chaos", ".earn",
                     ".pod", ".node", ".namespace",
                     ".cluster", ".rabbitmq", ".kafka",
                     ".redis", ".postgres", ".mysql",
                     ".mongo", ".elasticsearch",
                     # Audit29 platform L2: next alternative-
                     # root / service / chain / router suffixes
                     # (123 probed; .ar ccTLD and .box gTLD are
                     # real public roots and stay legal), DDNS/
                     # tunnel suffixes, and the GCP metadata
                     # alias metadata.goog (exact host below).
                     ".avax", ".bnb", ".matic", ".polygon", ".arb", ".base",
                     ".sui", ".apt", ".near", ".dot", ".ksm", ".atom",
                     ".osmo", ".inj", ".sei", ".tia", ".hbar", ".algo",
                     ".xtz", ".tezos", ".flow", ".icp", ".kas", ".ton",
                     ".trx", ".xrp", ".doge", ".ltc", ".bch", ".zec", ".xmr",
                     ".dash", ".fil", ".storj", ".sia", ".lokinet", ".loki",
                     ".snode", ".oxen", ".hyphanet", ".retroshare",
                     ".tribler", ".ipns", ".libp2p", ".multiaddr", ".peer",
                     ".dweb", ".dat", ".hyper", ".ssb", ".scuttlebutt",
                     ".nostr", ".npub", ".relay", ".matrix", ".mastodon",
                     ".fediverse", ".activitypub", ".atproto", ".bsky",
                     ".bluesky", ".deployment", ".ingress", ".endpoint",
                     ".configmap", ".statefulset", ".daemonset",
                     ".replicaset", ".cronjob", ".container", ".sidecar",
                     ".istio", ".envoy", ".linkerd", ".memcached", ".nats",
                     ".pulsar", ".activemq", ".artemis", ".cassandra",
                     ".scylla", ".couchdb", ".couchbase", ".neo4j",
                     ".arangodb", ".influxdb", ".clickhouse", ".duckdb",
                     ".sqlite", ".mariadb", ".percona", ".oracle",
                     ".sqlserver", ".mssql", ".db2", ".sybase", ".informix",
                     ".firebird", ".telekom", ".vodafone", ".airtel", ".jio",
                     ".bsnl", ".tplink", ".dlink", ".netgear", ".asus",
                     ".linksys", ".zyxel", ".mikrotik", ".ubiquiti",
                     ".unifi", ".openwrt", ".pfsense", ".opnsense",
                     ".synology", ".qnap", ".mycloud", ".seagate",
                     ".buffalo", ".drobo",
                     ".duckdns.org", ".no-ip.org", ".no-ip.com",
                     ".no-ip.biz", ".no-ip.info", ".dynu.net", ".afraid.org",
                     ".mooo.com", ".chickenkiller.com", ".strangled.net",
                     ".ignorelist.com", ".ngrok-free.app", ".ngrok.io",
                     ".ngrok.app", ".trycloudflare.com", ".loca.lt",
                     ".localtunnel.me", ".serveo.net", ".pagekite.me",
                     ".bore.pub", ".localhost.run", ".zrok.io", ".fuf.me",
                     ".ddns.net", ".dyndns.org", ".changeip.com",
                     ".metadata.goog",
                     # Audit30 platform L2: next alt-root /
                     # fediverse / self-hosted / datastore /
                     # router-ISP / intranet / service /
                     # cloud-hosting final labels, DDNS/tunnel
                     # suffixes and metadata.* hostnames.
                     # Deliberate legal/public names stay:
                     # real gTLDs/ccTLDs (.sky/.ee/.orange/
                     # .site/.vet/.sc/.aws/.sites/.etc/.ad)
                     # and plausible public names (.three/
                     # .o2/.tim/.act/.den/.dc/.exchange/
                     # .mail/.fly/.render/.pages).
                     ".anon", ".darknet", ".deepweb", ".gnunet", ".handshake", ".ens",
                     ".unstoppable", ".ada", ".xlm", ".op", ".lens", ".farcaster",
                     ".warpcast", ".lemmy", ".kbin", ".misskey", ".pleroma", ".akkoma",
                     ".pixelfed", ".peertube", ".writefreely", ".bookwyrm", ".funkwhale", ".owncast",
                     ".jitsi", ".nextcloud", ".owncloud", ".seafile", ".syncthing", ".resilio",
                     ".opensearch", ".solr", ".sphinx", ".manticore", ".typesense", ".meilisearch",
                     ".algolia", ".pinecone", ".weaviate", ".qdrant", ".milvus", ".chroma",
                     ".lancedb", ".cockroach", ".cockroachdb", ".yugabyte", ".tidb", ".vitess",
                     ".planetscale", ".neon", ".supabase", ".firebase", ".firestore", ".dynamodb",
                     ".cosmosdb", ".spanner", ".bigtable", ".timescale", ".questdb", ".druid",
                     ".pinot", ".kudu", ".hbase", ".accumulo", ".janusgraph", ".tigergraph",
                     ".memgraph", ".falkordb", ".surrealdb", ".edgedb", ".gel", ".prisma",
                     ".drizzle", ".hasura", ".postgraphile", ".graphql", ".grpc", ".thrift",
                     ".avro", ".protobuf", ".zeromq", ".zmq", ".mqtt", ".amqp",
                     ".stomp", ".xmpp", ".sip", ".webrtc", ".rtsp", ".rtmp",
                     ".fritz", ".fritzbox", ".speedport", ".easybox", ".connectbox", ".homehub",
                     ".superhub", ".virginmedia", ".talktalk", ".plusnet", ".freebox", ".livebox",
                     ".bbox", ".sfr", ".movistar", ".windtre", ".fastweb", ".hathway",
                     ".excitel", ".tikona", ".gtpl", ".spectra", ".airtelxstream", ".jiogigafiber",
                     ".bsnlftth", ".mtnl", ".railwire", ".alliance", ".wishnet", ".meghbela",
                     ".siti", ".fastway", ".intra", ".office", ".workgroup", ".domain",
                     ".forest", ".sharepoint", ".owa", ".vpn", ".remote", ".gateway",
                     ".router", ".modem", ".firewall", ".proxy", ".cache", ".smtp",
                     ".imap", ".pop3", ".ftp", ".sftp", ".ssh", ".telnet",
                     ".rdp", ".vnc", ".citrix", ".vmware", ".esxi", ".vsphere",
                     ".hyperv", ".proxmox", ".xenserver", ".openstack", ".swarm", ".marathon",
                     ".rancher", ".openshift", ".terraform", ".ansible", ".puppet", ".chef",
                     ".salt", ".jenkins", ".gitlab", ".github", ".bitbucket", ".jira",
                     ".confluence", ".bamboo", ".teamcity", ".circleci", ".travis", ".azure",
                     ".gcp", ".googlecloud", ".amazonaws", ".cloudfront", ".azurewebsites", ".herokuapp",
                     ".netlify", ".vercel", ".firebaseapp", ".appspot", ".cloudfunctions", ".workers",
                     ".r2", ".deta", ".railway", ".koyeb", ".cyclic", ".glitch",
                     ".repl", ".replit", ".codepen", ".jsfiddle", ".stackblitz", ".codesandbox",
                     ".gitpod", ".turso", ".upstash", ".elastic", ".hls",
                     ".ddnsfree.com", ".dynu.com", ".dyn.com", ".dyndns.com", ".noip.com", ".dnsdynamic.org",
                     ".zoneedit.com", ".dnsmadeeasy.com", ".cloudns.net", ".he.net", ".dynv6.net", ".ipv64.net",
                     ".desec.io", ".cfargotunnel.com", ".tunnel.pyjam.as", ".pyjam.as", ".expose.dev", ".sharedwithexpose.com",
                     ".instatunnel.my", ".tunnelmole.net", ".tunnelmole.com", ".pinggy.link", ".pinggy.io", ".ssh-j.com",
                     ".localhost.direct", ".metadata.server", ".metadata.host", ".metadata.ad", ".metadata.dc", ".metadata.site",
                     ".metadata.google.com", ".metadata.azure.internal", ".metadata.local", ".metadata.internal", ".metadata.corp", ".metadata.lan",
                     ".metadata.home", ".metadata.private", ".instance-data", ".instance-data.ec2.internal", ".compute-metadata", ".computemetadata",
                     ".metadata.google.internal", ".metadata.exchange",
                     # Audit31 L2: next service suffixes, legacy DynDNS/DDNS/tunnel suffixes and metadata hostnames (gaming/brand final labels zoom/teams/webex/whereby/gather/spatial/vrchat/roblox/minecraft/steam/battle/blizzard/riot/valorant and SDK LAN .localdomain/home.arpa stay deliberate legal).
                     ".wpad", ".isatap", ".broadcasthost", ".teredo", ".6to4", ".nat64", ".dns64", ".dhcp",
                     ".bootp", ".pxe", ".tftp", ".nfs", ".smb", ".cifs", ".afp", ".webdav", ".caldav",
                     ".carddav", ".ldap", ".ldaps", ".kerberos", ".radius", ".tacacs", ".snmp", ".syslog",
                     ".ntp", ".mdns", ".llmnr", ".netbios", ".wins", ".samba", ".cups", ".ipp", ".airprint",
                     ".chromecast", ".airplay", ".dlna", ".upnp", ".ssdp", ".zigbee", ".zwave", ".matter",
                     ".homekit", ".alexa", ".smartthings", ".hubitat", ".homeassistant", ".hass", ".openhab",
                     ".domoticz", ".pihole", ".adguard", ".unbound", ".powerdns", ".adhoc", ".dht",
                     ".bittorrent", ".hypercore", ".element", ".signal", ".telegram", ".whatsapp",
                     ".threema", ".briar", ".session", ".simplex", ".tox", ".jami", ".bigbluebutton",
                     ".fidonet", ".gemini", ".spartan", ".nex", ".finger", ".whois", ".daytime", ".chargen",
                     ".echo", ".discard", ".quote", ".systat", ".netstat", ".systat2", ".time2",
                     ".cloudflareaccess.com", ".ngrok-free.dev", ".telebit.io", ".telebit.cloud", ".ts.net",
                     ".netbird.io", ".zerotier.com", ".husarnet.com", ".outray.dev", ".no-ip.net",
                     ".dyndns-home.com", ".dyndns-office.com", ".dyndns-remote.com", ".dyndns-server.com",
                     ".dyndns-web.com", ".dyndns-wiki.com", ".dyndns-blog.com", ".dyndns-at-home.com",
                     ".dyndns-at-work.com", ".dyndns-pics.com", ".dyndns-ip.com", ".dyndns.info",
                     ".dyndns.tv", ".dyndns.ws", ".dyndns.name", ".dyndns.mobi", ".dyndns.cc", ".dyndns.pro",
                     ".dyndns.biz", ".dyndns.us", ".homeip.net", ".homelinux.com", ".homelinux.net",
                     ".homelinux.org", ".dnsalias.com", ".dnsalias.net", ".dnsalias.org", ".dnsdojo.com",
                     ".dontexist.com", ".dontexist.net", ".doomdns.com", ".getmyip.com", ".gotdns.com",
                     ".hobby-site.com", ".homeftp.net", ".homeunix.com", ".is-a-geek.com", ".is-a-chef.com",
                     ".is-an-engineer.com", ".is-a-linux-user.org", ".kicks-ass.net", ".mine.nu",
                     ".selfip.com", ".selfip.net", ".servebbs.com", ".serveftp.net", ".servegame.org",
                     ".servehttp.com", ".serveirc.com", ".servemp3.com", ".servep2p.com", ".servepics.com",
                     ".servequake.com", ".serveusers.com", ".simple-url.com", ".thruhere.net",
                     ".freeddns.org", ".ddns.me", ".dynu.org", ".changeip.net", ".changeip.org",
                     ".dnsdynamic.net", ".zoneedit.net", ".cloudns.org", ".metadata.azure.com",
                     ".imds.azure.com", ".instance-metadata", ".cloud-metadata", ".openstack-metadata",
                     ".metadata-service", ".instance-data-compute", ".metadata-compute",
                     # Audit32 L2: next service/device suffixes, router/NAS/No-IP-legacy DDNS + tunnel suffixes, metadata.google/metadata.<cloud>.com + metadata.openstack.org (CMS/brand final labels appwrite/pocketbase/directus/strapi/keystone/sanity/contentful/wordpress/drupal/joomla/magento/shopify/woocommerce/prestashop/opencart and SDK LAN .localdomain/home.arpa/.example/private IPs stay deliberate legal).
                     ".lpd", ".printer", ".scanner", ".fax", ".voip", ".sips", ".h323", ".mgcp",
                     ".rtp", ".srtp", ".turn", ".stun", ".ice", ".dtls", ".quic", ".capnp",
                     ".msgpack", ".bson", ".cbor", ".soap", ".websocket", ".socketio",
                     ".postgresql", ".mongodb", ".duplicati", ".restic", ".borg", ".rsync",
                     ".rclone", ".minio", ".ceph", ".gluster", ".iscsi", ".esphome", ".tasmota",
                     ".shelly", ".sonoff", ".tuya", ".smartlife", ".yeelight", ".lifx",
                     ".nanoleaf", ".govee", ".wiz", ".hue", ".tradfri", ".ring", ".nest", ".arlo",
                     ".wyze", ".blink", ".eufy", ".reolink", ".hikvision", ".dahua", ".axis",
                     ".frigate", ".blueiris", ".zoneminder", ".motioneye", ".shinobi", ".scrypted",
                     ".homebridge", ".hoobs", ".hyperion", ".wled", ".ledfx", ".xlights",
                     ".falcon", ".kulp", ".ddnss.de", ".hopto.org", ".zapto.org", ".sytes.net",
                     ".myftp.org", ".myvnc.com", ".dlinkddns.com", ".tplinkdns.com",
                     ".asuscomm.com", ".mynetgear.com", ".synology.me", ".quickconnect.to",
                     ".myqnapcloud.com", ".qnapcloud.com", ".wd2go.com", ".mycloud.com",
                     ".ngrok.dev", ".netbird.cloud", ".zerotier.one", ".twingate.com",
                     ".tailscale.com", ".tailscale.net", ".headscale.net", ".metadata.google",
                     ".metadata.aliyun.com", ".metadata.alibabacloud.com", ".metadata.tencent.com",
                     ".metadata.baidu.com", ".metadata.huawei.com", ".metadata.digitalocean.com",
                     ".metadata.linode.com", ".metadata.vultr.com", ".metadata.hetzner.com",
                     ".metadata.ovh.com", ".metadata.scaleway.com", ".metadata.upcloud.com",
                     ".metadata.oraclecloud.com", ".metadata.ibm.com", ".metadata.sap.com",
                     ".metadata.vmware.com", ".metadata.nutanix.com", ".metadata.openstack.org",
                     ".ec2-metadata", ".ecs-metadata", ".task-metadata", ".container-metadata",
                     ".metadata.ecs.internal", ".metadata.aks.internal", ".metadata.gke.internal",
                     ".metadata.eks.internal", ".imds.azure.internal",
                     # Audit33 L2: next service/device suffixes, FreeDNS/No-IP-legacy/Dynu DDNS + tunnel suffixes (plex.direct incl. embedded-IP forms), metadata.<cloud>.com + metadata.aws/ec2/oci (CMS/brand final labels ghost/hugo/jekyll/gatsby/nextjs/nuxt/svelte/astro/eleventy/hexo/pelican/mkdocs/docusaurus/gitbook/mediawiki/dokuwiki/bookstack/outline/wikijs/xwiki/redmine/mantis/bugzilla/xiaomi/daikin/mitsubishi/panasonic/toshiba/sharp/hitachi/fujitsu/gree/midea/bosch/siemens/miele/electrolux/frigidaire/kenmore/haier/hisense, zoom/webex/whereby and SDK LAN .example lookalikes/private metadata IPs stay deliberate legal; example.com stays legal).
                     ".snmptrap", ".cast", ".miracast", ".bluetooth", ".thread", ".ifttt",
                     ".zapier", ".nodered", ".jeedom", ".fhem", ".iobroker", ".technitium",
                     ".blocky", ".dnsmasq", ".squid", ".privoxy", ".jabber", ".irc", ".znc",
                     ".mumble", ".murmur", ".teamspeak", ".mattermost", ".rocket", ".zulip",
                     ".bacnet", ".modbus", ".opcua", ".profinet", ".ethercat", ".canopen", ".knx",
                     ".dali", ".enocean", ".insteon", ".lutron", ".crestron", ".control4",
                     ".aqara", ".mijia", ".roomba", ".irobot", ".ecovacs", ".roborock", ".dreame",
                     ".lockly", ".august", ".schlage", ".kwikset", ".ultraloq", ".ecobee",
                     ".honeywell", ".sensi", ".emerson", ".venstar", ".aprilaire", ".carrier",
                     ".trane", ".lennox", ".goodman", ".rheem", ".york", ".asustor",
                     ".terramaster", ".lacie", ".sandisk", ".kingston", ".crucial", ".belkin",
                     ".amplifi", ".eero", ".orbi", ".velop", ".deco", ".archer", ".nighthawk",
                     ".ruckus", ".aruba", ".meraki", ".libsql", ".trino", ".presto", ".spark",
                     ".hadoop", ".hdfs", ".hive", ".impala", ".aerospike", ".gitea", ".forgejo",
                     ".gogs", ".sourcehut", ".pagure", ".phabricator", ".gerrit", ".appveyor",
                     ".concourse", ".drone", ".woodpecker", ".argocd", ".flux", ".spinnaker",
                     ".rundeck", ".pulumi", ".vagrant", ".packer", ".redpanda", ".airflow",
                     ".prefect", ".dagster", ".luigi", ".supervisor", ".monit", ".nagios",
                     ".zabbix", ".icinga", ".sensu", ".prometheus", ".grafana", ".graphite",
                     ".telegraf", ".victoriametrics", ".thanos", ".tempo", ".jaeger", ".zipkin",
                     ".splunk", ".graylog", ".fluentd", ".fluentbit", ".logstash", ".kibana",
                     ".filebeat", ".metricbeat", ".dovecot", ".postfix", ".exim", ".sendmail",
                     ".zimbra", ".mailcow", ".mailu", ".modoboa", ".iredmail", ".exchange",
                     ".autodiscover", ".activesync", ".onedrive", ".openmeetings", ".gotomeeting",
                     ".bluejeans", ".chime", ".roku", ".firetv", ".appletv", ".androidtv",
                     ".googletv", ".shield", ".mibox", ".crabdance.com", ".twilightparadox.com",
                     ".theworkpc.com", ".serveftp.com", ".servegame.com", ".serveminecraft.net",
                     ".serveblog.net", ".servecool.com", ".servebeer.com", ".dynns.com",
                     ".dynns.org", ".dynns.net", ".tunnelto.dev", ".dataplicity.com", ".remote.it",
                     ".balena-cloud.com", ".openziti.io", ".netfoundry.io", ".plex.direct",
                     ".ddns.org", ".ddns.info", ".ddns.biz", ".ddns.us", ".ddns.eu", ".ddns.de",
                     ".metadata.oci.oraclecloud.com", ".metadata.oracle.com",
                     ".metadata.ibmcloud.com", ".metadata.bluemix.net", ".metadata.softlayer.com",
                     ".metadata.rackspace.com", ".metadata.rackspacecloud.com",
                     ".metadata.akamai.com", ".metadata.ovhcloud.com", ".metadata.exoscale.com",
                     ".metadata.exoscale.ch", ".metadata.cloudscale.ch",
                     ".metadata.infomaniak.com", ".metadata.hostinger.com",
                     ".metadata.namecheap.com", ".metadata.godaddy.com", ".metadata.aws",
                     ".metadata.ec2", ".metadata.oci",
                     # Audit34 L2: next service/device suffixes, DDNS/tunnel names, metadata.<cloud>.com + metadata.<svc>.{cloud,server,host,ad,dc,site}, localho.st embedded-IP (CMS/productivity + appliance final labels wordpress..smartsheet/whirlpool..youview, deliberate-legal public hosting run.app/vercel.app-class and SDK LAN names stay legal; example.com stays legal).
                     ".hue", ".tradfri", ".shelly", ".sonoff", ".tuya", ".smartlife", ".yeelight",
                     ".govee", ".nanoleaf", ".lifx", ".wemo", ".kasa", ".tapo", ".meross",
                     ".switchbot", ".ring", ".nest", ".arlo", ".blink", ".wyze", ".eufy",
                     ".reolink", ".amcrest", ".lorex", ".swann", ".dahua", ".axis", ".hanwha",
                     ".uniview", ".tiandy", ".geovision", ".vivotek", ".mobotix", ".pelco",
                     ".avigilon", ".milestone", ".genetec", ".mikrotik", ".fortinet", ".fortigate",
                     ".paloalto", ".sonicwall", ".watchguard", ".sophos", ".checkpoint",
                     ".juniper", ".cisco", ".arista", ".canon", ".epson", ".brother", ".lexmark",
                     ".ricoh", ".xerox", ".kyocera", ".konica", ".zebra", ".datalogic", ".cognex",
                     ".keyence", ".wago", ".beckhoff", ".abb", ".schneider", ".rockwell", ".omron",
                     ".fanuc", ".kuka", ".yaskawa", ".dobot", ".postgres", ".postgresql", ".mysql",
                     ".mariadb", ".mongodb", ".redis", ".elasticsearch", ".opensearch", ".solr",
                     ".algolia", ".meilisearch", ".typesense", ".vespa", ".milvus", ".qdrant",
                     ".weaviate", ".chroma", ".pinecone", ".supabase", ".firebase", ".firestore",
                     ".dynamodb", ".cassandra", ".accumulo", ".riak", ".leveldb", ".rocksdb",
                     ".sqlite", ".snowflake", ".bigquery", ".redshift", ".databricks", ".kafka",
                     ".kinesis", ".pubsub", ".eventhub", ".servicebus", ".sqs", ".sns",
                     ".rabbitmq", ".zeromq", ".mqtt", ".coap", ".amqp", ".websocket", ".grpc",
                     ".kubernetes", ".k8s", ".podman", ".containerd", ".openshift", ".rancher",
                     ".portainer", ".helm", ".kustomize", ".skaffold", ".gitpod", ".buildkite",
                     ".earthly", ".dagger", ".bazel", ".gradle", ".maven", ".nuget", ".npm",
                     ".yarn", ".pnpm", ".bun", ".deno", ".datadog", ".newrelic", ".dynatrace",
                     ".appdynamics", ".sumologic", ".loggly", ".papertrail", ".vector", ".sentry",
                     ".rollbar", ".bugsnag", ".honeybadger", ".logrocket", ".fullstory", ".hotjar",
                     ".mixpanel", ".amplitude", ".segment", ".heap", ".pendo", ".slack",
                     ".discord", ".telegram", ".whatsapp", ".signal", ".element", ".guilded",
                     ".revolt", ".lemmy", ".mastodon", ".misskey", ".bluesky", ".nostr",
                     ".simplex", ".briar", ".threema", ".wire", ".viber", ".wechat", ".kakao",
                     ".zalo", ".plex", ".jellyfin", ".emby", ".kodi", ".vlc", ".ffmpeg", ".obs",
                     ".twitch", ".youtube", ".vimeo", ".bilibili", ".kick", ".rumble", ".peertube",
                     ".navidrome", ".airsonic", ".subsonic", ".mopidy", ".volumio", ".sonos",
                     ".bose", ".denon", ".marantz", ".yamaha", ".onkyo", ".pioneer", ".jbl",
                     ".dyndns-free.com", ".dyndns-mail.com", ".noip.me", ".dedyn.io",
                     ".dynamic-dns.net", ".ddns.mobi", ".ddns.name", ".ddns.cc", ".ddns.tv",
                     ".ddns.ws", ".dynu.biz", ".dynu.info", ".dynu.us", ".dynu.eu", ".dynu.de",
                     ".dynu.ca", ".dynu.me", ".dynu.tv", ".dynu.ws", ".dynu.mobi", ".dynu.name",
                     ".dynu.cc", ".devtunnels.ms", ".tunnels.dev", ".openvpn.net",
                     ".openvpn.cloud", ".twingate.io", ".zscaler.net", ".zscaler.com",
                     ".netskope.com", ".cloudflare-gateway.com", ".warp.plus", ".lndo.site",
                     ".ddev.site", ".localho.st", ".metadata.contabo.com", ".metadata.ionos.com",
                     ".metadata.civo.com", ".metadata.kamatera.com", ".metadata.hostwinds.com",
                     ".metadata.greencloud.com", ".metadata.racknerd.com", ".metadata.buyvm.com",
                     ".metadata.virmach.com", ".metadata.netcup.com", ".metadata.hosthatch.com",
                     ".metadata.servarica.com", ".metadata.crunchbits.com",
                     ".metadata.terrahost.com", ".metadata.clouvider.com",
                     ".metadata.alexhost.com", ".metadata.flokinet.com",
                     ".metadata.orangewebsite.com", ".metadata.gcp.cloud", ".metadata.gcp.server",
                     ".metadata.gcp.host", ".metadata.gcp.ad", ".metadata.gcp.dc",
                     ".metadata.gcp.site", ".metadata.google.cloud", ".metadata.google.server",
                     ".metadata.google.host", ".metadata.google.ad", ".metadata.google.dc",
                     ".metadata.google.site", ".metadata.aws.cloud", ".metadata.aws.server",
                     ".metadata.aws.host", ".metadata.aws.ad", ".metadata.aws.dc",
                     ".metadata.aws.site", ".metadata.ec2.cloud", ".metadata.ec2.server",
                     ".metadata.ec2.host", ".metadata.ec2.ad", ".metadata.ec2.dc",
                     ".metadata.ec2.site", ".metadata.azure.cloud", ".metadata.azure.server",
                     ".metadata.azure.host", ".metadata.azure.ad", ".metadata.azure.dc",
                     ".metadata.azure.site", ".metadata.oci.cloud", ".metadata.oci.server",
                     ".metadata.oci.host", ".metadata.oci.ad", ".metadata.oci.dc",
                     ".metadata.oci.site", ".metadata.oracle.cloud", ".metadata.oracle.server",
                     ".metadata.oracle.host", ".metadata.oracle.ad", ".metadata.oracle.dc",
                     ".metadata.oracle.site", ".metadata.ibm.cloud", ".metadata.ibm.server",
                     ".metadata.ibm.host", ".metadata.ibm.ad", ".metadata.ibm.dc",
                     ".metadata.ibm.site", ".metadata.alibaba.cloud", ".metadata.alibaba.server",
                     ".metadata.alibaba.host", ".metadata.alibaba.ad", ".metadata.alibaba.dc",
                     ".metadata.alibaba.site", ".metadata.aliyun.cloud", ".metadata.aliyun.server",
                     ".metadata.aliyun.host", ".metadata.aliyun.ad", ".metadata.aliyun.dc",
                     ".metadata.aliyun.site", ".metadata.tencent.cloud",
                     ".metadata.tencent.server", ".metadata.tencent.host", ".metadata.tencent.ad",
                     ".metadata.tencent.dc", ".metadata.tencent.site", ".metadata.baidu.cloud",
                     ".metadata.baidu.server", ".metadata.baidu.host", ".metadata.baidu.ad",
                     ".metadata.baidu.dc", ".metadata.baidu.site", ".metadata.volcengine.cloud",
                     ".metadata.volcengine.server", ".metadata.volcengine.host",
                     ".metadata.volcengine.ad", ".metadata.volcengine.dc",
                     ".metadata.volcengine.site", ".metadata.huawei.cloud",
                     ".metadata.huawei.server", ".metadata.huawei.host", ".metadata.huawei.ad",
                     ".metadata.huawei.dc", ".metadata.huawei.site", ".metadata.openstack.cloud",
                     ".metadata.openstack.server", ".metadata.openstack.host",
                     ".metadata.openstack.ad", ".metadata.openstack.dc",
                     ".metadata.openstack.site", ".metadata.kubernetes.cloud",
                     ".metadata.kubernetes.server", ".metadata.kubernetes.host",
                     ".metadata.kubernetes.ad", ".metadata.kubernetes.dc",
                     ".metadata.kubernetes.site", ".metadata.k8s.cloud", ".metadata.k8s.server",
                     ".metadata.k8s.host", ".metadata.k8s.ad", ".metadata.k8s.dc",
                     ".metadata.k8s.site", ".metadata.docker.cloud", ".metadata.docker.server",
                     ".metadata.docker.host", ".metadata.docker.ad", ".metadata.docker.dc",
                     ".metadata.docker.site", ".metadata.consul.cloud", ".metadata.consul.server",
                     ".metadata.consul.host", ".metadata.consul.ad", ".metadata.consul.dc",
                     ".metadata.consul.site", ".metadata.vault.cloud", ".metadata.vault.server",
                     ".metadata.vault.host", ".metadata.vault.ad", ".metadata.vault.dc",
                     ".metadata.vault.site", ".metadata.nomad.cloud", ".metadata.nomad.server",
                     ".metadata.nomad.host", ".metadata.nomad.ad", ".metadata.nomad.dc",
                     ".metadata.nomad.site", ".metadata.etcd.cloud", ".metadata.etcd.server",
                     ".metadata.etcd.host", ".metadata.etcd.ad", ".metadata.etcd.dc",
                     ".metadata.etcd.site", ".metadata.zookeeper.cloud",
                     ".metadata.zookeeper.server", ".metadata.zookeeper.host",
                     ".metadata.zookeeper.ad", ".metadata.zookeeper.dc",
                     ".metadata.zookeeper.site", ".metadata.kafka.cloud", ".metadata.kafka.server",
                     ".metadata.kafka.host", ".metadata.kafka.ad", ".metadata.kafka.dc",
                     ".metadata.kafka.site", ".metadata.redis.cloud", ".metadata.redis.server",
                     ".metadata.redis.host", ".metadata.redis.ad", ".metadata.redis.dc",
                     ".metadata.redis.site", ".metadata.mysql.cloud", ".metadata.mysql.server",
                     ".metadata.mysql.host", ".metadata.mysql.ad", ".metadata.mysql.dc",
                     ".metadata.mysql.site", ".metadata.postgres.cloud",
                     ".metadata.postgres.server", ".metadata.postgres.host",
                     ".metadata.postgres.ad", ".metadata.postgres.dc", ".metadata.postgres.site",
                     ".metadata.mongodb.cloud", ".metadata.mongodb.server",
                     ".metadata.mongodb.host", ".metadata.mongodb.ad", ".metadata.mongodb.dc",
                     ".metadata.mongodb.site", ".metadata.elasticsearch.cloud",
                     ".metadata.elasticsearch.server", ".metadata.elasticsearch.host",
                     ".metadata.elasticsearch.ad", ".metadata.elasticsearch.dc",
                     ".metadata.elasticsearch.site",
                     ".instance-data.cloud", ".instance-data.server", ".instance-data.host",
                     ".instance-data.ad", ".instance-data.dc", ".instance-data.site",
                     ".imds.cloud", ".imds.server", ".imds.host", ".imds.ad", ".imds.dc",
                     ".imds.site", ".compute-metadata.cloud", ".compute-metadata.server",
                     ".compute-metadata.host", ".compute-metadata.ad", ".compute-metadata.dc",
                     ".compute-metadata.site", ".instance-metadata.cloud",
                     ".instance-metadata.server", ".instance-metadata.host",
                     ".instance-metadata.ad", ".instance-metadata.dc", ".instance-metadata.site",
                     ".cloud-metadata.cloud", ".cloud-metadata.server", ".cloud-metadata.host",
                     ".cloud-metadata.ad", ".cloud-metadata.dc", ".cloud-metadata.site",
                     ".metadata-service.cloud", ".metadata-service.server",
                     ".metadata-service.host", ".metadata-service.ad", ".metadata-service.dc",
                     ".metadata-service.site",
                     # Audit35 L2: next service/device suffixes, DDNS/tunnel names, metadata.<cloud>.{cloud,server} + metadata.<svc>/instance-data/imds/compute-metadata/instance-metadata/cloud-metadata/metadata-service .{intranet,network,domain,zone,region,az,vpc,vnet,subnet,cluster,node,instance,vm,hypervisor}, inlets.dev embedded-IP (appliance final labels bosch/panasonic/toshiba/hitachi + CMS/productivity class and deliberate-legal public hosting run.app/vercel.app-class stay legal; example.com stays legal).
                     ".metadata.alibaba.com", ".metadata.volcengine.com", ".metadata.openstack.com", ".metadata.kubernetes.com",
                     ".metadata.docker.com", ".metadata.consul.com", ".metadata.vault.com", ".metadata.nomad.com",
                     ".metadata.etcd.com", ".metadata.zookeeper.com", ".metadata.kafka.com", ".metadata.redis.com",
                     ".metadata.mysql.com", ".metadata.postgres.com", ".metadata.mongodb.com", ".metadata.elasticsearch.com",
                     ".metadata.gcp.com", ".metadata.aws.com", ".metadata.ec2.com", ".metadata.oci.com",
                     ".metadata.k8s.com",
                     ".homey", ".vera", ".fibaro", ".aeotec",
                     ".zooz", ".inovelli", ".caseta", ".leviton",
                     ".geeni", ".feit", ".cync", ".sony",
                     ".jvc", ".kenwood", ".integra", ".anthem",
                     ".arcam", ".nad", ".cambridge", ".rotel",
                     ".parasound", ".emotiva", ".svs", ".klipsch",
                     ".polk", ".paradigm", ".focal", ".kef",
                     ".elac", ".wharfedale", ".tannoy", ".harbeth",
                     ".spendor", ".proac", ".atc", ".pmc",
                     ".genelec", ".krk", ".mackie", ".presonus",
                     ".behringer", ".focusrite", ".motu", ".rme",
                     ".antelope", ".audient", ".ssl", ".neve",
                     ".hassio", ".lexar", ".adata", ".corsair",
                     ".edgerouter", ".edgeswitch", ".airmax", ".airfiber",
                     ".nanostation", ".routeros", ".chr", ".omada",
                     ".vigi", ".readynas", ".rog", ".zenwifi",
                     ".lyra", ".covr", ".nebula", ".multy",
                     ".engenius", ".cambium", ".cnmaestro", ".cnwave",
                     ".epmp", ".radwin", ".siklu", ".etherhaul",
                     ".wireguard", ".pritunl", ".outline", ".shadowsocks",
                     ".v2ray", ".xray", ".trojan", ".hysteria",
                     ".tuic", ".naiveproxy", ".singbox", ".clash",
                     ".mihomo", ".surge", ".quantumult", ".loon",
                     ".stash", ".shadowrocket", ".openvpnas", ".fortimanager",
                     ".fortianalyzer", ".panorama", ".prismaaccess", ".gskill",
                     ".teamgroup", ".pny", ".western-digital", ".definitive",
                     ".bowers", ".wilkins", ".qacoustics", ".monitor-audio",
                     ".adam-audio", ".universal-audio", ".apollo", ".empirical-labs",
                     ".distressor", ".pultec", ".fairchild", ".hanwha-techwin",
                     ".samsung", ".freemyip.com", ".dynv6.com", ".ipv64.de",
                     ".tunnelbroker.net", ".sixxs.net", ".gogo6.com", ".freenet6.net",
                     ".teredo.net", ".miredo.net", ".isatap.net", ".inlets.dev",
                     ".tailscale.io", ".netbird.com", ".headscale.io", ".wireguard.com",
                     ".openvpn.com", ".pritunl.com", ".outline.com", ".shadowsocks.com",
                     ".v2ray.com", ".xray.com", ".trojan.com", ".hysteria.com",
                     ".tuic.com", ".clash.com", ".zerotier-one.com", ".duckdns.com",
                     ".noip.org", ".noip.net", ".noip.biz", ".noip.info",
                     ".noip.us", ".noip.eu", ".noip.de", ".noip.ca",
                     ".dyndns.net", ".dyndns.eu", ".dyndns.de", ".dyndns.ca",
                     ".dyndns.me", ".ddns.com", ".ddns.ca", ".dynu.io",
                     ".dynu.co", ".changeip.info", ".changeip.biz", ".freeddns.com",
                     ".freeddns.net", ".freeddns.info", ".dedyn.com", ".dedyn.net",
                     ".dedyn.org", ".dynamic-dns.com", ".dynamic-dns.org", ".dynamic-dns.info",
                     ".ngrok.com", ".ngrok.net", ".devtunnels.com", ".devtunnels.io",
                     ".devtunnels.net", ".tunnels.com", ".tunnels.io", ".tunnels.net",
                     ".localtunnel.com", ".localtunnel.io", ".serveo.com", ".serveo.io",
                     ".pagekite.com", ".pagekite.io", ".expose.com", ".expose.io",
                     ".bore.com", ".bore.io", ".inlets.com", ".inlets.io",
                     ".frp.com", ".nps.com", ".metadata.digitalocean.cloud", ".metadata.digitalocean.server",
                     ".metadata.linode.cloud", ".metadata.linode.server", ".metadata.akamai.cloud", ".metadata.akamai.server",
                     ".metadata.vultr.cloud", ".metadata.vultr.server", ".metadata.hetzner.cloud", ".metadata.hetzner.server",
                     ".metadata.ovh.cloud", ".metadata.ovh.server", ".metadata.scaleway.cloud", ".metadata.scaleway.server",
                     ".metadata.upcloud.cloud", ".metadata.upcloud.server", ".metadata.contabo.cloud", ".metadata.contabo.server",
                     ".metadata.ionos.cloud", ".metadata.ionos.server", ".metadata.civo.cloud", ".metadata.civo.server",
                     ".metadata.kamatera.cloud", ".metadata.kamatera.server", ".metadata.hostwinds.cloud", ".metadata.hostwinds.server",
                     ".metadata.greencloud.cloud", ".metadata.greencloud.server", ".metadata.racknerd.cloud", ".metadata.racknerd.server",
                     ".metadata.buyvm.cloud", ".metadata.buyvm.server", ".metadata.virmach.cloud", ".metadata.virmach.server",
                     ".metadata.netcup.cloud", ".metadata.netcup.server", ".metadata.hosthatch.cloud", ".metadata.hosthatch.server",
                     ".metadata.servarica.cloud", ".metadata.servarica.server", ".metadata.crunchbits.cloud", ".metadata.crunchbits.server",
                     ".metadata.terrahost.cloud", ".metadata.terrahost.server", ".metadata.clouvider.cloud", ".metadata.clouvider.server",
                     ".metadata.alexhost.cloud", ".metadata.alexhost.server", ".metadata.flokinet.cloud", ".metadata.flokinet.server",
                     ".metadata.orangewebsite.cloud", ".metadata.orangewebsite.server", ".metadata.gcp.intranet", ".metadata.gcp.network",
                     ".metadata.gcp.domain", ".metadata.gcp.zone", ".metadata.gcp.region", ".metadata.gcp.az",
                     ".metadata.gcp.vpc", ".metadata.gcp.vnet", ".metadata.gcp.subnet", ".metadata.gcp.cluster",
                     ".metadata.gcp.node", ".metadata.gcp.instance", ".metadata.gcp.vm", ".metadata.gcp.hypervisor",
                     ".metadata.google.intranet", ".metadata.google.network", ".metadata.google.domain", ".metadata.google.zone",
                     ".metadata.google.region", ".metadata.google.az", ".metadata.google.vpc", ".metadata.google.vnet",
                     ".metadata.google.subnet", ".metadata.google.cluster", ".metadata.google.node", ".metadata.google.instance",
                     ".metadata.google.vm", ".metadata.google.hypervisor", ".metadata.aws.intranet", ".metadata.aws.network",
                     ".metadata.aws.domain", ".metadata.aws.zone", ".metadata.aws.region", ".metadata.aws.az",
                     ".metadata.aws.vpc", ".metadata.aws.vnet", ".metadata.aws.subnet", ".metadata.aws.cluster",
                     ".metadata.aws.node", ".metadata.aws.instance", ".metadata.aws.vm", ".metadata.aws.hypervisor",
                     ".metadata.ec2.intranet", ".metadata.ec2.network", ".metadata.ec2.domain", ".metadata.ec2.zone",
                     ".metadata.ec2.region", ".metadata.ec2.az", ".metadata.ec2.vpc", ".metadata.ec2.vnet",
                     ".metadata.ec2.subnet", ".metadata.ec2.cluster", ".metadata.ec2.node", ".metadata.ec2.instance",
                     ".metadata.ec2.vm", ".metadata.ec2.hypervisor", ".metadata.azure.intranet", ".metadata.azure.network",
                     ".metadata.azure.domain", ".metadata.azure.zone", ".metadata.azure.region", ".metadata.azure.az",
                     ".metadata.azure.vpc", ".metadata.azure.vnet", ".metadata.azure.subnet", ".metadata.azure.cluster",
                     ".metadata.azure.node", ".metadata.azure.instance", ".metadata.azure.vm", ".metadata.azure.hypervisor",
                     ".metadata.oci.intranet", ".metadata.oci.network", ".metadata.oci.domain", ".metadata.oci.zone",
                     ".metadata.oci.region", ".metadata.oci.az", ".metadata.oci.vpc", ".metadata.oci.vnet",
                     ".metadata.oci.subnet", ".metadata.oci.cluster", ".metadata.oci.node", ".metadata.oci.instance",
                     ".metadata.oci.vm", ".metadata.oci.hypervisor", ".metadata.oracle.intranet", ".metadata.oracle.network",
                     ".metadata.oracle.domain", ".metadata.oracle.zone", ".metadata.oracle.region", ".metadata.oracle.az",
                     ".metadata.oracle.vpc", ".metadata.oracle.vnet", ".metadata.oracle.subnet", ".metadata.oracle.cluster",
                     ".metadata.oracle.node", ".metadata.oracle.instance", ".metadata.oracle.vm", ".metadata.oracle.hypervisor",
                     ".metadata.ibm.intranet", ".metadata.ibm.network", ".metadata.ibm.domain", ".metadata.ibm.zone",
                     ".metadata.ibm.region", ".metadata.ibm.az", ".metadata.ibm.vpc", ".metadata.ibm.vnet",
                     ".metadata.ibm.subnet", ".metadata.ibm.cluster", ".metadata.ibm.node", ".metadata.ibm.instance",
                     ".metadata.ibm.vm", ".metadata.ibm.hypervisor", ".metadata.alibaba.intranet", ".metadata.alibaba.network",
                     ".metadata.alibaba.domain", ".metadata.alibaba.zone", ".metadata.alibaba.region", ".metadata.alibaba.az",
                     ".metadata.alibaba.vpc", ".metadata.alibaba.vnet", ".metadata.alibaba.subnet", ".metadata.alibaba.cluster",
                     ".metadata.alibaba.node", ".metadata.alibaba.instance", ".metadata.alibaba.vm", ".metadata.alibaba.hypervisor",
                     ".metadata.aliyun.intranet", ".metadata.aliyun.network", ".metadata.aliyun.domain", ".metadata.aliyun.zone",
                     ".metadata.aliyun.region", ".metadata.aliyun.az", ".metadata.aliyun.vpc", ".metadata.aliyun.vnet",
                     ".metadata.aliyun.subnet", ".metadata.aliyun.cluster", ".metadata.aliyun.node", ".metadata.aliyun.instance",
                     ".metadata.aliyun.vm", ".metadata.aliyun.hypervisor", ".metadata.tencent.intranet", ".metadata.tencent.network",
                     ".metadata.tencent.domain", ".metadata.tencent.zone", ".metadata.tencent.region", ".metadata.tencent.az",
                     ".metadata.tencent.vpc", ".metadata.tencent.vnet", ".metadata.tencent.subnet", ".metadata.tencent.cluster",
                     ".metadata.tencent.node", ".metadata.tencent.instance", ".metadata.tencent.vm", ".metadata.tencent.hypervisor",
                     ".metadata.baidu.intranet", ".metadata.baidu.network", ".metadata.baidu.domain", ".metadata.baidu.zone",
                     ".metadata.baidu.region", ".metadata.baidu.az", ".metadata.baidu.vpc", ".metadata.baidu.vnet",
                     ".metadata.baidu.subnet", ".metadata.baidu.cluster", ".metadata.baidu.node", ".metadata.baidu.instance",
                     ".metadata.baidu.vm", ".metadata.baidu.hypervisor", ".metadata.volcengine.intranet", ".metadata.volcengine.network",
                     ".metadata.volcengine.domain", ".metadata.volcengine.zone", ".metadata.volcengine.region", ".metadata.volcengine.az",
                     ".metadata.volcengine.vpc", ".metadata.volcengine.vnet", ".metadata.volcengine.subnet", ".metadata.volcengine.cluster",
                     ".metadata.volcengine.node", ".metadata.volcengine.instance", ".metadata.volcengine.vm", ".metadata.volcengine.hypervisor",
                     ".metadata.huawei.intranet", ".metadata.huawei.network", ".metadata.huawei.domain", ".metadata.huawei.zone",
                     ".metadata.huawei.region", ".metadata.huawei.az", ".metadata.huawei.vpc", ".metadata.huawei.vnet",
                     ".metadata.huawei.subnet", ".metadata.huawei.cluster", ".metadata.huawei.node", ".metadata.huawei.instance",
                     ".metadata.huawei.vm", ".metadata.huawei.hypervisor", ".metadata.openstack.intranet", ".metadata.openstack.network",
                     ".metadata.openstack.domain", ".metadata.openstack.zone", ".metadata.openstack.region", ".metadata.openstack.az",
                     ".metadata.openstack.vpc", ".metadata.openstack.vnet", ".metadata.openstack.subnet", ".metadata.openstack.cluster",
                     ".metadata.openstack.node", ".metadata.openstack.instance", ".metadata.openstack.vm", ".metadata.openstack.hypervisor",
                     ".metadata.kubernetes.intranet", ".metadata.kubernetes.network", ".metadata.kubernetes.domain", ".metadata.kubernetes.zone",
                     ".metadata.kubernetes.region", ".metadata.kubernetes.az", ".metadata.kubernetes.vpc", ".metadata.kubernetes.vnet",
                     ".metadata.kubernetes.subnet", ".metadata.kubernetes.cluster", ".metadata.kubernetes.node", ".metadata.kubernetes.instance",
                     ".metadata.kubernetes.vm", ".metadata.kubernetes.hypervisor", ".metadata.k8s.intranet", ".metadata.k8s.network",
                     ".metadata.k8s.domain", ".metadata.k8s.zone", ".metadata.k8s.region", ".metadata.k8s.az",
                     ".metadata.k8s.vpc", ".metadata.k8s.vnet", ".metadata.k8s.subnet", ".metadata.k8s.cluster",
                     ".metadata.k8s.node", ".metadata.k8s.instance", ".metadata.k8s.vm", ".metadata.k8s.hypervisor",
                     ".metadata.docker.intranet", ".metadata.docker.network", ".metadata.docker.domain", ".metadata.docker.zone",
                     ".metadata.docker.region", ".metadata.docker.az", ".metadata.docker.vpc", ".metadata.docker.vnet",
                     ".metadata.docker.subnet", ".metadata.docker.cluster", ".metadata.docker.node", ".metadata.docker.instance",
                     ".metadata.docker.vm", ".metadata.docker.hypervisor", ".metadata.consul.intranet", ".metadata.consul.network",
                     ".metadata.consul.domain", ".metadata.consul.zone", ".metadata.consul.region", ".metadata.consul.az",
                     ".metadata.consul.vpc", ".metadata.consul.vnet", ".metadata.consul.subnet", ".metadata.consul.cluster",
                     ".metadata.consul.node", ".metadata.consul.instance", ".metadata.consul.vm", ".metadata.consul.hypervisor",
                     ".metadata.vault.intranet", ".metadata.vault.network", ".metadata.vault.domain", ".metadata.vault.zone",
                     ".metadata.vault.region", ".metadata.vault.az", ".metadata.vault.vpc", ".metadata.vault.vnet",
                     ".metadata.vault.subnet", ".metadata.vault.cluster", ".metadata.vault.node", ".metadata.vault.instance",
                     ".metadata.vault.vm", ".metadata.vault.hypervisor", ".metadata.nomad.intranet", ".metadata.nomad.network",
                     ".metadata.nomad.domain", ".metadata.nomad.zone", ".metadata.nomad.region", ".metadata.nomad.az",
                     ".metadata.nomad.vpc", ".metadata.nomad.vnet", ".metadata.nomad.subnet", ".metadata.nomad.cluster",
                     ".metadata.nomad.node", ".metadata.nomad.instance", ".metadata.nomad.vm", ".metadata.nomad.hypervisor",
                     ".metadata.etcd.intranet", ".metadata.etcd.network", ".metadata.etcd.domain", ".metadata.etcd.zone",
                     ".metadata.etcd.region", ".metadata.etcd.az", ".metadata.etcd.vpc", ".metadata.etcd.vnet",
                     ".metadata.etcd.subnet", ".metadata.etcd.cluster", ".metadata.etcd.node", ".metadata.etcd.instance",
                     ".metadata.etcd.vm", ".metadata.etcd.hypervisor", ".metadata.zookeeper.intranet", ".metadata.zookeeper.network",
                     ".metadata.zookeeper.domain", ".metadata.zookeeper.zone", ".metadata.zookeeper.region", ".metadata.zookeeper.az",
                     ".metadata.zookeeper.vpc", ".metadata.zookeeper.vnet", ".metadata.zookeeper.subnet", ".metadata.zookeeper.cluster",
                     ".metadata.zookeeper.node", ".metadata.zookeeper.instance", ".metadata.zookeeper.vm", ".metadata.zookeeper.hypervisor",
                     ".metadata.kafka.intranet", ".metadata.kafka.network", ".metadata.kafka.domain", ".metadata.kafka.zone",
                     ".metadata.kafka.region", ".metadata.kafka.az", ".metadata.kafka.vpc", ".metadata.kafka.vnet",
                     ".metadata.kafka.subnet", ".metadata.kafka.cluster", ".metadata.kafka.node", ".metadata.kafka.instance",
                     ".metadata.kafka.vm", ".metadata.kafka.hypervisor", ".metadata.redis.intranet", ".metadata.redis.network",
                     ".metadata.redis.domain", ".metadata.redis.zone", ".metadata.redis.region", ".metadata.redis.az",
                     ".metadata.redis.vpc", ".metadata.redis.vnet", ".metadata.redis.subnet", ".metadata.redis.cluster",
                     ".metadata.redis.node", ".metadata.redis.instance", ".metadata.redis.vm", ".metadata.redis.hypervisor",
                     ".metadata.mysql.intranet", ".metadata.mysql.network", ".metadata.mysql.domain", ".metadata.mysql.zone",
                     ".metadata.mysql.region", ".metadata.mysql.az", ".metadata.mysql.vpc", ".metadata.mysql.vnet",
                     ".metadata.mysql.subnet", ".metadata.mysql.cluster", ".metadata.mysql.node", ".metadata.mysql.instance",
                     ".metadata.mysql.vm", ".metadata.mysql.hypervisor", ".metadata.postgres.intranet", ".metadata.postgres.network",
                     ".metadata.postgres.domain", ".metadata.postgres.zone", ".metadata.postgres.region", ".metadata.postgres.az",
                     ".metadata.postgres.vpc", ".metadata.postgres.vnet", ".metadata.postgres.subnet", ".metadata.postgres.cluster",
                     ".metadata.postgres.node", ".metadata.postgres.instance", ".metadata.postgres.vm", ".metadata.postgres.hypervisor",
                     ".metadata.mongodb.intranet", ".metadata.mongodb.network", ".metadata.mongodb.domain", ".metadata.mongodb.zone",
                     ".metadata.mongodb.region", ".metadata.mongodb.az", ".metadata.mongodb.vpc", ".metadata.mongodb.vnet",
                     ".metadata.mongodb.subnet", ".metadata.mongodb.cluster", ".metadata.mongodb.node", ".metadata.mongodb.instance",
                     ".metadata.mongodb.vm", ".metadata.mongodb.hypervisor", ".metadata.elasticsearch.intranet", ".metadata.elasticsearch.network",
                     ".metadata.elasticsearch.domain", ".metadata.elasticsearch.zone", ".metadata.elasticsearch.region", ".metadata.elasticsearch.az",
                     ".metadata.elasticsearch.vpc", ".metadata.elasticsearch.vnet", ".metadata.elasticsearch.subnet", ".metadata.elasticsearch.cluster",
                     ".metadata.elasticsearch.node", ".metadata.elasticsearch.instance", ".metadata.elasticsearch.vm", ".metadata.elasticsearch.hypervisor",
                     ".instance-data.intranet", ".instance-data.network", ".instance-data.domain", ".instance-data.zone",
                     ".instance-data.region", ".instance-data.az", ".instance-data.vpc", ".instance-data.vnet",
                     ".instance-data.subnet", ".instance-data.cluster", ".instance-data.node", ".instance-data.instance",
                     ".instance-data.vm", ".instance-data.hypervisor", ".imds.intranet", ".imds.network",
                     ".imds.domain", ".imds.zone", ".imds.region", ".imds.az",
                     ".imds.vpc", ".imds.vnet", ".imds.subnet", ".imds.cluster",
                     ".imds.node", ".imds.instance", ".imds.vm", ".imds.hypervisor",
                     ".compute-metadata.intranet", ".compute-metadata.network", ".compute-metadata.domain", ".compute-metadata.zone",
                     ".compute-metadata.region", ".compute-metadata.az", ".compute-metadata.vpc", ".compute-metadata.vnet",
                     ".compute-metadata.subnet", ".compute-metadata.cluster", ".compute-metadata.node", ".compute-metadata.instance",
                     ".compute-metadata.vm", ".compute-metadata.hypervisor", ".instance-metadata.intranet", ".instance-metadata.network",
                     ".instance-metadata.domain", ".instance-metadata.zone", ".instance-metadata.region", ".instance-metadata.az",
                     ".instance-metadata.vpc", ".instance-metadata.vnet", ".instance-metadata.subnet", ".instance-metadata.cluster",
                     ".instance-metadata.node", ".instance-metadata.instance", ".instance-metadata.vm", ".instance-metadata.hypervisor",
                     ".cloud-metadata.intranet", ".cloud-metadata.network", ".cloud-metadata.domain", ".cloud-metadata.zone",
                     ".cloud-metadata.region", ".cloud-metadata.az", ".cloud-metadata.vpc", ".cloud-metadata.vnet",
                     ".cloud-metadata.subnet", ".cloud-metadata.cluster", ".cloud-metadata.node", ".cloud-metadata.instance",
                     ".cloud-metadata.vm", ".cloud-metadata.hypervisor", ".metadata-service.intranet", ".metadata-service.network",
                     ".metadata-service.domain", ".metadata-service.zone", ".metadata-service.region", ".metadata-service.az",
                     ".metadata-service.vpc", ".metadata-service.vnet", ".metadata-service.subnet", ".metadata-service.cluster",
                     ".metadata-service.node", ".metadata-service.instance", ".metadata-service.vm", ".metadata-service.hypervisor",
                     # Audit36 L2: next service/device suffixes, DDNS/tunnel names, metadata.<hosting/cloud>.{com,cloud,server} + *.priv (public hosting run.app/vercel.app-class + example.com stay legal).
                     ".sengled", ".ewelink", ".loxone", ".savant", ".elan", ".urc", ".rti",
                     ".alarmdotcom", ".adt", ".vivint", ".simplisafe", ".wisenet", ".idis",
                     ".exacq", ".nightowl", ".zmodo", ".resideo", ".daikin", ".mitsubishi",
                     ".fujitsu", ".haier", ".midea", ".gree", ".aux", ".hisense", ".tcl",
                     ".vizio", ".harman", ".devialet", ".naim", ".linn", ".bluesound", ".wiim",
                     ".auralic", ".lumin", ".ddwrt", ".untangle", ".barracuda", ".extreme",
                     ".brocade", ".dell", ".hpe", ".lenovo", ".supermicro", ".gigabyte",
                     ".asrock", ".msi", ".evga", ".zotac", ".sapphire", ".xfx", ".powercolor",
                     ".lg", ".bosch", ".panasonic", ".toshiba", ".hitachi", ".priv",
                     ".no-ip.us", ".no-ip.eu", ".no-ip.de", ".no-ip.ca", ".no-ip.me",
                     ".no-ip.tv", ".feste-ip.net", ".spdns.de", ".goip.de", ".selfhost.de",
                     ".twodns.de", ".ddns-home.de", ".myfritz.net", ".banyan.com",
                     ".perimeter81.com", ".catonetworks.com", ".aryaka.com",
                     ".cradlepoint.com", ".peplink.com", ".teltonika.com", ".digi.com",
                     ".lantronix.com", ".moxa.com", ".advantech.com", ".siemens.com",
                     ".rockwell.com", ".schneider.com", ".abb.com", ".duckdns.net",
                     ".localtunnel.net", ".pagekite.net", ".inlets.net", ".frp.io", ".nps.io",
                     ".devtunnels.dev", ".lhr.life", ".netmaker.io", ".nebula.io",
                     ".defined.net", ".firezone.dev", ".wireguard.io", ".openvpn.io",
                     ".pritunl.io", ".outline.io", ".shadowsocks.io", ".v2ray.io",
                     ".metadata.hostinger.com", ".metadata.hostinger.cloud",
                     ".metadata.hostinger.server", ".metadata.bluehost.com",
                     ".metadata.bluehost.cloud", ".metadata.bluehost.server",
                     ".metadata.godaddy.com", ".metadata.godaddy.cloud",
                     ".metadata.godaddy.server", ".metadata.namecheap.com",
                     ".metadata.namecheap.cloud", ".metadata.namecheap.server",
                     ".metadata.dreamhost.com", ".metadata.dreamhost.cloud",
                     ".metadata.dreamhost.server", ".metadata.siteground.com",
                     ".metadata.siteground.cloud", ".metadata.siteground.server",
                     ".metadata.a2hosting.com", ".metadata.a2hosting.cloud",
                     ".metadata.a2hosting.server", ".metadata.inmotion.com",
                     ".metadata.inmotion.cloud", ".metadata.inmotion.server",
                     ".metadata.greengeeks.com", ".metadata.greengeeks.cloud",
                     ".metadata.greengeeks.server", ".metadata.hostgator.com",
                     ".metadata.hostgator.cloud", ".metadata.hostgator.server",
                     ".metadata.liquidweb.com", ".metadata.liquidweb.cloud",
                     ".metadata.liquidweb.server", ".metadata.wpengine.com",
                     ".metadata.wpengine.cloud", ".metadata.wpengine.server",
                     ".metadata.kinsta.com", ".metadata.kinsta.cloud",
                     ".metadata.kinsta.server", ".metadata.pantheon.com",
                     ".metadata.pantheon.cloud", ".metadata.pantheon.server",
                     ".metadata.platformsh.com", ".metadata.platformsh.cloud",
                     ".metadata.platformsh.server", ".metadata.acquia.com",
                     ".metadata.acquia.cloud", ".metadata.acquia.server",
                     ".metadata.heroku.com", ".metadata.heroku.cloud",
                     ".metadata.heroku.server", ".metadata.render.com",
                     ".metadata.render.cloud", ".metadata.render.server",
                     ".metadata.railway.com", ".metadata.railway.cloud",
                     ".metadata.railway.server", ".metadata.flyio.com",
                     ".metadata.flyio.cloud", ".metadata.flyio.server", ".metadata.deno.com",
                     ".metadata.deno.cloud", ".metadata.deno.server", ".metadata.netlify.com",
                     ".metadata.netlify.cloud", ".metadata.netlify.server",
                     ".metadata.vercel.com", ".metadata.vercel.cloud",
                     ".metadata.vercel.server", ".metadata.surge.com", ".metadata.surge.cloud",
                     ".metadata.surge.server", ".metadata.firebase.com",
                     ".metadata.firebase.cloud", ".metadata.firebase.server",
                     ".metadata.supabase.com", ".metadata.supabase.cloud",
                     ".metadata.supabase.server", ".metadata.planetscale.com",
                     ".metadata.planetscale.cloud", ".metadata.planetscale.server",
                     ".metadata.neon.com", ".metadata.neon.cloud", ".metadata.neon.server",
                     ".metadata.turso.com", ".metadata.turso.cloud", ".metadata.turso.server",
                     ".metadata.upstash.com", ".metadata.upstash.cloud",
                     ".metadata.upstash.server", ".metadata.cockroach.com",
                     ".metadata.cockroach.cloud", ".metadata.cockroach.server",
                     ".metadata.yugabyte.com", ".metadata.yugabyte.cloud",
                     ".metadata.yugabyte.server", ".metadata.tidb.com", ".metadata.tidb.cloud",
                     ".metadata.tidb.server", ".metadata.singlestore.com",
                     ".metadata.singlestore.cloud", ".metadata.singlestore.server",
                     ".metadata.snowflake.com", ".metadata.snowflake.cloud",
                     ".metadata.snowflake.server", ".metadata.databricks.com",
                     ".metadata.databricks.cloud", ".metadata.databricks.server",
                     ".metadata.confluent.com", ".metadata.confluent.cloud",
                     ".metadata.confluent.server", ".metadata.aiven.com",
                     ".metadata.aiven.cloud", ".metadata.aiven.server",
                     ".metadata.instaclustr.com", ".metadata.instaclustr.cloud",
                     ".metadata.instaclustr.server", ".metadata.atlas.com",
                     ".metadata.atlas.cloud", ".metadata.atlas.server", ".metadata.cosmos.com",
                     ".metadata.cosmos.cloud", ".metadata.cosmos.server",
                     ".metadata.dynamodb.com", ".metadata.dynamodb.cloud",
                     ".metadata.dynamodb.server", ".metadata.firestore.com",
                     ".metadata.firestore.cloud", ".metadata.firestore.server",
                     ".metadata.spanner.com", ".metadata.spanner.cloud",
                     ".metadata.spanner.server", ".metadata.bigtable.com",
                     ".metadata.bigtable.cloud", ".metadata.bigtable.server",
                     ".metadata.aurora.com", ".metadata.aurora.cloud",
                     ".metadata.aurora.server", ".metadata.rds.com", ".metadata.rds.cloud",
                     ".metadata.rds.server", ".metadata.elasticache.com",
                     ".metadata.elasticache.cloud", ".metadata.elasticache.server",
                     ".metadata.memorystore.com", ".metadata.memorystore.cloud",
                     ".metadata.memorystore.server", ".metadata.valkey.com",
                     ".metadata.valkey.cloud", ".metadata.valkey.server",
                     ".metadata.dragonfly.com", ".metadata.dragonfly.cloud",
                     ".metadata.dragonfly.server", ".metadata.keydb.com",
                     ".metadata.keydb.cloud", ".metadata.keydb.server", ".metadata.garnet.com",
                     ".metadata.garnet.cloud", ".metadata.garnet.server",
                     ".metadata.memcached.com", ".metadata.memcached.cloud",
                     ".metadata.memcached.server", ".metadata.hazelcast.com",
                     ".metadata.hazelcast.cloud", ".metadata.hazelcast.server",
                     ".metadata.ignite.com", ".metadata.ignite.cloud",
                     ".metadata.ignite.server", ".metadata.gridgain.com",
                     ".metadata.gridgain.cloud", ".metadata.gridgain.server",
                     ".metadata.coherence.com", ".metadata.coherence.cloud",
                     ".metadata.coherence.server", ".metadata.infinispan.com",
                     ".metadata.infinispan.cloud", ".metadata.infinispan.server",
                     )
_BLOCKED_HOSTS = ("home.arpa", "alt", "localdomain", "consul",
                  "docker", "private", "arpa", "exit", "i2p",
                  "bit", "eth", "crypto", "wallet", "zil",
                  "dyn", "free",
                  # Audit26 platform L3 alternative roots.
                  "gnu", "zkey", "bazar", "coin", "emc",
                  "lib", "ncp", "root",
                  # Audit27 platform L2 (see suffixes above).
                  "tor", "freenet", "ipfs", "p2p", "web3", "nft",
                  "x", "dao", "blockchain", "bitcoin", "sol", "hns",
                  "kred", "luxe", "bbs", "chan", "cyb", "epic",
                  "fur", "geek", "gopher", "indy", "libre", "micro",
                  "neo", "null", "o", "oss", "oz", "parody",
                  "pirate", "ti", "uu", "ku", "te", "velo",
                  "dns", "glue", "onion-service", "hidden-service", "i2p-service", "garlic",
                  "meshnet", "yggdrasil", "cjdns", "hyperboria", "dn42", "chaosnet",
                  "uucp", "bitnet", "svc", "k8s", "kubernetes", "mesos",
                  "nomad", "vault", "etcd", "zookeeper",
                  "lvh.me", "localtest.me", "vcap.me",
                  "fritz.box", "speedport.ip", "mshome.net",
                  # Audit28 platform L2 (see suffixes).
                  "mesh", "ygg", "chaos", "earn", "pod",
                  "node", "namespace", "cluster",
                  "rabbitmq", "kafka", "redis",
                  "postgres", "mysql", "mongo",
                  "elasticsearch",
                  # Audit29 platform L2 (see suffixes).
                  "avax", "bnb", "matic", "polygon", "arb", "base", "sui",
                  "apt", "near", "dot", "ksm", "atom", "osmo", "inj", "sei",
                  "tia", "hbar", "algo", "xtz", "tezos", "flow", "icp",
                  "kas", "ton", "trx", "xrp", "doge", "ltc", "bch", "zec",
                  "xmr", "dash", "fil", "storj", "sia", "lokinet", "loki",
                  "snode", "oxen", "hyphanet", "retroshare", "tribler",
                  "ipns", "libp2p", "multiaddr", "peer", "dweb", "dat",
                  "hyper", "ssb", "scuttlebutt", "nostr", "npub", "relay",
                  "matrix", "mastodon", "fediverse", "activitypub",
                  "atproto", "bsky", "bluesky", "deployment", "ingress",
                  "endpoint", "configmap", "statefulset", "daemonset",
                  "replicaset", "cronjob", "container", "sidecar", "istio",
                  "envoy", "linkerd", "memcached", "nats", "pulsar",
                  "activemq", "artemis", "cassandra", "scylla", "couchdb",
                  "couchbase", "neo4j", "arangodb", "influxdb", "clickhouse",
                  "duckdb", "sqlite", "mariadb", "percona", "oracle",
                  "sqlserver", "mssql", "db2", "sybase", "informix",
                  "firebird", "telekom", "vodafone", "airtel", "jio", "bsnl",
                  "tplink", "dlink", "netgear", "asus", "linksys", "zyxel",
                  "mikrotik", "ubiquiti", "unifi", "openwrt", "pfsense",
                  "opnsense", "synology", "qnap", "mycloud", "seagate",
                  "buffalo", "drobo",
                  "duckdns.org", "no-ip.org", "no-ip.com", "no-ip.biz",
                  "no-ip.info", "dynu.net", "afraid.org", "mooo.com",
                  "chickenkiller.com", "strangled.net", "ignorelist.com",
                  "ngrok-free.app", "ngrok.io", "ngrok.app",
                  "trycloudflare.com", "loca.lt", "localtunnel.me",
                  "serveo.net", "pagekite.me", "bore.pub", "localhost.run",
                  "zrok.io", "fuf.me", "ddns.net", "dyndns.org",
                  "changeip.com",
                  "metadata.goog",
                  # Audit30 platform L2 (see suffixes).
                  "anon", "darknet", "deepweb", "gnunet", "handshake", "ens",
                  "unstoppable", "ada", "xlm", "op", "lens", "farcaster",
                  "warpcast", "lemmy", "kbin", "misskey", "pleroma", "akkoma",
                  "pixelfed", "peertube", "writefreely", "bookwyrm", "funkwhale", "owncast",
                  "jitsi", "nextcloud", "owncloud", "seafile", "syncthing", "resilio",
                  "opensearch", "solr", "sphinx", "manticore", "typesense", "meilisearch",
                  "algolia", "pinecone", "weaviate", "qdrant", "milvus", "chroma",
                  "lancedb", "cockroach", "cockroachdb", "yugabyte", "tidb", "vitess",
                  "planetscale", "neon", "supabase", "firebase", "firestore", "dynamodb",
                  "cosmosdb", "spanner", "bigtable", "timescale", "questdb", "druid",
                  "pinot", "kudu", "hbase", "accumulo", "janusgraph", "tigergraph",
                  "memgraph", "falkordb", "surrealdb", "edgedb", "gel", "prisma",
                  "drizzle", "hasura", "postgraphile", "graphql", "grpc", "thrift",
                  "avro", "protobuf", "zeromq", "zmq", "mqtt", "amqp",
                  "stomp", "xmpp", "sip", "webrtc", "rtsp", "rtmp",
                  "fritz", "fritzbox", "speedport", "easybox", "connectbox", "homehub",
                  "superhub", "virginmedia", "talktalk", "plusnet", "freebox", "livebox",
                  "bbox", "sfr", "movistar", "windtre", "fastweb", "hathway",
                  "excitel", "tikona", "gtpl", "spectra", "airtelxstream", "jiogigafiber",
                  "bsnlftth", "mtnl", "railwire", "alliance", "wishnet", "meghbela",
                  "siti", "fastway", "intra", "office", "workgroup", "domain",
                  "forest", "sharepoint", "owa", "vpn", "remote", "gateway",
                  "router", "modem", "firewall", "proxy", "cache", "smtp",
                  "imap", "pop3", "ftp", "sftp", "ssh", "telnet",
                  "rdp", "vnc", "citrix", "vmware", "esxi", "vsphere",
                  "hyperv", "proxmox", "xenserver", "openstack", "swarm", "marathon",
                  "rancher", "openshift", "terraform", "ansible", "puppet", "chef",
                  "salt", "jenkins", "gitlab", "github", "bitbucket", "jira",
                  "confluence", "bamboo", "teamcity", "circleci", "travis", "azure",
                  "gcp", "googlecloud", "amazonaws", "cloudfront", "azurewebsites", "herokuapp",
                  "netlify", "vercel", "firebaseapp", "appspot", "cloudfunctions", "workers",
                  "r2", "deta", "railway", "koyeb", "cyclic", "glitch",
                  "repl", "replit", "codepen", "jsfiddle", "stackblitz", "codesandbox",
                  "gitpod", "turso", "upstash", "elastic", "hls",
                  "ddnsfree.com", "dynu.com", "dyn.com", "dyndns.com", "noip.com", "dnsdynamic.org",
                  "zoneedit.com", "dnsmadeeasy.com", "cloudns.net", "he.net", "dynv6.net", "ipv64.net",
                  "desec.io", "cfargotunnel.com", "tunnel.pyjam.as", "pyjam.as", "expose.dev", "sharedwithexpose.com",
                  "instatunnel.my", "tunnelmole.net", "tunnelmole.com", "pinggy.link", "pinggy.io", "ssh-j.com",
                  "localhost.direct", "localtest.me", "lvh.me", "vcap.me", "metadata.server", "metadata.host",
                  "metadata.ad", "metadata.dc", "metadata.site", "metadata.google.com", "metadata.azure.internal", "metadata.local",
                  "metadata.internal", "metadata.corp", "metadata.lan", "metadata.home", "metadata.private", "instance-data",
                  "instance-data.ec2.internal", "compute-metadata", "computemetadata", "metadata.google.internal", "metadata.exchange",
                  # Audit31 L2 (see suffixes).
                  "wpad", "isatap", "broadcasthost", "teredo", "6to4", "nat64", "dns64", "dhcp", "bootp",
                  "pxe", "tftp", "nfs", "smb", "cifs", "afp", "webdav", "caldav", "carddav", "ldap", "ldaps",
                  "kerberos", "radius", "tacacs", "snmp", "syslog", "ntp", "mdns", "llmnr", "netbios",
                  "wins", "samba", "cups", "ipp", "airprint", "chromecast", "airplay", "dlna", "upnp",
                  "ssdp", "zigbee", "zwave", "matter", "homekit", "alexa", "smartthings", "hubitat",
                  "homeassistant", "hass", "openhab", "domoticz", "pihole", "adguard", "unbound", "powerdns",
                  "adhoc", "dht", "bittorrent", "hypercore", "element", "signal", "telegram", "whatsapp",
                  "threema", "briar", "session", "simplex", "tox", "jami", "bigbluebutton", "fidonet",
                  "gemini", "spartan", "nex", "finger", "whois", "daytime", "chargen", "echo", "discard",
                  "quote", "systat", "netstat", "systat2", "time2", "cloudflareaccess.com", "ngrok-free.dev",
                  "telebit.io", "telebit.cloud", "ts.net", "netbird.io", "zerotier.com", "husarnet.com",
                  "outray.dev", "no-ip.net", "dyndns-home.com", "dyndns-office.com", "dyndns-remote.com",
                  "dyndns-server.com", "dyndns-web.com", "dyndns-wiki.com", "dyndns-blog.com",
                  "dyndns-at-home.com", "dyndns-at-work.com", "dyndns-pics.com", "dyndns-ip.com",
                  "dyndns.info", "dyndns.tv", "dyndns.ws", "dyndns.name", "dyndns.mobi", "dyndns.cc",
                  "dyndns.pro", "dyndns.biz", "dyndns.us", "homeip.net", "homelinux.com", "homelinux.net",
                  "homelinux.org", "dnsalias.com", "dnsalias.net", "dnsalias.org", "dnsdojo.com",
                  "dontexist.com", "dontexist.net", "doomdns.com", "getmyip.com", "gotdns.com",
                  "hobby-site.com", "homeftp.net", "homeunix.com", "is-a-geek.com", "is-a-chef.com",
                  "is-an-engineer.com", "is-a-linux-user.org", "kicks-ass.net", "mine.nu", "selfip.com",
                  "selfip.net", "servebbs.com", "serveftp.net", "servegame.org", "servehttp.com",
                  "serveirc.com", "servemp3.com", "servep2p.com", "servepics.com", "servequake.com",
                  "serveusers.com", "simple-url.com", "thruhere.net", "freeddns.org", "ddns.me", "dynu.org",
                  "changeip.net", "changeip.org", "dnsdynamic.net", "zoneedit.net", "cloudns.org",
                  "metadata.azure.com", "imds.azure.com", "instance-metadata", "instance-metadata.internal",
                  "cloud-metadata", "cloud-metadata.internal", "openstack-metadata", "metadata-service",
                  "metadata-service.internal", "instance-data-compute", "metadata-compute",
                  "compute-metadata.internal", "metadata.ec2.internal", "metadata.aws.internal",
                  "metadata.gcp.internal", "metadata.openstack.internal", "metadata.alibaba.internal",
                  "metadata.oracle.internal", "metadata.oci.internal", "metadata.compute.internal",
                  "imds.local", "imds.internal", "imds.corp", "imds.lan", "metadata2.google.internal",
                  # Wildcard/loopback-resolver and router
                  # hosts (exact + subdomains judged in
                  # validate_webhook_url).
                  "traefik.me", "local.gd",
                  "routerlogin.net", "tplinkwifi.net",
                  # Audit32 L2: next service/device suffixes, router/NAS/No-IP-legacy DDNS + tunnel suffixes, metadata.google/metadata.<cloud>.com + metadata.openstack.org (CMS/brand final labels appwrite/pocketbase/directus/strapi/keystone/sanity/contentful/wordpress/drupal/joomla/magento/shopify/woocommerce/prestashop/opencart and SDK LAN .localdomain/home.arpa/.example/private IPs stay deliberate legal).
                  "lpd", "printer", "scanner", "fax", "voip", "sips", "h323", "mgcp", "rtp",
                  "srtp", "turn", "stun", "ice", "dtls", "quic", "capnp", "msgpack", "bson",
                  "cbor", "soap", "websocket", "socketio", "postgresql", "mongodb", "duplicati",
                  "restic", "borg", "rsync", "rclone", "minio", "ceph", "gluster", "iscsi",
                  "esphome", "tasmota", "shelly", "sonoff", "tuya", "smartlife", "yeelight",
                  "lifx", "nanoleaf", "govee", "wiz", "hue", "tradfri", "ring", "nest", "arlo",
                  "wyze", "blink", "eufy", "reolink", "hikvision", "dahua", "axis", "frigate",
                  "blueiris", "zoneminder", "motioneye", "shinobi", "scrypted", "homebridge",
                  "hoobs", "hyperion", "wled", "ledfx", "xlights", "falcon", "kulp", "ddnss.de",
                  "hopto.org", "zapto.org", "sytes.net", "myftp.org", "myvnc.com", "dlinkddns.com",
                  "tplinkdns.com", "asuscomm.com", "mynetgear.com", "synology.me",
                  "quickconnect.to", "myqnapcloud.com", "qnapcloud.com", "wd2go.com",
                  "mycloud.com", "ngrok.dev", "netbird.cloud", "zerotier.one", "twingate.com",
                  "tailscale.com", "tailscale.net", "headscale.net", "metadata.google",
                  "metadata.aliyun.com", "metadata.alibabacloud.com", "metadata.tencent.com",
                  "metadata.baidu.com", "metadata.huawei.com", "metadata.digitalocean.com",
                  "metadata.linode.com", "metadata.vultr.com", "metadata.hetzner.com",
                  "metadata.ovh.com", "metadata.scaleway.com", "metadata.upcloud.com",
                  "metadata.oraclecloud.com", "metadata.ibm.com", "metadata.sap.com",
                  "metadata.vmware.com", "metadata.nutanix.com", "metadata.openstack.org",
                  "ec2-metadata", "ecs-metadata", "task-metadata", "container-metadata",
                  "metadata.ecs.internal", "metadata.aks.internal", "metadata.gke.internal",
                  "metadata.eks.internal", "imds.azure.internal",
                  # Audit33 L2 (see suffixes).
                  "snmptrap", "cast", "miracast", "bluetooth", "thread", "ifttt", "zapier",
                  "nodered", "jeedom", "fhem", "iobroker", "technitium", "blocky", "dnsmasq",
                  "squid", "privoxy", "jabber", "irc", "znc", "mumble", "murmur", "teamspeak",
                  "mattermost", "rocket", "zulip", "bacnet", "modbus", "opcua", "profinet",
                  "ethercat", "canopen", "knx", "dali", "enocean", "insteon", "lutron", "crestron",
                  "control4", "aqara", "mijia", "roomba", "irobot", "ecovacs", "roborock",
                  "dreame", "lockly", "august", "schlage", "kwikset", "ultraloq", "ecobee",
                  "honeywell", "sensi", "emerson", "venstar", "aprilaire", "carrier", "trane",
                  "lennox", "goodman", "rheem", "york", "asustor", "terramaster", "lacie",
                  "sandisk", "kingston", "crucial", "belkin", "amplifi", "eero", "orbi", "velop",
                  "deco", "archer", "nighthawk", "ruckus", "aruba", "meraki", "libsql", "trino",
                  "presto", "spark", "hadoop", "hdfs", "hive", "impala", "aerospike", "gitea",
                  "forgejo", "gogs", "sourcehut", "pagure", "phabricator", "gerrit", "appveyor",
                  "concourse", "drone", "woodpecker", "argocd", "flux", "spinnaker", "rundeck",
                  "pulumi", "vagrant", "packer", "redpanda", "airflow", "prefect", "dagster",
                  "luigi", "supervisor", "monit", "nagios", "zabbix", "icinga", "sensu",
                  "prometheus", "grafana", "graphite", "telegraf", "victoriametrics", "thanos",
                  "tempo", "jaeger", "zipkin", "splunk", "graylog", "fluentd", "fluentbit",
                  "logstash", "kibana", "filebeat", "metricbeat", "dovecot", "postfix", "exim",
                  "sendmail", "zimbra", "mailcow", "mailu", "modoboa", "iredmail", "exchange",
                  "autodiscover", "activesync", "onedrive", "openmeetings", "gotomeeting",
                  "bluejeans", "chime", "roku", "firetv", "appletv", "androidtv", "googletv",
                  "shield", "mibox", "crabdance.com", "twilightparadox.com", "theworkpc.com",
                  "serveftp.com", "servegame.com", "serveminecraft.net", "serveblog.net",
                  "servecool.com", "servebeer.com", "dynns.com", "dynns.org", "dynns.net",
                  "tunnelto.dev", "dataplicity.com", "remote.it", "balena-cloud.com",
                  "openziti.io", "netfoundry.io", "plex.direct", "ddns.org", "ddns.info",
                  "ddns.biz", "ddns.us", "ddns.eu", "ddns.de", "metadata.oci.oraclecloud.com",
                  "metadata.oracle.com", "metadata.ibmcloud.com", "metadata.bluemix.net",
                  "metadata.softlayer.com", "metadata.rackspace.com",
                  "metadata.rackspacecloud.com", "metadata.akamai.com", "metadata.ovhcloud.com",
                  "metadata.exoscale.com", "metadata.exoscale.ch", "metadata.cloudscale.ch",
                  "metadata.infomaniak.com", "metadata.hostinger.com", "metadata.namecheap.com",
                  "metadata.godaddy.com", "metadata.aws", "metadata.ec2", "metadata.oci",
                  # Audit34 L2: next service/device suffixes, DDNS/tunnel names, metadata.<cloud>.com + metadata.<svc>.{cloud,server,host,ad,dc,site}, localho.st embedded-IP (CMS/productivity + appliance final labels wordpress..smartsheet/whirlpool..youview, deliberate-legal public hosting run.app/vercel.app-class and SDK LAN names stay legal; example.com stays legal).
                  "hue", "tradfri", "shelly", "sonoff", "tuya", "smartlife", "yeelight", "govee",
                  "nanoleaf", "lifx", "wemo", "kasa", "tapo", "meross", "switchbot", "ring",
                  "nest", "arlo", "blink", "wyze", "eufy", "reolink", "amcrest", "lorex", "swann",
                  "dahua", "axis", "hanwha", "uniview", "tiandy", "geovision", "vivotek",
                  "mobotix", "pelco", "avigilon", "milestone", "genetec", "mikrotik", "fortinet",
                  "fortigate", "paloalto", "sonicwall", "watchguard", "sophos", "checkpoint",
                  "juniper", "cisco", "arista", "canon", "epson", "brother", "lexmark", "ricoh",
                  "xerox", "kyocera", "konica", "zebra", "datalogic", "cognex", "keyence", "wago",
                  "beckhoff", "abb", "schneider", "rockwell", "omron", "fanuc", "kuka", "yaskawa",
                  "dobot", "postgres", "postgresql", "mysql", "mariadb", "mongodb", "redis",
                  "elasticsearch", "opensearch", "solr", "algolia", "meilisearch", "typesense",
                  "vespa", "milvus", "qdrant", "weaviate", "chroma", "pinecone", "supabase",
                  "firebase", "firestore", "dynamodb", "cassandra", "accumulo", "riak", "leveldb",
                  "rocksdb", "sqlite", "snowflake", "bigquery", "redshift", "databricks", "kafka",
                  "kinesis", "pubsub", "eventhub", "servicebus", "sqs", "sns", "rabbitmq",
                  "zeromq", "mqtt", "coap", "amqp", "websocket", "grpc", "kubernetes", "k8s",
                  "docker", "podman", "containerd", "openshift", "rancher", "portainer", "helm",
                  "kustomize", "skaffold", "gitpod", "buildkite", "earthly", "dagger", "bazel",
                  "gradle", "maven", "nuget", "npm", "yarn", "pnpm", "bun", "deno", "datadog",
                  "newrelic", "dynatrace", "appdynamics", "sumologic", "loggly", "papertrail",
                  "vector", "sentry", "rollbar", "bugsnag", "honeybadger", "logrocket",
                  "fullstory", "hotjar", "mixpanel", "amplitude", "segment", "heap", "pendo",
                  "slack", "discord", "telegram", "whatsapp", "signal", "element", "guilded",
                  "revolt", "lemmy", "mastodon", "misskey", "bluesky", "nostr", "simplex", "briar",
                  "threema", "wire", "viber", "wechat", "kakao", "zalo", "plex", "jellyfin",
                  "emby", "kodi", "vlc", "ffmpeg", "obs", "twitch", "youtube", "vimeo", "bilibili",
                  "kick", "rumble", "peertube", "navidrome", "airsonic", "subsonic", "mopidy",
                  "volumio", "sonos", "bose", "denon", "marantz", "yamaha", "onkyo", "pioneer",
                  "jbl", "dyndns-free.com", "dyndns-mail.com", "noip.me", "dedyn.io",
                  "dynamic-dns.net", "ddns.mobi", "ddns.name", "ddns.cc", "ddns.tv", "ddns.ws",
                  "dynu.biz", "dynu.info", "dynu.us", "dynu.eu", "dynu.de", "dynu.ca", "dynu.me",
                  "dynu.tv", "dynu.ws", "dynu.mobi", "dynu.name", "dynu.cc", "devtunnels.ms",
                  "tunnels.dev", "openvpn.net", "openvpn.cloud", "twingate.io", "zscaler.net",
                  "zscaler.com", "netskope.com", "cloudflare-gateway.com", "warp.plus",
                  "lndo.site", "ddev.site", "localho.st", "metadata.contabo.com",
                  "metadata.ionos.com", "metadata.civo.com", "metadata.kamatera.com",
                  "metadata.hostwinds.com", "metadata.greencloud.com", "metadata.racknerd.com",
                  "metadata.buyvm.com", "metadata.virmach.com", "metadata.netcup.com",
                  "metadata.hosthatch.com", "metadata.servarica.com", "metadata.crunchbits.com",
                  "metadata.terrahost.com", "metadata.clouvider.com", "metadata.alexhost.com",
                  "metadata.flokinet.com", "metadata.orangewebsite.com", "metadata.gcp.cloud",
                  "metadata.gcp.server", "metadata.gcp.host", "metadata.gcp.ad", "metadata.gcp.dc",
                  "metadata.gcp.site", "metadata.google.cloud", "metadata.google.server",
                  "metadata.google.host", "metadata.google.ad", "metadata.google.dc",
                  "metadata.google.site", "metadata.aws.cloud", "metadata.aws.server",
                  "metadata.aws.host", "metadata.aws.ad", "metadata.aws.dc", "metadata.aws.site",
                  "metadata.ec2.cloud", "metadata.ec2.server", "metadata.ec2.host",
                  "metadata.ec2.ad", "metadata.ec2.dc", "metadata.ec2.site",
                  "metadata.azure.cloud", "metadata.azure.server", "metadata.azure.host",
                  "metadata.azure.ad", "metadata.azure.dc", "metadata.azure.site",
                  "metadata.oci.cloud", "metadata.oci.server", "metadata.oci.host",
                  "metadata.oci.ad", "metadata.oci.dc", "metadata.oci.site",
                  "metadata.oracle.cloud", "metadata.oracle.server", "metadata.oracle.host",
                  "metadata.oracle.ad", "metadata.oracle.dc", "metadata.oracle.site",
                  "metadata.ibm.cloud", "metadata.ibm.server", "metadata.ibm.host",
                  "metadata.ibm.ad", "metadata.ibm.dc", "metadata.ibm.site",
                  "metadata.alibaba.cloud", "metadata.alibaba.server", "metadata.alibaba.host",
                  "metadata.alibaba.ad", "metadata.alibaba.dc", "metadata.alibaba.site",
                  "metadata.aliyun.cloud", "metadata.aliyun.server", "metadata.aliyun.host",
                  "metadata.aliyun.ad", "metadata.aliyun.dc", "metadata.aliyun.site",
                  "metadata.tencent.cloud", "metadata.tencent.server", "metadata.tencent.host",
                  "metadata.tencent.ad", "metadata.tencent.dc", "metadata.tencent.site",
                  "metadata.baidu.cloud", "metadata.baidu.server", "metadata.baidu.host",
                  "metadata.baidu.ad", "metadata.baidu.dc", "metadata.baidu.site",
                  "metadata.volcengine.cloud", "metadata.volcengine.server",
                  "metadata.volcengine.host", "metadata.volcengine.ad", "metadata.volcengine.dc",
                  "metadata.volcengine.site", "metadata.huawei.cloud", "metadata.huawei.server",
                  "metadata.huawei.host", "metadata.huawei.ad", "metadata.huawei.dc",
                  "metadata.huawei.site", "metadata.openstack.cloud", "metadata.openstack.server",
                  "metadata.openstack.host", "metadata.openstack.ad", "metadata.openstack.dc",
                  "metadata.openstack.site", "metadata.kubernetes.cloud",
                  "metadata.kubernetes.server", "metadata.kubernetes.host",
                  "metadata.kubernetes.ad", "metadata.kubernetes.dc", "metadata.kubernetes.site",
                  "metadata.k8s.cloud", "metadata.k8s.server", "metadata.k8s.host",
                  "metadata.k8s.ad", "metadata.k8s.dc", "metadata.k8s.site",
                  "metadata.docker.cloud", "metadata.docker.server", "metadata.docker.host",
                  "metadata.docker.ad", "metadata.docker.dc", "metadata.docker.site",
                  "metadata.consul.cloud", "metadata.consul.server", "metadata.consul.host",
                  "metadata.consul.ad", "metadata.consul.dc", "metadata.consul.site",
                  "metadata.vault.cloud", "metadata.vault.server", "metadata.vault.host",
                  "metadata.vault.ad", "metadata.vault.dc", "metadata.vault.site",
                  "metadata.nomad.cloud", "metadata.nomad.server", "metadata.nomad.host",
                  "metadata.nomad.ad", "metadata.nomad.dc", "metadata.nomad.site",
                  "metadata.etcd.cloud", "metadata.etcd.server", "metadata.etcd.host",
                  "metadata.etcd.ad", "metadata.etcd.dc", "metadata.etcd.site",
                  "metadata.zookeeper.cloud", "metadata.zookeeper.server",
                  "metadata.zookeeper.host", "metadata.zookeeper.ad", "metadata.zookeeper.dc",
                  "metadata.zookeeper.site", "metadata.kafka.cloud", "metadata.kafka.server",
                  "metadata.kafka.host", "metadata.kafka.ad", "metadata.kafka.dc",
                  "metadata.kafka.site", "metadata.redis.cloud", "metadata.redis.server",
                  "metadata.redis.host", "metadata.redis.ad", "metadata.redis.dc",
                  "metadata.redis.site", "metadata.mysql.cloud", "metadata.mysql.server",
                  "metadata.mysql.host", "metadata.mysql.ad", "metadata.mysql.dc",
                  "metadata.mysql.site", "metadata.postgres.cloud", "metadata.postgres.server",
                  "metadata.postgres.host", "metadata.postgres.ad", "metadata.postgres.dc",
                  "metadata.postgres.site", "metadata.mongodb.cloud", "metadata.mongodb.server",
                  "metadata.mongodb.host", "metadata.mongodb.ad", "metadata.mongodb.dc",
                  "metadata.mongodb.site", "metadata.elasticsearch.cloud",
                  "metadata.elasticsearch.server", "metadata.elasticsearch.host",
                  "metadata.elasticsearch.ad", "metadata.elasticsearch.dc",
                  "metadata.elasticsearch.site",
                  "instance-data.cloud", "instance-data.server", "instance-data.host",
                  "instance-data.ad", "instance-data.dc", "instance-data.site", "imds.cloud",
                  "imds.server", "imds.host", "imds.ad", "imds.dc", "imds.site",
                  "compute-metadata.cloud", "compute-metadata.server", "compute-metadata.host",
                  "compute-metadata.ad", "compute-metadata.dc", "compute-metadata.site",
                  "instance-metadata.cloud", "instance-metadata.server", "instance-metadata.host",
                  "instance-metadata.ad", "instance-metadata.dc", "instance-metadata.site",
                  "cloud-metadata.cloud", "cloud-metadata.server", "cloud-metadata.host",
                  "cloud-metadata.ad", "cloud-metadata.dc", "cloud-metadata.site",
                  "metadata-service.cloud", "metadata-service.server", "metadata-service.host",
                  "metadata-service.ad", "metadata-service.dc", "metadata-service.site",
                  "metadata.alibaba.com", "metadata.volcengine.com", "metadata.openstack.com", "metadata.kubernetes.com",
                  "metadata.docker.com", "metadata.consul.com", "metadata.vault.com", "metadata.nomad.com",
                  "metadata.etcd.com", "metadata.zookeeper.com", "metadata.kafka.com", "metadata.redis.com",
                  "metadata.mysql.com", "metadata.postgres.com", "metadata.mongodb.com", "metadata.elasticsearch.com",
                  "metadata.gcp.com", "metadata.aws.com", "metadata.ec2.com", "metadata.oci.com",
                  "metadata.k8s.com",
                  "homey", "vera", "fibaro", "aeotec",
                  "zooz", "inovelli", "caseta", "leviton",
                  "geeni", "feit", "cync", "sony",
                  "jvc", "kenwood", "integra", "anthem",
                  "arcam", "nad", "cambridge", "rotel",
                  "parasound", "emotiva", "svs", "klipsch",
                  "polk", "paradigm", "focal", "kef",
                  "elac", "wharfedale", "tannoy", "harbeth",
                  "spendor", "proac", "atc", "pmc",
                  "genelec", "krk", "mackie", "presonus",
                  "behringer", "focusrite", "motu", "rme",
                  "antelope", "audient", "ssl", "neve",
                  "hassio", "lexar", "adata", "corsair",
                  "edgerouter", "edgeswitch", "airmax", "airfiber",
                  "nanostation", "routeros", "chr", "omada",
                  "vigi", "readynas", "rog", "zenwifi",
                  "lyra", "covr", "nebula", "multy",
                  "engenius", "cambium", "cnmaestro", "cnwave",
                  "epmp", "radwin", "siklu", "etherhaul",
                  "wireguard", "pritunl", "outline", "shadowsocks",
                  "v2ray", "xray", "trojan", "hysteria",
                  "tuic", "naiveproxy", "singbox", "clash",
                  "mihomo", "surge", "quantumult", "loon",
                  "stash", "shadowrocket", "openvpnas", "fortimanager",
                  "fortianalyzer", "panorama", "prismaaccess", "gskill",
                  "teamgroup", "pny", "western-digital", "definitive",
                  "bowers", "wilkins", "qacoustics", "monitor-audio",
                  "adam-audio", "universal-audio", "apollo", "empirical-labs",
                  "distressor", "pultec", "fairchild", "hanwha-techwin",
                  "samsung", "freemyip.com", "dynv6.com", "ipv64.de",
                  "tunnelbroker.net", "sixxs.net", "gogo6.com", "freenet6.net",
                  "teredo.net", "miredo.net", "isatap.net", "inlets.dev",
                  "tailscale.io", "netbird.com", "headscale.io", "wireguard.com",
                  "openvpn.com", "pritunl.com", "outline.com", "shadowsocks.com",
                  "v2ray.com", "xray.com", "trojan.com", "hysteria.com",
                  "tuic.com", "clash.com", "zerotier-one.com", "duckdns.com",
                  "noip.org", "noip.net", "noip.biz", "noip.info",
                  "noip.us", "noip.eu", "noip.de", "noip.ca",
                  "dyndns.net", "dyndns.eu", "dyndns.de", "dyndns.ca",
                  "dyndns.me", "ddns.com", "ddns.ca", "dynu.io",
                  "dynu.co", "changeip.info", "changeip.biz", "freeddns.com",
                  "freeddns.net", "freeddns.info", "dedyn.com", "dedyn.net",
                  "dedyn.org", "dynamic-dns.com", "dynamic-dns.org", "dynamic-dns.info",
                  "ngrok.com", "ngrok.net", "devtunnels.com", "devtunnels.io",
                  "devtunnels.net", "tunnels.com", "tunnels.io", "tunnels.net",
                  "localtunnel.com", "localtunnel.io", "serveo.com", "serveo.io",
                  "pagekite.com", "pagekite.io", "expose.com", "expose.io",
                  "bore.com", "bore.io", "inlets.com", "inlets.io",
                  "frp.com", "nps.com", "metadata.digitalocean.cloud", "metadata.digitalocean.server",
                  "metadata.linode.cloud", "metadata.linode.server", "metadata.akamai.cloud", "metadata.akamai.server",
                  "metadata.vultr.cloud", "metadata.vultr.server", "metadata.hetzner.cloud", "metadata.hetzner.server",
                  "metadata.ovh.cloud", "metadata.ovh.server", "metadata.scaleway.cloud", "metadata.scaleway.server",
                  "metadata.upcloud.cloud", "metadata.upcloud.server", "metadata.contabo.cloud", "metadata.contabo.server",
                  "metadata.ionos.cloud", "metadata.ionos.server", "metadata.civo.cloud", "metadata.civo.server",
                  "metadata.kamatera.cloud", "metadata.kamatera.server", "metadata.hostwinds.cloud", "metadata.hostwinds.server",
                  "metadata.greencloud.cloud", "metadata.greencloud.server", "metadata.racknerd.cloud", "metadata.racknerd.server",
                  "metadata.buyvm.cloud", "metadata.buyvm.server", "metadata.virmach.cloud", "metadata.virmach.server",
                  "metadata.netcup.cloud", "metadata.netcup.server", "metadata.hosthatch.cloud", "metadata.hosthatch.server",
                  "metadata.servarica.cloud", "metadata.servarica.server", "metadata.crunchbits.cloud", "metadata.crunchbits.server",
                  "metadata.terrahost.cloud", "metadata.terrahost.server", "metadata.clouvider.cloud", "metadata.clouvider.server",
                  "metadata.alexhost.cloud", "metadata.alexhost.server", "metadata.flokinet.cloud", "metadata.flokinet.server",
                  "metadata.orangewebsite.cloud", "metadata.orangewebsite.server", "metadata.gcp.intranet", "metadata.gcp.network",
                  "metadata.gcp.domain", "metadata.gcp.zone", "metadata.gcp.region", "metadata.gcp.az",
                  "metadata.gcp.vpc", "metadata.gcp.vnet", "metadata.gcp.subnet", "metadata.gcp.cluster",
                  "metadata.gcp.node", "metadata.gcp.instance", "metadata.gcp.vm", "metadata.gcp.hypervisor",
                  "metadata.google.intranet", "metadata.google.network", "metadata.google.domain", "metadata.google.zone",
                  "metadata.google.region", "metadata.google.az", "metadata.google.vpc", "metadata.google.vnet",
                  "metadata.google.subnet", "metadata.google.cluster", "metadata.google.node", "metadata.google.instance",
                  "metadata.google.vm", "metadata.google.hypervisor", "metadata.aws.intranet", "metadata.aws.network",
                  "metadata.aws.domain", "metadata.aws.zone", "metadata.aws.region", "metadata.aws.az",
                  "metadata.aws.vpc", "metadata.aws.vnet", "metadata.aws.subnet", "metadata.aws.cluster",
                  "metadata.aws.node", "metadata.aws.instance", "metadata.aws.vm", "metadata.aws.hypervisor",
                  "metadata.ec2.intranet", "metadata.ec2.network", "metadata.ec2.domain", "metadata.ec2.zone",
                  "metadata.ec2.region", "metadata.ec2.az", "metadata.ec2.vpc", "metadata.ec2.vnet",
                  "metadata.ec2.subnet", "metadata.ec2.cluster", "metadata.ec2.node", "metadata.ec2.instance",
                  "metadata.ec2.vm", "metadata.ec2.hypervisor", "metadata.azure.intranet", "metadata.azure.network",
                  "metadata.azure.domain", "metadata.azure.zone", "metadata.azure.region", "metadata.azure.az",
                  "metadata.azure.vpc", "metadata.azure.vnet", "metadata.azure.subnet", "metadata.azure.cluster",
                  "metadata.azure.node", "metadata.azure.instance", "metadata.azure.vm", "metadata.azure.hypervisor",
                  "metadata.oci.intranet", "metadata.oci.network", "metadata.oci.domain", "metadata.oci.zone",
                  "metadata.oci.region", "metadata.oci.az", "metadata.oci.vpc", "metadata.oci.vnet",
                  "metadata.oci.subnet", "metadata.oci.cluster", "metadata.oci.node", "metadata.oci.instance",
                  "metadata.oci.vm", "metadata.oci.hypervisor", "metadata.oracle.intranet", "metadata.oracle.network",
                  "metadata.oracle.domain", "metadata.oracle.zone", "metadata.oracle.region", "metadata.oracle.az",
                  "metadata.oracle.vpc", "metadata.oracle.vnet", "metadata.oracle.subnet", "metadata.oracle.cluster",
                  "metadata.oracle.node", "metadata.oracle.instance", "metadata.oracle.vm", "metadata.oracle.hypervisor",
                  "metadata.ibm.intranet", "metadata.ibm.network", "metadata.ibm.domain", "metadata.ibm.zone",
                  "metadata.ibm.region", "metadata.ibm.az", "metadata.ibm.vpc", "metadata.ibm.vnet",
                  "metadata.ibm.subnet", "metadata.ibm.cluster", "metadata.ibm.node", "metadata.ibm.instance",
                  "metadata.ibm.vm", "metadata.ibm.hypervisor", "metadata.alibaba.intranet", "metadata.alibaba.network",
                  "metadata.alibaba.domain", "metadata.alibaba.zone", "metadata.alibaba.region", "metadata.alibaba.az",
                  "metadata.alibaba.vpc", "metadata.alibaba.vnet", "metadata.alibaba.subnet", "metadata.alibaba.cluster",
                  "metadata.alibaba.node", "metadata.alibaba.instance", "metadata.alibaba.vm", "metadata.alibaba.hypervisor",
                  "metadata.aliyun.intranet", "metadata.aliyun.network", "metadata.aliyun.domain", "metadata.aliyun.zone",
                  "metadata.aliyun.region", "metadata.aliyun.az", "metadata.aliyun.vpc", "metadata.aliyun.vnet",
                  "metadata.aliyun.subnet", "metadata.aliyun.cluster", "metadata.aliyun.node", "metadata.aliyun.instance",
                  "metadata.aliyun.vm", "metadata.aliyun.hypervisor", "metadata.tencent.intranet", "metadata.tencent.network",
                  "metadata.tencent.domain", "metadata.tencent.zone", "metadata.tencent.region", "metadata.tencent.az",
                  "metadata.tencent.vpc", "metadata.tencent.vnet", "metadata.tencent.subnet", "metadata.tencent.cluster",
                  "metadata.tencent.node", "metadata.tencent.instance", "metadata.tencent.vm", "metadata.tencent.hypervisor",
                  "metadata.baidu.intranet", "metadata.baidu.network", "metadata.baidu.domain", "metadata.baidu.zone",
                  "metadata.baidu.region", "metadata.baidu.az", "metadata.baidu.vpc", "metadata.baidu.vnet",
                  "metadata.baidu.subnet", "metadata.baidu.cluster", "metadata.baidu.node", "metadata.baidu.instance",
                  "metadata.baidu.vm", "metadata.baidu.hypervisor", "metadata.volcengine.intranet", "metadata.volcengine.network",
                  "metadata.volcengine.domain", "metadata.volcengine.zone", "metadata.volcengine.region", "metadata.volcengine.az",
                  "metadata.volcengine.vpc", "metadata.volcengine.vnet", "metadata.volcengine.subnet", "metadata.volcengine.cluster",
                  "metadata.volcengine.node", "metadata.volcengine.instance", "metadata.volcengine.vm", "metadata.volcengine.hypervisor",
                  "metadata.huawei.intranet", "metadata.huawei.network", "metadata.huawei.domain", "metadata.huawei.zone",
                  "metadata.huawei.region", "metadata.huawei.az", "metadata.huawei.vpc", "metadata.huawei.vnet",
                  "metadata.huawei.subnet", "metadata.huawei.cluster", "metadata.huawei.node", "metadata.huawei.instance",
                  "metadata.huawei.vm", "metadata.huawei.hypervisor", "metadata.openstack.intranet", "metadata.openstack.network",
                  "metadata.openstack.domain", "metadata.openstack.zone", "metadata.openstack.region", "metadata.openstack.az",
                  "metadata.openstack.vpc", "metadata.openstack.vnet", "metadata.openstack.subnet", "metadata.openstack.cluster",
                  "metadata.openstack.node", "metadata.openstack.instance", "metadata.openstack.vm", "metadata.openstack.hypervisor",
                  "metadata.kubernetes.intranet", "metadata.kubernetes.network", "metadata.kubernetes.domain", "metadata.kubernetes.zone",
                  "metadata.kubernetes.region", "metadata.kubernetes.az", "metadata.kubernetes.vpc", "metadata.kubernetes.vnet",
                  "metadata.kubernetes.subnet", "metadata.kubernetes.cluster", "metadata.kubernetes.node", "metadata.kubernetes.instance",
                  "metadata.kubernetes.vm", "metadata.kubernetes.hypervisor", "metadata.k8s.intranet", "metadata.k8s.network",
                  "metadata.k8s.domain", "metadata.k8s.zone", "metadata.k8s.region", "metadata.k8s.az",
                  "metadata.k8s.vpc", "metadata.k8s.vnet", "metadata.k8s.subnet", "metadata.k8s.cluster",
                  "metadata.k8s.node", "metadata.k8s.instance", "metadata.k8s.vm", "metadata.k8s.hypervisor",
                  "metadata.docker.intranet", "metadata.docker.network", "metadata.docker.domain", "metadata.docker.zone",
                  "metadata.docker.region", "metadata.docker.az", "metadata.docker.vpc", "metadata.docker.vnet",
                  "metadata.docker.subnet", "metadata.docker.cluster", "metadata.docker.node", "metadata.docker.instance",
                  "metadata.docker.vm", "metadata.docker.hypervisor", "metadata.consul.intranet", "metadata.consul.network",
                  "metadata.consul.domain", "metadata.consul.zone", "metadata.consul.region", "metadata.consul.az",
                  "metadata.consul.vpc", "metadata.consul.vnet", "metadata.consul.subnet", "metadata.consul.cluster",
                  "metadata.consul.node", "metadata.consul.instance", "metadata.consul.vm", "metadata.consul.hypervisor",
                  "metadata.vault.intranet", "metadata.vault.network", "metadata.vault.domain", "metadata.vault.zone",
                  "metadata.vault.region", "metadata.vault.az", "metadata.vault.vpc", "metadata.vault.vnet",
                  "metadata.vault.subnet", "metadata.vault.cluster", "metadata.vault.node", "metadata.vault.instance",
                  "metadata.vault.vm", "metadata.vault.hypervisor", "metadata.nomad.intranet", "metadata.nomad.network",
                  "metadata.nomad.domain", "metadata.nomad.zone", "metadata.nomad.region", "metadata.nomad.az",
                  "metadata.nomad.vpc", "metadata.nomad.vnet", "metadata.nomad.subnet", "metadata.nomad.cluster",
                  "metadata.nomad.node", "metadata.nomad.instance", "metadata.nomad.vm", "metadata.nomad.hypervisor",
                  "metadata.etcd.intranet", "metadata.etcd.network", "metadata.etcd.domain", "metadata.etcd.zone",
                  "metadata.etcd.region", "metadata.etcd.az", "metadata.etcd.vpc", "metadata.etcd.vnet",
                  "metadata.etcd.subnet", "metadata.etcd.cluster", "metadata.etcd.node", "metadata.etcd.instance",
                  "metadata.etcd.vm", "metadata.etcd.hypervisor", "metadata.zookeeper.intranet", "metadata.zookeeper.network",
                  "metadata.zookeeper.domain", "metadata.zookeeper.zone", "metadata.zookeeper.region", "metadata.zookeeper.az",
                  "metadata.zookeeper.vpc", "metadata.zookeeper.vnet", "metadata.zookeeper.subnet", "metadata.zookeeper.cluster",
                  "metadata.zookeeper.node", "metadata.zookeeper.instance", "metadata.zookeeper.vm", "metadata.zookeeper.hypervisor",
                  "metadata.kafka.intranet", "metadata.kafka.network", "metadata.kafka.domain", "metadata.kafka.zone",
                  "metadata.kafka.region", "metadata.kafka.az", "metadata.kafka.vpc", "metadata.kafka.vnet",
                  "metadata.kafka.subnet", "metadata.kafka.cluster", "metadata.kafka.node", "metadata.kafka.instance",
                  "metadata.kafka.vm", "metadata.kafka.hypervisor", "metadata.redis.intranet", "metadata.redis.network",
                  "metadata.redis.domain", "metadata.redis.zone", "metadata.redis.region", "metadata.redis.az",
                  "metadata.redis.vpc", "metadata.redis.vnet", "metadata.redis.subnet", "metadata.redis.cluster",
                  "metadata.redis.node", "metadata.redis.instance", "metadata.redis.vm", "metadata.redis.hypervisor",
                  "metadata.mysql.intranet", "metadata.mysql.network", "metadata.mysql.domain", "metadata.mysql.zone",
                  "metadata.mysql.region", "metadata.mysql.az", "metadata.mysql.vpc", "metadata.mysql.vnet",
                  "metadata.mysql.subnet", "metadata.mysql.cluster", "metadata.mysql.node", "metadata.mysql.instance",
                  "metadata.mysql.vm", "metadata.mysql.hypervisor", "metadata.postgres.intranet", "metadata.postgres.network",
                  "metadata.postgres.domain", "metadata.postgres.zone", "metadata.postgres.region", "metadata.postgres.az",
                  "metadata.postgres.vpc", "metadata.postgres.vnet", "metadata.postgres.subnet", "metadata.postgres.cluster",
                  "metadata.postgres.node", "metadata.postgres.instance", "metadata.postgres.vm", "metadata.postgres.hypervisor",
                  "metadata.mongodb.intranet", "metadata.mongodb.network", "metadata.mongodb.domain", "metadata.mongodb.zone",
                  "metadata.mongodb.region", "metadata.mongodb.az", "metadata.mongodb.vpc", "metadata.mongodb.vnet",
                  "metadata.mongodb.subnet", "metadata.mongodb.cluster", "metadata.mongodb.node", "metadata.mongodb.instance",
                  "metadata.mongodb.vm", "metadata.mongodb.hypervisor", "metadata.elasticsearch.intranet", "metadata.elasticsearch.network",
                  "metadata.elasticsearch.domain", "metadata.elasticsearch.zone", "metadata.elasticsearch.region", "metadata.elasticsearch.az",
                  "metadata.elasticsearch.vpc", "metadata.elasticsearch.vnet", "metadata.elasticsearch.subnet", "metadata.elasticsearch.cluster",
                  "metadata.elasticsearch.node", "metadata.elasticsearch.instance", "metadata.elasticsearch.vm", "metadata.elasticsearch.hypervisor",
                  "instance-data.intranet", "instance-data.network", "instance-data.domain", "instance-data.zone",
                  "instance-data.region", "instance-data.az", "instance-data.vpc", "instance-data.vnet",
                  "instance-data.subnet", "instance-data.cluster", "instance-data.node", "instance-data.instance",
                  "instance-data.vm", "instance-data.hypervisor", "imds.intranet", "imds.network",
                  "imds.domain", "imds.zone", "imds.region", "imds.az",
                  "imds.vpc", "imds.vnet", "imds.subnet", "imds.cluster",
                  "imds.node", "imds.instance", "imds.vm", "imds.hypervisor",
                  "compute-metadata.intranet", "compute-metadata.network", "compute-metadata.domain", "compute-metadata.zone",
                  "compute-metadata.region", "compute-metadata.az", "compute-metadata.vpc", "compute-metadata.vnet",
                  "compute-metadata.subnet", "compute-metadata.cluster", "compute-metadata.node", "compute-metadata.instance",
                  "compute-metadata.vm", "compute-metadata.hypervisor", "instance-metadata.intranet", "instance-metadata.network",
                  "instance-metadata.domain", "instance-metadata.zone", "instance-metadata.region", "instance-metadata.az",
                  "instance-metadata.vpc", "instance-metadata.vnet", "instance-metadata.subnet", "instance-metadata.cluster",
                  "instance-metadata.node", "instance-metadata.instance", "instance-metadata.vm", "instance-metadata.hypervisor",
                  "cloud-metadata.intranet", "cloud-metadata.network", "cloud-metadata.domain", "cloud-metadata.zone",
                  "cloud-metadata.region", "cloud-metadata.az", "cloud-metadata.vpc", "cloud-metadata.vnet",
                  "cloud-metadata.subnet", "cloud-metadata.cluster", "cloud-metadata.node", "cloud-metadata.instance",
                  "cloud-metadata.vm", "cloud-metadata.hypervisor", "metadata-service.intranet", "metadata-service.network",
                  "metadata-service.domain", "metadata-service.zone", "metadata-service.region", "metadata-service.az",
                  "metadata-service.vpc", "metadata-service.vnet", "metadata-service.subnet", "metadata-service.cluster",
                  "metadata-service.node", "metadata-service.instance", "metadata-service.vm", "metadata-service.hypervisor",
                  # Audit36 L2: bare/exact twins of the suffixes above.
                  "sengled", "ewelink", "loxone", "savant", "elan", "urc", "rti",
                  "alarmdotcom", "adt", "vivint", "simplisafe", "wisenet", "idis", "exacq",
                  "nightowl", "zmodo", "resideo", "daikin", "mitsubishi", "fujitsu", "haier",
                  "midea", "gree", "aux", "hisense", "tcl", "vizio", "harman", "devialet",
                  "naim", "linn", "bluesound", "wiim", "auralic", "lumin", "ddwrt", "untangle",
                  "barracuda", "extreme", "brocade", "dell", "hpe", "lenovo", "supermicro",
                  "gigabyte", "asrock", "msi", "evga", "zotac", "sapphire", "xfx",
                  "powercolor", "lg", "bosch", "panasonic", "toshiba", "hitachi", "priv",
                  "no-ip.us", "no-ip.eu", "no-ip.de", "no-ip.ca", "no-ip.me", "no-ip.tv",
                  "feste-ip.net", "spdns.de", "goip.de", "selfhost.de", "twodns.de",
                  "ddns-home.de", "myfritz.net", "banyan.com", "perimeter81.com",
                  "catonetworks.com", "aryaka.com", "cradlepoint.com", "peplink.com",
                  "teltonika.com", "digi.com", "lantronix.com", "moxa.com", "advantech.com",
                  "siemens.com", "rockwell.com", "schneider.com", "abb.com", "duckdns.net",
                  "localtunnel.net", "pagekite.net", "inlets.net", "frp.io", "nps.io",
                  "devtunnels.dev", "lhr.life", "netmaker.io", "nebula.io", "defined.net",
                  "firezone.dev", "wireguard.io", "openvpn.io", "pritunl.io", "outline.io",
                  "shadowsocks.io", "v2ray.io", "metadata.hostinger.com",
                  "metadata.hostinger.cloud", "metadata.hostinger.server",
                  "metadata.bluehost.com", "metadata.bluehost.cloud",
                  "metadata.bluehost.server", "metadata.godaddy.com", "metadata.godaddy.cloud",
                  "metadata.godaddy.server", "metadata.namecheap.com",
                  "metadata.namecheap.cloud", "metadata.namecheap.server",
                  "metadata.dreamhost.com", "metadata.dreamhost.cloud",
                  "metadata.dreamhost.server", "metadata.siteground.com",
                  "metadata.siteground.cloud", "metadata.siteground.server",
                  "metadata.a2hosting.com", "metadata.a2hosting.cloud",
                  "metadata.a2hosting.server", "metadata.inmotion.com",
                  "metadata.inmotion.cloud", "metadata.inmotion.server",
                  "metadata.greengeeks.com", "metadata.greengeeks.cloud",
                  "metadata.greengeeks.server", "metadata.hostgator.com",
                  "metadata.hostgator.cloud", "metadata.hostgator.server",
                  "metadata.liquidweb.com", "metadata.liquidweb.cloud",
                  "metadata.liquidweb.server", "metadata.wpengine.com",
                  "metadata.wpengine.cloud", "metadata.wpengine.server", "metadata.kinsta.com",
                  "metadata.kinsta.cloud", "metadata.kinsta.server", "metadata.pantheon.com",
                  "metadata.pantheon.cloud", "metadata.pantheon.server",
                  "metadata.platformsh.com", "metadata.platformsh.cloud",
                  "metadata.platformsh.server", "metadata.acquia.com", "metadata.acquia.cloud",
                  "metadata.acquia.server", "metadata.heroku.com", "metadata.heroku.cloud",
                  "metadata.heroku.server", "metadata.render.com", "metadata.render.cloud",
                  "metadata.render.server", "metadata.railway.com", "metadata.railway.cloud",
                  "metadata.railway.server", "metadata.flyio.com", "metadata.flyio.cloud",
                  "metadata.flyio.server", "metadata.deno.com", "metadata.deno.cloud",
                  "metadata.deno.server", "metadata.netlify.com", "metadata.netlify.cloud",
                  "metadata.netlify.server", "metadata.vercel.com", "metadata.vercel.cloud",
                  "metadata.vercel.server", "metadata.surge.com", "metadata.surge.cloud",
                  "metadata.surge.server", "metadata.firebase.com", "metadata.firebase.cloud",
                  "metadata.firebase.server", "metadata.supabase.com",
                  "metadata.supabase.cloud", "metadata.supabase.server",
                  "metadata.planetscale.com", "metadata.planetscale.cloud",
                  "metadata.planetscale.server", "metadata.neon.com", "metadata.neon.cloud",
                  "metadata.neon.server", "metadata.turso.com", "metadata.turso.cloud",
                  "metadata.turso.server", "metadata.upstash.com", "metadata.upstash.cloud",
                  "metadata.upstash.server", "metadata.cockroach.com",
                  "metadata.cockroach.cloud", "metadata.cockroach.server",
                  "metadata.yugabyte.com", "metadata.yugabyte.cloud",
                  "metadata.yugabyte.server", "metadata.tidb.com", "metadata.tidb.cloud",
                  "metadata.tidb.server", "metadata.singlestore.com",
                  "metadata.singlestore.cloud", "metadata.singlestore.server",
                  "metadata.snowflake.com", "metadata.snowflake.cloud",
                  "metadata.snowflake.server", "metadata.databricks.com",
                  "metadata.databricks.cloud", "metadata.databricks.server",
                  "metadata.confluent.com", "metadata.confluent.cloud",
                  "metadata.confluent.server", "metadata.aiven.com", "metadata.aiven.cloud",
                  "metadata.aiven.server", "metadata.instaclustr.com",
                  "metadata.instaclustr.cloud", "metadata.instaclustr.server",
                  "metadata.atlas.com", "metadata.atlas.cloud", "metadata.atlas.server",
                  "metadata.cosmos.com", "metadata.cosmos.cloud", "metadata.cosmos.server",
                  "metadata.dynamodb.com", "metadata.dynamodb.cloud",
                  "metadata.dynamodb.server", "metadata.firestore.com",
                  "metadata.firestore.cloud", "metadata.firestore.server",
                  "metadata.spanner.com", "metadata.spanner.cloud", "metadata.spanner.server",
                  "metadata.bigtable.com", "metadata.bigtable.cloud",
                  "metadata.bigtable.server", "metadata.aurora.com", "metadata.aurora.cloud",
                  "metadata.aurora.server", "metadata.rds.com", "metadata.rds.cloud",
                  "metadata.rds.server", "metadata.elasticache.com",
                  "metadata.elasticache.cloud", "metadata.elasticache.server",
                  "metadata.memorystore.com", "metadata.memorystore.cloud",
                  "metadata.memorystore.server", "metadata.valkey.com",
                  "metadata.valkey.cloud", "metadata.valkey.server", "metadata.dragonfly.com",
                  "metadata.dragonfly.cloud", "metadata.dragonfly.server",
                  "metadata.keydb.com", "metadata.keydb.cloud", "metadata.keydb.server",
                  "metadata.garnet.com", "metadata.garnet.cloud", "metadata.garnet.server",
                  "metadata.memcached.com", "metadata.memcached.cloud",
                  "metadata.memcached.server", "metadata.hazelcast.com",
                  "metadata.hazelcast.cloud", "metadata.hazelcast.server",
                  "metadata.ignite.com", "metadata.ignite.cloud", "metadata.ignite.server",
                  "metadata.gridgain.com", "metadata.gridgain.cloud",
                  "metadata.gridgain.server", "metadata.coherence.com",
                  "metadata.coherence.cloud", "metadata.coherence.server",
                  "metadata.infinispan.com", "metadata.infinispan.cloud",
                  "metadata.infinispan.server",
                  )
# Audit37 platform L2: registrable-label TLD-variant
# matching. Enumerating suffixes/hosts per TLD
# (.io/.dev/.xyz/... twins) left the next TLD open:
# fake-TLD final labels (x.sharp, x.intel), DDNS/
# tunnel/VPN registrable labels under any TLD
# (x.no-ip.io, x.ngrok.xyz, embedded-IP
# 127.0.0.1.ddns.io), metadata.<cloud>.<any-tail>
# and metadata-prefix registrable labels
# (token.io, iam.dev) are blocked by label, not by
# enumerated host. Legit shapes keep working:
# example.com, intel.com (final label com),
# hostinger.com / x.hostinger.com (no metadata
# pair), public hosting x.vercel.app (cloud label
# alone is not blocked), siemens.example.com
# (DDNS label as subdomain, not registrable).
_AUDIT37_FINAL_LABELS = frozenset((
    "switchbot", "meross", "tapo", "kasa", "wyze", "blink", "ring",
    "nest", "arlo", "eufy", "reolink", "dahua", "hikvision",
    "uniview", "axis", "hanwha", "bosch", "panasonic", "sony",
    "samsung", "lg", "sharp", "sanyo", "jvc", "kenwood", "clarion",
    "alpine", "gskill", "teamgroup", "pny", "lexar", "adata",
    "corsair", "kingston", "crucial", "wd", "seagate", "toshiba",
    "hitachi", "sandisk", "micron", "skhynix", "kioxia", "phison",
    "siliconmotion", "marvell", "broadcom", "qualcomm", "mediatek",
    "realtek", "atheros", "ralink", "intel", "amd", "nvidia", "arm",
    "riscv", "sifive", "ambarella", "novatek", "hisilicon",
    "rockchip", "allwinner", "amlogic", "unisoc", "spreadtrum",
    "exynos", "kirin", "tensor", "snapdragon", "dimensity", "helio",
    # Audit38 L2 next fake-TLD final labels.
    "dji", "autel", "skydio", "parrot", "ehang", "joby", "archer",
    "lilium", "volocopter", "eviation", "pipistrel", "diamond", "cirrus",
    "cessna", "piper", "beechcraft", "mooney", "robinson", "bell",
    "sikorsky", "leonardo", "airbus", "boeing", "lockheed", "northrop",
    "raytheon", "bae", "thales", "safran", "rollsroyce", "collins",
    "parker", "eaton", "legrand", "vertiv", "apc", "cyberpower",
    "tripplite", "belkin", "linksys", "netgear", "dlink", "asus", "acer",
    "biostar", "foxconn", "pegatron", "quanta", "compal", "wistron",
    "inventec", "flex", "jabil", "sanmina", "celestica", "benchmark",
    "plexus", "kimball", "scanfil", "kitron", "prevas", "semcon", "afry",
    "sweco", "wsp", "aecom", "jacobs", "fluor", "bechtel", "kbr", "wood",
    "worley", "technip", "saipem", "subsea7", "bakerhughes", "halliburton",
    "schlumberger", "weatherford", "nov", "aker", "equinor", "shell",
    "exxon", "chevron", "total", "eni", "repsol", "conoco", "eog",
    "pioneer", "devon", "diamondback", "coterra", "ovintiv", "suncor",
    "cenovus", "imperial", "husky", "baytex", "whitecap", "vermilion",
    "tourmaline", "arc", "peyto", "birchcliff", "nuvista", "paramount",
    "advantage", "kelt", "spartan", "surge", "tamarack", "headwater",
    "gear", "yangarra", "inplay", "petrus", "pinecliff", "journey",
    "pieridae", "tidewater", "keyera", "pembina", "altagas", "gibson",
    "enbridge", "tcenergy", "kindermorgan", "williams", "oneok", "targa",
    "mplx", "energytransfer", "enterprise", "magellan", "plains",
    "buckeye", "nustar", "holly", "marathon", "valero", "pbf", "cvr",
    "delek", "ugi", "suburban", "amerigas", "ferrellgas", "spire", "atmos",
    "onegas", "southwestgas", "avista", "blackhills", "northwestern",
    "ottertail", "mdu", "allete", "alliant", "ameren", "cms", "dte",
    "duke", "edison", "eversource", "exelon", "firstenergy", "idacorp",
    "nextera", "nisource", "nrg", "oge", "pge", "pinnaclewest", "pnm",
    "portlandgeneral", "sempra", "southern", "unitil", "wect", "xcel",
    "aes", "algonquin", "atco", "brookfield", "capitalpower", "emera",
    "fortis", "hydroone", "innergex", "northland", "transalta", "boralex",
    "pattern", "clearway",
))
_AUDIT37_DDNS_LABELS = frozenset((
    "no-ip", "ddns", "dyndns", "feste-ip", "spdns", "goip",
    "selfhost", "twodns", "myfritz", "duckdns", "localtunnel",
    "pagekite", "inlets", "frp", "nps", "devtunnels", "lhr",
    "netmaker", "nebula", "defined", "firezone", "wireguard",
    "openvpn", "pritunl", "outline", "shadowsocks", "v2ray",
    "ngrok", "trycloudflare", "cfargotunnel", "ts", "zerotier",
    "netbird", "twingate", "cloudflareaccess", "banyan",
    "perimeter81", "catonetworks", "aryaka", "cradlepoint",
    "peplink", "teltonika", "digi", "lantronix", "moxa",
    "advantech", "siemens", "rockwell", "schneider", "abb", "noip",
    "dynu", "changeip", "pinggy", "zrok", "serveo", "telebit",
    "tunnelmole",
    # Audit38 L2 next DDNS/tunnel labels.
    "afraid", "freedns", "dynu", "changeip", "dnsdynamic", "entrydns",
    "sitelutions", "zoneedit", "easydns", "dnsexit", "pinggy", "zrok",
    "bore", "localhostrun", "serveo", "tunnelmole", "localxpose",
    "openziti", "ziti", "xray", "trojan", "hysteria", "tuic", "naiveproxy",
    "brook", "gost", "wireguard", "openvpn", "pritunl", "outline",
    "shadowsocks", "v2ray", "netmaker", "nebula", "defined", "firezone",
    "twingate", "perimeter81", "catonetworks", "aryaka", "cradlepoint",
    "peplink", "teltonika", "digi", "lantronix", "moxa", "advantech",
    "siemens", "rockwell", "schneider", "abb",
))
_AUDIT37_METADATA_CLOUDS = frozenset((
    "hostinger", "bluehost", "godaddy", "namecheap", "dreamhost",
    "siteground", "a2hosting", "inmotion", "greengeeks",
    "hostgator", "liquidweb", "wpengine", "kinsta", "pantheon",
    "platformsh", "acquia", "heroku", "render", "railway", "flyio",
    "deno", "netlify", "vercel", "surge", "firebase", "supabase",
    "planetscale", "neon", "turso", "upstash", "cockroach",
    "yugabyte", "tidb", "singlestore", "snowflake", "databricks",
    "confluent", "aiven", "instaclustr", "atlas", "cosmos",
    "dynamodb", "firestore", "spanner", "bigtable", "aurora", "rds",
    "elasticache", "memorystore", "valkey", "dragonfly", "keydb",
    "garnet", "memcached", "hazelcast", "ignite", "gridgain",
    "coherence", "infinispan",
    # Audit38 L2 metadata.<cloud> labels.
    "google", "azure", "aws", "ec2", "oci", "gcp", "openstack", "alibaba",
    "tencent", "baidu", "huawei", "digitalocean", "linode", "vultr",
    "hetzner", "ovh", "scaleway", "upcloud", "exoscale", "kamatera",
    "contabo", "netcup", "ionos", "cloudscale", "civo", "latitude",
    "cloudstack", "vsphere", "proxmox", "xen", "kvm", "hyperv", "vmware",
    "nutanix", "oracle", "ibm", "akamai",
))
_AUDIT37_METADATA_PREFIXES = frozenset((
    "metadata-server", "metadata-api", "instance-identity",
    "identity-credentials", "credentials", "token", "oauth-token",
    "access-token", "iam", "security-credentials", "meta-data",
    "userdata", "user-data", "cloud-init", "configdrive",
    "latest-metadata", "instance-token",
    # Audit38 L2 metadata-prefix labels.
    "imds", "ec2-metadata", "gce-metadata", "azure-metadata",
    "oci-metadata", "alibaba-metadata", "tencent-metadata",
    "baidu-metadata", "huawei-metadata", "openstack-metadata",
    "cloudstack-metadata", "vsphere-metadata", "proxmox-metadata",
    "xen-metadata", "kvm-metadata", "hyperv-metadata", "vmware-metadata",
    "nutanix-metadata", "digitalocean-metadata", "linode-metadata",
    "vultr-metadata", "hetzner-metadata", "ovh-metadata",
    "scaleway-metadata", "upcloud-metadata", "exoscale-metadata",
    "kamatera-metadata", "contabo-metadata", "netcup-metadata",
    "ionos-metadata", "cloudscale-metadata", "civo-metadata",
    "latitude-metadata", "metadata", "metadata-server",
    "instance-identity", "security-credentials", "meta-data", "userdata",
    "cloud-init", "configdrive", "instance-data", "compute-metadata",
    "instance-metadata", "cloud-metadata", "metadata-service",
))
_AUDIT37_SECOND_LEVEL = frozenset((
    "co", "com", "org", "net", "ac", "gov", "edu"))


def _audit37_host_blocked(host: str) -> bool:
    labels = host.split(".")
    if labels[-1] in _AUDIT37_FINAL_LABELS:
        return True
    if len(labels) == 1:
        # Audit38 L2: bare metadata names too
        # (instance-data / metadata / imds).
        return labels[0] in _AUDIT37_DDNS_LABELS \
            or labels[0] in _AUDIT37_METADATA_PREFIXES
    # Registrable label: normally second-level; with
    # a two-letter TLD under co/com/org/... it is
    # third-level (x.no-ip.co.uk).
    idx = -2
    if len(labels) >= 3 and len(labels[-1]) == 2 \
            and labels[-2] in _AUDIT37_SECOND_LEVEL:
        idx = -3
    registrable = labels[idx]
    if registrable in _AUDIT37_DDNS_LABELS \
            or registrable in _AUDIT37_METADATA_PREFIXES \
            or registrable.endswith("-metadata"):
        # Audit38 L2: <cloud>-metadata registrable
        # labels (ec2-metadata.io class) by shape,
        # beside the enumerated prefixes above.
        return True
    for i in range(len(labels) - 2):
        if labels[i] == "metadata" and labels[i + 1] \
                in _AUDIT37_METADATA_CLOUDS:
            return True
    return False


# Audit27 platform L2: binary/octal/scientific/plus numeric
# label spellings beside hex/decimal (x.0b111, x.0o177,
# x.1e3, x.+123, x.0x, x.00x7f) -- resolvers may
# reinterpret them as IP spellings, never a DNS TLD.
_NUMERIC_LABEL_RE = re.compile(
    r"^(?:0x[0-9a-f]*|0b[01]*|0o[0-7]*|00x[0-9a-f]+"
    r"|\+[0-9]+|[0-9]+(?:e[+-]?[0-9]*)?)\Z", re.IGNORECASE)
# Audit4 L1: IDNA maps these ideographic/fullwidth dots to ".", so a
# host like "foo.localhost\u3002" used to slip past the trailing-dot
# and blocked-suffix checks. Reject them outright in a host.
_UNICODE_DOTS = "\u3002\uff0e\uff61"
# Audit4 L7: bidi controls / zero-width chars in a name (or URL path)
# let one admin spoof another in the endpoint list. Never stored.
_SPOOF_CHARS = frozenset(
    chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A),
                     0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
                     0x2060, 0xFEFF))
# Documentation prefixes ipaddress may call global (Audit4 L1 note:
# 3fff::1 RFC 9637). Unroutable; refuse as webhook targets anyway.
_DOC_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    "2001:db8::/32", "3fff::/20"))
# Audit8 M4: special-purpose ranges ipaddress calls global but
# which are never public unicast webhook targets: deprecated
# site-local fec0::/10 (still routed as internal by some stacks),
# ORCHIDv2 2001:20::/28 + deprecated ORCHID 2001:10::/28
# (non-routable identifiers), deprecated 6to4 relay anycast
# 192.88.99.0/24, SRv6 SIDs 5f00::/16, discard-only 100::/64,
# benchmarking 198.18.0.0/15 + 2001:2::/48. Globally-reachable
# anycast (AS112/AMT/direct-delegation) stays allowed.
_SPECIAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "fec0::/10", "2001:20::/28", "2001:10::/28",
    "192.88.99.0/24", "5f00::/16", "100::/64",
    "198.18.0.0/15", "2001:2::/48"))



def _hidden_field_set(value) -> set:
    """Audit7 M3: hidden_fields as a plain string satisfies
    Sequence[str] but set("secret_col") is a set of characters, so
    the named field was delivered. str/bytes (and non-str items)
    fail closed to {"*"} -- id only, never the hidden value."""
    if value is None:
        return set()
    if isinstance(value, (str, bytes, dict)):
        return {"*"}
    # Fuzz round 16 (Task 424): bounded, encodable field names
    # only -- an unbounded/surrogate hidden set is poisoned input,
    # fail closed to {"*"} instead of honouring it.
    try:
        items = set()
        for item in value:
            if len(items) > 256 or not isinstance(item, str) \
                    or not item or len(item) > 128:
                return {"*"}
            item.encode("utf-8")
            items.add(item)
    except Exception:
        # Fuzz round 34: evil iterable/item __iter__/__len__
        # raised RuntimeError raw; still fail closed.
        return {"*"}
    return items

def _parse_retry_after(raw, now: float) -> Optional[float]:
    """Retry-After seconds, clamped to [0, 3600], or None.

    Audit14 L2: RFC 9110 allows delay-seconds OR an HTTP-date;
    only the numeric form was parsed, so a receiver asking
    "retry after Wed, 01 Jan 2031 ..." was retried on plain
    backoff (~33s). Both forms now clamp identically; a past
    date yields 0, so the caller's backoff floor still applies
    (retry soon, never instantly/never negative)."""
    if raw is None or isinstance(raw, bool):
        return None
    if type(raw) is int:
        # Fuzz round 19: float(10**400) raised OverflowError raw;
        # clamp by comparison, no conversion of absurd ints.
        return 3600.0 if raw > 3600 else 0.0 if raw < 0 \
            else float(raw)
    if type(raw) is float:
        return min(3600.0, max(0.0, raw)) \
            if math.isfinite(raw) else None
    # Fuzz round 34: evil int/float/str subclasses raised raw
    # from comparisons/__len__; only plain shapes parse.
    if type(raw) is not str or len(raw) > 200:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        value = float(text)
    except ValueError:
        value = None
    if value is not None:
        return min(3600.0, max(0.0, value)) \
            if math.isfinite(value) else None
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:  # HTTP-date is GMT; naive means UTC
        when = when.replace(tzinfo=timezone.utc)
    if not _finite_number(now):
        return None  # fuzz round 19 + Audit17 L5: absurd clock
    try:
        delta = when.timestamp() - now
    except (OverflowError, OSError, ValueError):
        return None
    if not math.isfinite(delta):
        return None
    return min(3600.0, max(0.0, delta))


class WebhookError(Exception):
    """Refused/invalid webhook operation. ``code`` maps to HTTP."""

    def __init__(self, message: str, code: str = "webhook_validation"):
        super().__init__(message)
        self.code = code


class WebhookNotFound(WebhookError):
    def __init__(self, message: str = "Webhook nahi mila."):
        super().__init__(message, code="webhook_not_found")


class WebhookTransportError(Exception):
    """One delivery attempt failed at the network layer.

    ``kind`` is a coarse class only (dns/connect/tls/timeout/network)
    — raw exception text can embed URLs, so it is never stored."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


# -- URL + address validation ----------------------------------------------

@dataclass(frozen=True)
class ParsedUrl:
    url: str            # as configured (stored; may carry a query token)
    host: str           # ASCII/punycode hostname or IP literal
    port: int           # always 443
    path_query: str
    is_ip_literal: bool

    @property
    def host_header(self) -> str:
        return f"[{self.host}]" if ":" in self.host else self.host

    @property
    def display(self) -> str:
        """URL with any query string masked (lists/audit/logs)."""
        base = f"https://{self.host_header}"
        path = self.path_query.split("?", 1)[0]
        masked = "?…" if "?" in self.path_query else ""
        return base + path + masked


def _embedded_ipv4(ip) -> Optional[ipaddress.IPv4Address]:
    """IPv4 embedded in a transition IPv6 address, if any."""
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip.sixtofour is not None:
        return ip.sixtofour
    # Teredo is NOT unwrapped here: is_public_ip refuses the whole
    # 2001::/32 prefix (Audit10 M4 -- only the client half was
    # judged, never the server half).
    packed = ip.packed
    # NAT64 well-known 64:ff9b::/96 only: there the IPv4 really is
    # the last 32 bits. The local-use 64:ff9b:1::/48 prefix is NOT
    # unwrapped here (Audit5 M6): RFC 6052 /48 embedding puts the
    # IPv4 at bits 48-63 and 72-87 (with the u octet at bits
    # 64-71), so reading the last 32 bits judged e.g.
    # 64:ff9b:1:a9fe:a9:fe00:5db8:d822 -- which embeds
    # 169.254.169.254 -- by its public-looking suffix. is_public_ip
    # refuses the whole local-use prefix instead.
    nat64_well_known = bytes([0x00, 0x64, 0xFF, 0x9B]) + bytes(8)
    if packed[:12] == nat64_well_known:
        return ipaddress.IPv4Address(packed[12:])
    return None


# NAT64 local-use prefix 64:ff9b:1::/48 (RFC 6052): refused whole
# by is_public_ip (Audit5 M6, see _embedded_ipv4).
_NAT64_LOCAL_USE_PREFIX = bytes([0x00, 0x64, 0xFF, 0x9B, 0x00, 0x01])


def is_public_ip(value: str) -> bool:
    """True only for a public unicast address (fail closed)."""
    # Fuzz round 17: str() of an absurd value (huge int digit-limit
    # crash, int-as-IP nonsense) -- only bounded text is an address.
    if not isinstance(value, str) or len(value) > 64:
        return False
    # Audit18 platform L6: a zone id ("%eth0") on a DNS answer
    # was judged public and would be pinned/connected via that
    # interface. URL-literal zones were already refused; refuse
    # "%" here so every caller (literal + resolver) fails closed.
    if "%" in value:
        return False
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and (
            ip.teredo is not None
            or ip.packed[8:12] == b"\x00\x00\x5e\xfe"):
        # Audit10 platform M4: Teredo (2001::/32, server+client
        # embedded) and ISATAP (::5efe:a.b.c.d interface id) are
        # tunnel forms, never a legitimate public webhook target.
        # Refuse whole, mirroring NAT64 local-use below, rather
        # than judge one embedded half and miss the other.
        return False
    if isinstance(ip, ipaddress.IPv6Address) \
            and ip.packed[:6] == _NAT64_LOCAL_USE_PREFIX:
        # Audit5 M6: local-use NAT64 is a translator prefix for
        # local networks, never a public target. Refuse it whole
        # rather than decode the /48 embedding -- simpler, and no
        # suffix trick can make a private embedding look public.
        return False
    embedded = _embedded_ipv4(ip)
    if embedded is not None:
        ip = embedded
    if any(ip.version == net.version and ip in net
           for net in _DOC_NETWORKS + _SPECIAL_NETWORKS):
        return False
    return bool(ip.is_global and not ip.is_multicast
                and not ip.is_reserved and not ip.is_loopback
                and not ip.is_private and not ip.is_link_local
                and not ip.is_unspecified)



# Audit29 platform L2: non-canonical embedded-IP wildcard
# spellings (0177.0.0.1, 2130706433, 0x7f000001, 127.1,
# hyphen forms, xip.io beside nip.io/sslip.io) bypassed
# the canonical dotted-quad check. Parse the trailing
# numeric run with inet_aton semantics (decimal/octal/
# hex parts, 1-4 parts) and judge the address it names;
# a public embedded address stays legal.
_EMBEDDED_NUMERIC_RE = re.compile(r"0x[0-9a-f]+|[0-9]+\Z")


def _embedded_wildcard_ip(host: str):
    """IPv4 embedded in a wildcard-DNS host, or None.

    Returns the address, "invalid" for a numeric embedded
    shape out of range, or None when no numeric embedded
    shape is present."""
    for suffix in (".nip.io", ".sslip.io", ".xip.io"):
        if not host.endswith(suffix):
            continue
        # Audit30 platform L2: suffix-label spellings
        # (127.0.0.1.app.sslip.io, 127-0-0-1-app.sslip.io,
        # int/octal/hex before a word label) embed the
        # same address. Tokenise on "."/"-", take the
        # last numeric run that ends the name, has 2+
        # parts, or is a single int/hex form; a lone
        # short number before a word (2026-report) is
        # an ordinary name, and a public embedding
        # stays legal.
        tokens = re.split(r"[.-]", host[:-len(suffix)])
        runs = []
        current = []
        for token in tokens:
            if _EMBEDDED_NUMERIC_RE.match(token):
                current.append(token)
            elif current:
                runs.append(current)
                current = []
        if current:
            runs.append(current)
        run = []
        for candidate in reversed(runs):
            if candidate is runs[-1] and tokens and \
                    _EMBEDDED_NUMERIC_RE.match(tokens[-1]) \
                    or len(candidate) >= 2 \
                    or candidate[0].startswith("0x") \
                    or len(candidate[0]) >= 7:
                run = candidate
                break
        if not run:
            # Audit32 L2: a bare wildcard-DNS name with
            # no numeric token at all (x.sslip.io,
            # fe80-a9fe-a9fe.sslip.io) is a DDNS-style
            # name, not an embedded address; refuse.
            # A lone short number before a word
            # (2026-report.sslip.io) stays legal.
            return "invalid" if not runs else None
        run = run[-4:]
        values = []
        for part in run:
            if part.startswith("0x"):
                values.append(int(part, 16))
            elif len(part) > 1 and part.startswith("0") \
                    and all(c in "01234567" for c in part):
                values.append(int(part, 8))
            else:
                values.append(int(part, 10))
        limits = {1: (0xFFFFFFFF,), 2: (255, 0xFFFFFF),
                  3: (255, 255, 0xFFFF),
                  4: (255, 255, 255, 255)}[len(values)]
        if any(v > limit for v, limit in zip(values, limits)):
            return "invalid"
        if len(values) == 1:
            packed = values[0]
        elif len(values) == 2:
            packed = (values[0] << 24) | values[1]
        elif len(values) == 3:
            packed = (values[0] << 24) | (values[1] << 16) \
                | values[2]
        else:
            packed = (values[0] << 24) | (values[1] << 16) \
                | (values[2] << 8) | values[3]
        return ipaddress.IPv4Address(packed)
    return None


def validate_webhook_url(url) -> ParsedUrl:
    """Validate an admin-supplied webhook URL or raise WebhookError.

    This checks shape only; hostname resolution is checked again at
    every delivery (DNS can change after configuration)."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise WebhookError("Webhook URL sahi nahi hai.",
                           code="webhook_invalid_url")
    if url != url.strip() or any(ord(c) < 0x21 or ord(c) == 0x7F
                                 or c in _SPOOF_CHARS for c in url) \
            or "\\" in url:
        raise WebhookError("Webhook URL sahi nahi hai.",
                           code="webhook_invalid_url")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise WebhookError("Webhook URL sahi nahi hai.",
                           code="webhook_invalid_url") from None
    if parts.scheme != "https" or not parts.netloc or parts.fragment:
        raise WebhookError(
            "Webhook URL https:// se shuru hona chahiye.",
            code="webhook_invalid_url")
    # Audit15 platform L6: empty userinfo (https://@host/x) has
    # username == "" (falsy) and slipped the no-userinfo rule;
    # any "@" in the authority is userinfo, empty or not.
    if "@" in parts.netloc or parts.username or parts.password:
        raise WebhookError(
            "Webhook URL me username/password nahi chalega.",
            code="webhook_invalid_url")
    if port is not None and port != 443:
        raise WebhookError(
            "Webhook sirf port 443 par jayega.",
            code="webhook_invalid_url")
    # Audit4 L2: the masked display URL ("...?…") PATCHed back would
    # silently destroy the stored query token. Refuse the sentinel.
    if parts.query == "…":
        raise WebhookError(
            "Ye masked URL hai (query chhupa hai) — asli poora URL "
            "likho, ya URL khaali chhodo taaki purana bana rahe.",
            code="webhook_invalid_url")
    # Audit5 L2: a non-ASCII path/query used to be accepted here
    # then fail every delivery inside http.client (which encodes
    # the request line as ASCII). Reject at validate time; the
    # admin must percent-encode. Hostnames may still be IDNA.
    if not parts.path.isascii() or not parts.query.isascii():
        raise WebhookError(
            "Webhook URL ke path/query me sirf ASCII chalega — "
            "baaki hissa percent-encode karo (jaise %E0%A4%B9).",
            code="webhook_invalid_url")
    # Audit35 platform L2 URL shapes: percent-encoded
    # controls in path/query (%01, %0b, %0d%0a header-
    # injection form) and percent-encoded dot segments
    # (%2e%2e) refuse at validate time, like the raw
    # control/backslash shapes above; ordinary
    # percent-encoding (%20, %E0%A4%B9) stays legal.
    if re.search(r"%(?:0[0-9a-fA-F]|1[0-9a-fA-F]|7[fF])",
                 parts.path + "?" + parts.query):
        raise WebhookError(
            "Webhook URL sahi nahi hai.",
            code="webhook_invalid_url")
    if any(re.fullmatch(r"(?:\.|%2[eE]){1,2}", seg)
           and "%" in seg
           for seg in parts.path.split("/")):
        raise WebhookError(
            "Webhook URL sahi nahi hai.",
            code="webhook_invalid_url")
    host_raw = parts.hostname or ""
    if not host_raw or host_raw.endswith(".") or "_" in host_raw \
            or "%" in host_raw \
            or any(c in host_raw for c in _UNICODE_DOTS):
        raise WebhookError("Webhook host sahi nahi hai.",
                           code="webhook_invalid_url")
    # IP literal? urlsplit strips brackets for IPv6.
    try:
        ip = ipaddress.ip_address(host_raw)
    except ValueError:
        ip = None
    # Audit15 platform L6: a bracketed host that is not an IP
    # literal is an IPvFuture literal ([v1.fe80::]) -- urlsplit
    # hands it back as a "hostname" that can never resolve and
    # gets bracketed again in display/Host. Refuse at validate
    # time; likewise any colon-bearing unbracketed host.
    if ip is None and (":" in host_raw
                       or parts.netloc.startswith("[")):
        raise WebhookError("Webhook host sahi nahi hai.",
                           code="webhook_invalid_url")
    if ip is not None:
        if not is_public_ip(host_raw):
            raise WebhookError(
                "Webhook kisi private/local address par nahi jayega.",
                code="webhook_blocked_address")
        host = ip.compressed
        is_ip = True
    else:
        # Audit20 platform M2: judge two spellings before
        # case-folding erases them -- urlsplit's hostname
        # already case-folds capital sigma to sigma (the
        # uppercase spelling unambiguously means sigma, so
        # it stays legit; a literal final sigma still
        # refuses below), and it case-folds the Kelvin sign
        # to plain ASCII "k", a different domain the
        # collapse check below cannot see -- so the Kelvin
        # sign is judged on the raw authority, not hostname.
        if "\u212a" in parts.netloc:
            raise WebhookError(
                "Webhook host ke is akshar ka punycode "
                "(xn--) roop likho; ye spelling dusre "
                "domain par ja sakti hai.",
                code="webhook_invalid_url")
        # Audit27 platform M2: NFKC-variant letters inside
        # an IDN label (fullwidth/circled/math/ligature/
        # modifier spellings of a plain letter, micro
        # sign, Ohm/Angstrom signs, degree-C/F) collapse
        # onto the plain domain when the label also
        # carries a real IDN character, so the encoded
        # form is xn-- and the check below passed. Judge
        # the mapping on the RAW authority (hostname
        # already case-folds Ohm to omega and Angstrom
        # to a-ring): a non-ASCII character whose NFKC
        # form differs from itself refuses typed (write
        # the xn-- form; Ohm/Angstrom are canonical
        # singletons, so canonical equivalence alone
        # would pass them). Legit IDN
        # letters are NFKC-stable, decomposed sequences
        # pass per-character, ASCII/xn-- unaffected.
        _raw_host27 = parts.netloc.split(":")[0]
        if any(ord(ch) > 0x7f
               and unicodedata.normalize("NFKC", ch) != ch
               for ch in _raw_host27):
            raise WebhookError(
                "Webhook host ke is akshar ka punycode "
                "(xn--) roop likho; ye spelling dusre "
                "domain par ja sakti hai.",
                code="webhook_invalid_url")
        # Audit28 platform M2: IDNA mapping divergence, next
        # class. Cherokee labels encode to a DIFFERENT domain
        # under IDNA2003 nameprep (here) than under UTS46 (JS
        # SDK); Adlam/Old Hungarian labels are accepted here
        # and refused there; format/tag characters (Cf/Zl/Zp,
        # variation selectors, tag plane) are accepted here
        # in an IDN label and refused there; a leading
        # combining mark and RTL+ASCII-digit labels diverge
        # the same way, as do non-ASCII digit labels (final
        # label especially). Refuse the divergent classes
        # typed on every surface -- write the xn-- form.
        # Legit IDN letters, ASCII digits inside an IDN
        # label, ASCII and xn-- hosts keep working.
        if ":" not in _raw_host27:
            for _label28 in re.split(
                    r"[.\u3002\uff0e\uff61]", _raw_host27):
                if not _label28:
                    continue
                _rtl28 = any(
                    0x590 <= ord(ch) <= 0x8FF
                    or 0xFB1D <= ord(ch) <= 0xFEFF
                    for ch in _label28)
                # Audit34 platform L6: next IDNA sweep
                # -- Arabic Supplement/Samaritan/
                # Mandaic RTL letters (U+0757/U+0767/
                # U+0777/U+0807/U+0847 class) beside
                # an LTR letter, and newest-script
                # tail codepoints (Sunuwar U+11C37/
                # U+11C47, Todhri U+105F7, Garay
                # U+10D97-U+10DE7, Tulu-Tigalari
                # U+119E7/U+119F7, Tai Yo U+1E6F7
                # class), were accepted here and
                # refused by the JS SDK (UTS46). The
                # tails are unassigned (Cn) in this
                # Python's Unicode table and the RTL
                # letters fail the IDNA bidi rule
                # beside any LTR letter, not only
                # ASCII: refuse both classes typed;
                # the xn-- form and pure-RTL labels
                # stay legal.
                _bidi_rtl34 = any(
                    unicodedata.bidirectional(ch)
                    in ("R", "AL") for ch in _label28)
                _bidi_ltr34 = any(
                    unicodedata.bidirectional(ch) == "L"
                    for ch in _label28)
                if unicodedata.category(_label28[0]) in (
                        "Mn", "Mc", "Me") or any(
                        0x13A0 <= ord(ch) <= 0x13FF
                        or 0xAB70 <= ord(ch) <= 0xABBF
                        or 0x1E900 <= ord(ch) <= 0x1E95F
                        or 0x10C80 <= ord(ch) <= 0x10CFF
                        # Audit29 platform L3: ancient-RTL /
                        # Cyrillic-Ext-C / Mende scripts JS
                        # (UTS46) refuses typed; refuse here
                        # too, write the xn-- form.
                        or 0x1C80 <= ord(ch) <= 0x1C8F
                        or 0x10800 <= ord(ch) <= 0x1093F
                        or 0x10980 <= ord(ch) <= 0x10AFF
                        or 0x10B00 <= ord(ch) <= 0x10BAF
                        or 0x10C00 <= ord(ch) <= 0x10C4F
                        or 0x10E80 <= ord(ch) <= 0x10EBF
                        or 0x10F00 <= ord(ch) <= 0x10F6F
                        or 0x10FB0 <= ord(ch) <= 0x10FFF
                        or 0x1E800 <= ord(ch) <= 0x1E8DF
                        # Audit31 L6: Hanifi Rohingya.
                        or 0x10D00 <= ord(ch) <= 0x10D8F
                        # Audit32 L6: Devanagari Ext-B /
                        # Gurung Khema / Sidetic / Beria
                        # Erfe / Khitan Small (JS refuses
                        # or case-folds to a different
                        # domain; refuse typed, xn-- works).
                        or 0x11B60 <= ord(ch) <= 0x11B8F
                        or 0x16100 <= ord(ch) <= 0x1613F
                        or 0x10940 <= ord(ch) <= 0x1097F
                        or 0x16EA0 <= ord(ch) <= 0x16EDF
                        or 0x18B00 <= ord(ch) <= 0x18DFF
                        # Audit33 L6: Arabic U+0620, NKo tail,
                        # newest-script tails (JS refuses).
                        or 0x620 <= ord(ch) <= 0x620
                        or 0x7CA <= ord(ch) <= 0x7EA
                        or 0x11B90 <= ord(ch) <= 0x11BBF
                        or 0x11BE2 <= ord(ch) <= 0x11BFF
                        or 0x16140 <= ord(ch) <= 0x1627F
                        or 0x16D70 <= ord(ch) <= 0x16E3F
                        or 0x16EE0 <= ord(ch) <= 0x16EFF
                        or 0x11DDC <= ord(ch) <= 0x11EDF
                        or 0x1E700 <= ord(ch) <= 0x1E7DF
                        or 0x1E5F1 <= ord(ch) <= 0x1E5FE
                        or 0x1E600 <= ord(ch) <= 0x1E6BF
                        or 0x11F11 <= ord(ch) <= 0x11F11
                        or 0x1E4FA <= ord(ch) <= 0x1E5CF
                        # Audit32 L6: Devanagari Ext-B /
                        # Gurung Khema / Sidetic / Beria
                        # Erfe / Khitan Small (JS refuses
                        # or case-folds to a different
                        # domain; refuse typed, xn-- works).
                        or 0x11B60 <= ord(ch) <= 0x11B8F
                        or 0x16100 <= ord(ch) <= 0x1613F
                        or 0x10940 <= ord(ch) <= 0x1097F
                        or 0x16EA0 <= ord(ch) <= 0x16EDF
                        or 0x18B00 <= ord(ch) <= 0x18DFF
                        # Audit33 L6: Arabic U+0620, NKo tail,
                        # newest-script tails (JS refuses).
                        or 0x620 <= ord(ch) <= 0x620
                        or 0x7CA <= ord(ch) <= 0x7EA
                        or 0x11B90 <= ord(ch) <= 0x11BBF
                        or 0x11BE2 <= ord(ch) <= 0x11BFF
                        or 0x16140 <= ord(ch) <= 0x1627F
                        or 0x16D70 <= ord(ch) <= 0x16E3F
                        or 0x16EE0 <= ord(ch) <= 0x16EFF
                        or 0x11DDC <= ord(ch) <= 0x11EDF
                        or 0x1E700 <= ord(ch) <= 0x1E7DF
                        or 0x1E5F1 <= ord(ch) <= 0x1E5FE
                        or 0x1E600 <= ord(ch) <= 0x1E6BF
                        or 0x11F11 <= ord(ch) <= 0x11F11
                        or 0x1E4FA <= ord(ch) <= 0x1E5CF
                        # Audit32 L6: Devanagari Ext-B /
                        # Gurung Khema / Sidetic / Beria
                        # Erfe / Khitan Small (JS refuses
                        # or case-folds to a different
                        # domain; refuse typed, xn-- works).
                        or 0x11B60 <= ord(ch) <= 0x11B8F
                        or 0x16100 <= ord(ch) <= 0x1613F
                        or 0x10940 <= ord(ch) <= 0x1097F
                        or 0x16EA0 <= ord(ch) <= 0x16EDF
                        or 0x18B00 <= ord(ch) <= 0x18DFF
                        # Audit33 L6: Arabic U+0620, NKo tail,
                        # newest-script tails (JS refuses).
                        or 0x620 <= ord(ch) <= 0x620
                        or 0x7CA <= ord(ch) <= 0x7EA
                        or 0x11B90 <= ord(ch) <= 0x11BBF
                        or 0x11BE2 <= ord(ch) <= 0x11BFF
                        or 0x16140 <= ord(ch) <= 0x1627F
                        or 0x16D70 <= ord(ch) <= 0x16E3F
                        or 0x16EE0 <= ord(ch) <= 0x16EFF
                        or 0x11DDC <= ord(ch) <= 0x11EDF
                        or 0x1E700 <= ord(ch) <= 0x1E7DF
                        or 0x1E5F1 <= ord(ch) <= 0x1E5FE
                        or 0x1E600 <= ord(ch) <= 0x1E6BF
                        or 0x11F11 <= ord(ch) <= 0x11F11
                        or 0x1E4FA <= ord(ch) <= 0x1E5CF
                        # Audit32 L6: Devanagari Ext-B /
                        # Gurung Khema / Sidetic / Beria
                        # Erfe / Khitan Small (JS refuses
                        # or case-folds to a different
                        # domain; refuse typed, xn-- works).
                        or 0x11B60 <= ord(ch) <= 0x11B8F
                        or 0x16100 <= ord(ch) <= 0x1613F
                        or 0x10940 <= ord(ch) <= 0x1097F
                        or 0x16EA0 <= ord(ch) <= 0x16EDF
                        or 0x18B00 <= ord(ch) <= 0x18DFF
                        # Audit33 L6: Arabic U+0620, NKo tail,
                        # newest-script tails (JS refuses).
                        or 0x620 <= ord(ch) <= 0x620
                        or 0x7CA <= ord(ch) <= 0x7EA
                        or 0x11B90 <= ord(ch) <= 0x11BBF
                        or 0x11BE2 <= ord(ch) <= 0x11BFF
                        or 0x16140 <= ord(ch) <= 0x1627F
                        or 0x16D70 <= ord(ch) <= 0x16E3F
                        or 0x16EE0 <= ord(ch) <= 0x16EFF
                        or 0x11DDC <= ord(ch) <= 0x11EDF
                        or 0x1E700 <= ord(ch) <= 0x1E7DF
                        or 0x1E5F1 <= ord(ch) <= 0x1E5FE
                        or 0x1E600 <= ord(ch) <= 0x1E6BF
                        or 0x11F11 <= ord(ch) <= 0x11F11
                        or 0x1E4FA <= ord(ch) <= 0x1E5CF
                        # Audit32 L6: Devanagari Ext-B /
                        # Gurung Khema / Sidetic / Beria
                        # Erfe / Khitan Small (JS refuses
                        # or case-folds to a different
                        # domain; refuse typed, xn-- works).
                        or 0x11B60 <= ord(ch) <= 0x11B8F
                        or 0x16100 <= ord(ch) <= 0x1613F
                        or 0x10940 <= ord(ch) <= 0x1097F
                        or 0x16EA0 <= ord(ch) <= 0x16EDF
                        or 0x18B00 <= ord(ch) <= 0x18DFF
                        # Audit33 L6: Arabic U+0620, NKo tail,
                        # newest-script tails (JS refuses).
                        or 0x620 <= ord(ch) <= 0x620
                        or 0x7CA <= ord(ch) <= 0x7EA
                        or 0x11B90 <= ord(ch) <= 0x11BBF
                        or 0x11BE2 <= ord(ch) <= 0x11BFF
                        or 0x16140 <= ord(ch) <= 0x1627F
                        or 0x16D70 <= ord(ch) <= 0x16E3F
                        or 0x16EE0 <= ord(ch) <= 0x16EFF
                        or 0x11DDC <= ord(ch) <= 0x11EDF
                        or 0x1E700 <= ord(ch) <= 0x1E7DF
                        or 0x1E5F1 <= ord(ch) <= 0x1E5FE
                        or 0x1E600 <= ord(ch) <= 0x1E6BF
                        or 0x11F11 <= ord(ch) <= 0x11F11
                        or 0x1E4FA <= ord(ch) <= 0x1E5CF
                        or 0xE0000 <= ord(ch) <= 0xE007F
                        or 0xFE00 <= ord(ch) <= 0xFE0F
                        or 0xE0100 <= ord(ch) <= 0xE01EF
                        or unicodedata.category(ch) in (
                            "Cf", "Zl", "Zp")
                        # Audit34 L6: unassigned tail.
                        or (ord(ch) > 0x7F
                            and unicodedata.category(ch)
                            == "Cn")
                        or (ord(ch) > 0x7F and unicodedata.category(
                            ch) == "Nd")
                        for ch in _label28) or (
                        _rtl28 and any(
                            ch.isascii() and ch.isalnum()
                            for ch in _label28)) or (
                        _bidi_rtl34 and _bidi_ltr34):
                    raise WebhookError(
                        "Webhook host ke is akshar ka punycode "
                        "(xn--) roop likho; ye spelling dusre "
                        "domain par ja sakti hai.",
                        code="webhook_invalid_url")
        labels = host_raw.replace(
            "\u03a3", "\u03c3").lower().split(".")
        # Decimal/octal/hex IP spellings (2130706433, 0177.0.0.1,
        # 0x7f.0.0.1) must be refused, never reinterpreted by a
        # resolver into 127.0.0.1.
        if all(_NUMERIC_LABEL_RE.match(label) for label in labels):
            raise WebhookError(
                "Webhook host sahi nahi hai.",
                code="webhook_invalid_url")
        if len(labels) < 2:
            raise WebhookError(
                "Webhook host poora public naam hona chahiye "
                "(jaise hooks.example.com).",
                code="webhook_invalid_url")
        # Audit25 platform L2: a numeric final label is not a
        # DNS TLD (example.123); resolvers may reinterpret it
        # as an IP spelling. IP literals were handled above.
        # Audit26 platform L3: the hex spelling too
        # (example.0x7f), beside the decimal one.
        if labels[-1].isdigit() \
                or _NUMERIC_LABEL_RE.match(labels[-1]):
            raise WebhookError(
                "Webhook host sahi nahi hai.",
                code="webhook_invalid_url")
        ascii_labels = []
        for label in labels:
            # Audit28 platform L2: LDH label validation --
            # ASCII punctuation in a label (x.a!b, x.a$b,
            # x.a|b, x.+, x.1,000) is not a DNS name;
            # IDN labels keep their non-ASCII letters and
            # punycode to xn-- below.
            if not label or len(label) > 63 or label.startswith("-") \
                    or label.endswith("-") \
                    or any(ord(ch) < 0x80
                           and not (ch.isalnum() or ch == "-")
                           for ch in label):
                raise WebhookError("Webhook host sahi nahi hai.",
                                   code="webhook_invalid_url")
            # Audit20 platform M2: Python's built-in "idna"
            # codec is IDNA2003 transitional -- it rewrote
            # deviation characters (sharp s to "ss", final
            # sigma to sigma; ZWJ/ZWNJ are already refused as
            # spoof chars above) and NFKC-mapped ligature /
            # fullwidth labels onto plain ASCII, so a webhook
            # configured for one domain was signed and POSTed
            # to a different ASCII domain. Fail closed typed
            # instead of guessing the IDNA2008/UTS46
            # non-transitional spelling: deviation characters
            # refuse whole, and a non-ASCII label that does
            # not encode to punycode (xn--) refuses -- the
            # admin writes the xn-- form (or the plain ASCII
            # domain, if that is really the one meant). Legit
            # IDN labels still encode to xn--; delivery-time
            # revalidation refuses a stored pre-fix endpoint
            # the same way, so nothing sends to the wrong host.
            # Audit22 platform L2: nameprep-ignored chars
            # (soft hyphen U+00AD, CGJ U+034F, U+1806,
            # U+200B, U+2060, U+FEFF) are dropped inside a
            # label that still encodes to xn--, silently
            # delivering to the collapsed domain; refuse
            # them with the deviation set. Audit24 M3:
            # U+180B-180D/180F, U+17B4/17B5, U+2066-206F,
            # variation selectors and U+061C join the set
            # (JS SDK parity).
            if any(ch in label
                   for ch in "\u00df\u03c2\u200c\u200d\u00ad\u034f\u1806\u200b\u2060\ufeff" + "\u061c\u17b4\u17b5\u180b\u180c\u180d\u180f" + "".join(chr(c) for c in range(0x2066, 0x2070)) + "".join(chr(c) for c in range(0xFE00, 0xFE10))) \
                or any(0xE0100 <= ord(ch) <= 0xE01EF
                       for ch in label):
                raise WebhookError(
                    "Webhook host ke is akshar ka punycode "
                    "(xn--) roop likho; ye spelling dusre "
                    "domain par ja sakti hai.",
                    code="webhook_invalid_url")
            try:
                ascii_label = label.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                raise WebhookError("Webhook host sahi nahi hai.",
                                   code="webhook_invalid_url") from None
            # Audit35 platform L2: a typed xn-- label
            # that is not valid punycode (xn--2, xn--b,
            # xn--n3h2) can never resolve as typed;
            # refuse it, valid xn-- IDN stays legal.
            if ascii_label.startswith("xn--"):
                try:
                    _decoded35 = ascii_label.encode(
                        "ascii").decode("idna")
                except (UnicodeError, ValueError):
                    # Merge v118 union: Python's IDNA2003
                    # codec refuses deviation labels such
                    # as xn--fa-hia (fass with sharp-s)
                    # on round-trip, but that punycode
                    # spelling is the correct distinct
                    # domain (Audit20 pin) and must stay
                    # legal. Accept only an exact
                    # punycode round-trip to a non-ASCII
                    # label with no control/space/dot
                    # characters; xn--2/xn--b/xn--n3h2
                    # still refuse.
                    _suffix35 = ascii_label[4:]
                    try:
                        _decoded35 = _suffix35.encode(
                            "ascii").decode("punycode")
                    except (UnicodeError, ValueError):
                        raise WebhookError(
                            "Webhook host sahi nahi hai.",
                            code="webhook_invalid_url") from None
                    if _decoded35.encode(
                            "punycode").decode("ascii") \
                            != _suffix35 or any(
                                ord(ch) < 0x21 or ord(ch) == 0x7F
                                or ch == "."
                                for ch in _decoded35):
                        raise WebhookError(
                            "Webhook host sahi nahi hai.",
                            code="webhook_invalid_url")
                if _decoded35.isascii():
                    raise WebhookError(
                        "Webhook host sahi nahi hai.",
                        code="webhook_invalid_url")
            if not label.isascii() \
                    and not ascii_label.startswith("xn--"):
                raise WebhookError(
                    "Webhook host ke is hisse ka punycode "
                    "(xn--) roop likho; ye spelling dusre "
                    "domain par ja sakti hai.",
                    code="webhook_invalid_url")
            ascii_labels.append(ascii_label)
        host = ".".join(ascii_labels)
        # Audit27 platform L2 + Audit29 L2: wildcard-
        # resolver names that embed an IP (canonical,
        # octal/int/hex/short/hyphen spellings, nip.io/
        # sslip.io/xip.io) resolve to that IP; a
        # non-public or out-of-range embedded address
        # refuses at config time, not only at delivery.
        _embedded_ip = _embedded_wildcard_ip(host)
        if _embedded_ip is not None and (
                _embedded_ip == "invalid"
                or not is_public_ip(str(_embedded_ip))):
            raise WebhookError(
                "Webhook kisi private/local naam par "
                "nahi jayega.",
                code="webhook_blocked_address")
        # Audit28 platform L2: loopback/router resolver
        # hosts (traefik.me -> 127.0.0.1, local.gd,
        # routerlogin.net, tplinkwifi.net) refuse at
        # config time, exact host and subdomains.
        if any(host == _resolver_host
               or host.endswith("." + _resolver_host)
               for _resolver_host in (
                   "traefik.me", "local.gd",
                   "routerlogin.net", "tplinkwifi.net")):
            raise WebhookError(
                "Webhook kisi private/local naam par "
                "nahi jayega.",
                code="webhook_blocked_address")
        # Audit4 L1 defence in depth: re-check on the IDNA-encoded
        # host, not only the raw spelling.
        if len(host) > 253 or host == "localhost" \
                or host in _BLOCKED_HOSTS \
                or host.endswith(".") \
                or _audit37_host_blocked(host) \
                or host.endswith(_BLOCKED_SUFFIXES):
            raise WebhookError(
                "Webhook kisi private/local naam par nahi jayega.",
                code="webhook_blocked_address")
        is_ip = False
    path = parts.path or "/"
    if not path.startswith("/"):
        raise WebhookError("Webhook URL sahi nahi hai.",
                           code="webhook_invalid_url")
    path_query = path + (("?" + parts.query) if parts.query else "")
    return ParsedUrl(url=url, host=host, port=443,
                     path_query=path_query, is_ip_literal=is_ip)


def default_resolver(host: str) -> list[str]:
    """Resolve a hostname to IP strings (delivery-time check)."""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        raise WebhookTransportError("dns") from None
    ips: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in ips:
            ips.append(ip)
    if len(ips) > MAX_DNS_ANSWERS:
        # Audit10 platform L1: refuse, never truncate -- a private
        # answer hiding past a cut would make the all-public check
        # in _attempt a lie.
        raise WebhookTransportError("dns")
    return ips


# -- signing -----------------------------------------------------------------

def _derive_secret_bytes(server_secret: str, endpoint_id: str,
                         salt: str) -> bytes:
    # Fuzz round 17: str() of an absurd secret/endpoint/salt derived
    # a predictable key from nonsense (or crashed on a surrogate);
    # a poisoned stored row must refuse typed, never sign.
    for value, cap in ((server_secret, 4096), (endpoint_id, 256),
                       (salt, 256)):
        if not isinstance(value, str) or not value \
                or len(value) > cap \
                or any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise WebhookError("Signing secret sahi nahi hai.")
    return hmac.new(
        server_secret.encode("utf-8"),
        f"webhook-signing:v1:{endpoint_id}:{salt}".encode("utf-8"),
        hashlib.sha256).digest()


def _secret_display(raw: bytes) -> str:
    # Fuzz round 17: a non-bytes/tiny/huge raw leaked TypeError or
    # displayed a forgeable secret; mirror the decode-side bounds.
    if not isinstance(raw, (bytes, bytearray)) \
            or not MIN_SECRET_BYTES <= len(raw) <= 64:
        raise WebhookError("Signing secret sahi nahi hai.")
    return "whsec_" + base64.urlsafe_b64encode(
        bytes(raw)).decode("ascii").rstrip("=")


_SECRET_BODY_RE = re.compile(r"^[A-Za-z0-9_\-]+\Z")
_SIGNATURE_V1_RE = re.compile(r"^[0-9a-f]{64}\Z")
# Audit19 platform L3: canonical t only -- sign_payload emits
# str(int), never leading zeros, so "t=000<now>" (malleable
# spelling of a valid timestamp) fails verification. The
# header is already bounded (<=256 chars, exactly t+v1 fields,
# Audit18) before this parse.
_SIGNATURE_T_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})\Z")


def _secret_bytes_from_display(display: str) -> Optional[bytes]:
    """Decode a whsec_ secret, or None. Audit5 L3: ``whsec_`` alone
    (empty) and any secret decoding to < MIN_SECRET_BYTES used to be
    accepted, making signatures trivially forgeable; junk characters
    base64 would silently ignore are refused too."""
    if type(display) is not str or len(display) > 128 \
            or not display.startswith("whsec_"):
        return None  # fuzz round 17: unbounded body decode work
    body = display[len("whsec_"):]
    if not _SECRET_BODY_RE.match(body):
        return None
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (ValueError, TypeError):
        return None
    if not MIN_SECRET_BYTES <= len(raw) <= 64:
        return None
    return raw


def sign_payload(secret_display: str, body: bytes, timestamp: int) -> str:
    """``t=<unix>,v1=<hex>`` header value for a raw JSON body."""
    raw = _secret_bytes_from_display(secret_display)
    # Fuzz round 5 (Task 317): a NaN/inf/huge/string timestamp
    # crashed int() raw (or signed a header verify would refuse).
    # Only a real int in the shape verify_signature accepts.
    if raw is None or not isinstance(body, (bytes, bytearray)) \
            or len(body) > 1024 * 1024 \
            or isinstance(timestamp, bool) \
            or not isinstance(timestamp, int) \
            or not 0 <= timestamp < 10 ** 20:
        raise WebhookError("Signing secret sahi nahi hai.")
    digest = hmac.new(raw, f"{timestamp}.".encode("ascii")
                      + bytes(body),
                      hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"




# Audit11 L2: _json_safe used to expand shared-reference DAGs
# recursively with no node/size budget, so a tiny in-memory DAG
# (d={"a":d,"b":d} x18, ~262k leaves) stalled enqueue for seconds
# before the 64 KiB payload cap could fire. A bounded iterative
# estimate walk now runs BEFORE any expansion: node visits and a
# lower-bound encoded-size estimate (like jobs _validate_payload)
# must both fit, or the whole value sanitises to None and the
# caller truncates to id-only (enqueue) / drops (rebuild). The
# estimate is a lower bound, so a legit payload that fits the cap
# is never refused on estimate; the exact byte check after
# json.dumps still decides. Depth >32 subtrees sanitise to None,
# so the walk does not descend past them either.
_JSON_SAFE_MAX_NODES = 40_000
_JSON_SAFE_MAX_DEPTH = 32
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _clean_str(text: str) -> str:
    """Audit11 L1: lone surrogates cannot encode as UTF-8; replace
    them with U+FFFD so a fresh row value sanitises to strict,
    encodable JSON instead of crashing the enqueue encode."""
    if type(text) is not str:
        # fuzz round 15 + 34: absurd/evil shape sanitises empty
        return ""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return _SURROGATE_RE.sub("\ufffd", text)


def _json_estimate_within_budget(value) -> bool:
    """True iff the sanitised expansion of ``value`` fits the
    node-visit and estimated-size budgets. Iterative and bails
    as soon as either budget is exceeded, so shared-reference
    DAGs cost O(budget), never O(expansion)."""
    stack = [(value, 0)]
    visits = 0
    estimated = 0
    while stack:
        item, depth = stack.pop()
        visits += 1
        if visits > _JSON_SAFE_MAX_NODES:
            return False
        if depth > _JSON_SAFE_MAX_DEPTH:
            estimated += 4  # sanitises to None; do not descend
        elif isinstance(item, dict):
            estimated += 2
            for key, sub in item.items():
                if isinstance(key, str):
                    estimated += len(key) + 3
                else:
                    try:
                        estimated += min(len(str(key)), 128) + 3
                    except ValueError:
                        estimated += 8  # "<key>" placeholder
                if estimated > MAX_PAYLOAD_BYTES \
                        or len(stack) > _JSON_SAFE_MAX_NODES:
                    return False
                stack.append((sub, depth + 1))
        elif isinstance(item, (list, tuple)):
            estimated += 2
            for sub in item:
                estimated += 1  # separator, lower bound
                if estimated > MAX_PAYLOAD_BYTES \
                        or len(stack) > _JSON_SAFE_MAX_NODES:
                    return False
                stack.append((sub, depth + 1))
        elif isinstance(item, str):
            estimated += len(item) + 2
        elif isinstance(item, (bytes, bytearray)):
            estimated += len(item) + 2
        elif isinstance(item, bool) or item is None:
            estimated += 4
        elif isinstance(item, int):
            estimated += max(1, item.bit_length() // 3)
        elif isinstance(item, float):
            estimated += 4
        else:
            estimated += 8
        if estimated > MAX_PAYLOAD_BYTES:
            return False
    return True


def _contains_surrogate(value) -> bool:
    """Bounded iterative scan for lone surrogates in strings/keys
    at sanitised depth (<=32). Used on stored deliveries: a
    payload that cannot encode as stored is poisoned and drops,
    it is never silently altered and sent (Audit11 L1)."""
    stack = [(value, 0)]
    visits = 0
    while stack:
        item, depth = stack.pop()
        visits += 1
        if visits > _JSON_SAFE_MAX_NODES:
            return True  # unbounded shape: treat as poisoned
        if depth > _JSON_SAFE_MAX_DEPTH:
            continue
        if isinstance(item, str):
            if _SURROGATE_RE.search(item):
                return True
        elif isinstance(item, dict):
            for key, sub in item.items():
                if isinstance(key, str) \
                        and _SURROGATE_RE.search(key):
                    return True
                stack.append((sub, depth + 1))
        elif isinstance(item, (list, tuple)):
            stack.extend((sub, depth + 1) for sub in item)
    return False


def _valid_json_safe_depth(depth) -> bool:
    # Fuzz round 24: an absurd depth (text/None/bool/NaN) crashed
    # the compare raw, and a negative depth bypassed both the
    # budget check in _json_safe and the depth cap here.
    return isinstance(depth, int) and not isinstance(depth, bool) \
        and 0 <= depth <= _JSON_SAFE_MAX_DEPTH


def _json_safe_inner(value, _depth: int):
    if not _valid_json_safe_depth(_depth):
        return None
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, int) and not isinstance(value, bool) \
            and abs(value) > 10 ** 30:
        # Fuzz round 5: a >4300-digit int crashed json.dumps on
        # delivery; receivers cannot hold it exactly anyway.
        try:
            return str(value)[:64]
        except ValueError:
            return None
    if isinstance(value, dict):
        # Fuzz round 5: str() of a >4300-digit int key crashed the
        # sanitiser; such a key is not a column name, drop to a
        # bounded placeholder instead of raising on delivery.
        def _safe_key(k):
            if isinstance(k, str):
                return _clean_str(k)
            try:
                return _clean_str(str(k)[:128])
            except ValueError:
                return "<key>"
        return {_safe_key(k): _json_safe_inner(v, _depth + 1)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe_inner(v, _depth + 1) for v in value]
    if isinstance(value, str):
        return _clean_str(value)
    return value


def _json_safe(value, _depth: int = 0):
    """Audit7 L14: non-finite floats (NaN/Infinity) in a row value
    were stored and delivered as literal ``NaN`` -- invalid JSON for
    strict receivers. Replace them with None (honest null) at any
    nesting depth; depth-capped so a poisoned payload cannot make
    the sanitizer recurse forever.

    Audit11 L1/L2: lone surrogates sanitise to U+FFFD, and the
    expansion is budget-checked before it happens -- a value whose
    node-visit/estimated-size budget is exceeded sanitises to
    None whole (never a silently cut subtree); callers turn that
    into an honest id-only truncation or a drop."""
    if not _valid_json_safe_depth(_depth):
        return None
    if _depth == 0 and not _json_estimate_within_budget(value):
        return None
    return _json_safe_inner(value, _depth)


# Audit17 platform L5: an absurd embedder clock (NaN / inf /
# 10**400) raised raw IntegrityError/OverflowError/ValueError from
# create/enqueue/claim/prune/verify, and inf was stored as a
# created_at. math.isfinite() itself overflows on a huge int, so
# bound by comparison first. A sane epoch is the _safe_iso range
# (1970..2100); anything else is refused typed (service clock) or
# fails verification (verify_signature), never stored or bound.
_MAX_SANE_EPOCH = 4102444800  # 2100-01-01 UTC


def _finite_number(value) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, int):
        return abs(value) <= 10 ** 15
    return math.isfinite(value)


def _sane_epoch(value) -> bool:
    return _finite_number(value) and 0 <= value <= _MAX_SANE_EPOCH


def verify_signature(secret_display: str, body: bytes, header: str,
                     *, now: Optional[float] = None,
                     tolerance_seconds: int = 300) -> bool:
    """Receiver-side check (also used by tests): constant-time compare
    plus a freshness window so a captured delivery cannot replay."""
    raw = _secret_bytes_from_display(secret_display)
    if raw is None or not isinstance(header, str) \
            or not isinstance(body, (bytes, bytearray)):
        return False
    # Audit7 L7: tolerance_seconds=NaN made the freshness comparison
    # always False, accepting an ancient signature (replay window
    # silently disabled). Non-finite/negative tolerance or now
    # fails verification, never passes it.
    # Audit17 L5 / fuzz round 27 (Task 468): bound before isfinite -- a huge
    # int now/tolerance raised raw OverflowError there.
    if isinstance(tolerance_seconds, bool) \
            or not isinstance(tolerance_seconds, (int, float)) \
            or not 0 <= tolerance_seconds <= 10 ** 9 \
            or (isinstance(tolerance_seconds, float)
                and not math.isfinite(tolerance_seconds)):
        return False
    if now is not None and (isinstance(now, bool)
                            or not isinstance(now, (int, float))
                            or not 0 <= now <= 4102444800
                            or (isinstance(now, float)
                                and not math.isfinite(now))):
        return False
    # Audit18 platform L6: duplicate fields (t=1,<valid>) and
    # unknown extra fields (v0=...) were accepted, last-wins.
    # The issued header is exactly "t=<ts>,v1=<hex>": require
    # exactly those two fields, each once, no empty parts.
    if len(header) > 256:
        return False
    fields = {}
    for part in header.split(","):
        key, sep, value = part.strip().partition("=")
        if not sep or key not in ("t", "v1") or key in fields \
                or not value or value != value.strip():
            return False
        fields[key] = value
    if set(fields) != {"t", "v1"}:
        return False
    # Audit5 L3: validate shape before comparing. A non-ASCII v1
    # used to raise TypeError inside compare_digest; unicode-digit
    # or underscored t values int() would happily parse are not a
    # signature this service ever issued.
    if not _SIGNATURE_T_RE.match(fields.get("t", "")) \
            or not _SIGNATURE_V1_RE.match(fields.get("v1", "")):
        return False
    timestamp = int(fields["t"])
    if abs((time.time() if now is None else now) - timestamp) \
            > tolerance_seconds:
        return False
    expected = hmac.new(
        raw, f"{timestamp}.".encode("ascii") + bytes(body),
        hashlib.sha256).hexdigest()
    # Fuzz round 2 (Task 223): compare as bytes -- a non-ASCII v1
    # value made compare_digest raise TypeError instead of simply
    # failing verification.
    return hmac.compare_digest(
        expected.encode("ascii"),
        fields.get("v1", "").encode("utf-8", errors="replace"))


# -- transport -----------------------------------------------------------------

@dataclass(frozen=True)
class WebhookRequest:
    url: str
    host: str
    port: int
    path_query: str
    ips: tuple          # validated public IPs; connect to these only
    headers: dict
    body: bytes
    timeout: float = READ_TIMEOUT
    # Audit4 M1: monotonic total deadline for the whole attempt.
    deadline_monotonic: Optional[float] = None


@dataclass(frozen=True)
class WebhookResponse:
    status: int
    headers: dict       # lower-cased names; body is never kept


def default_transport(request: WebhookRequest) -> WebhookResponse:
    """Pinned-IP HTTPS POST. Redirects are returned, never followed;
    the response body is read capped and discarded.

    Audit4 M1: one total deadline covers every IP attempt. A
    watchdog timer shuts down and closes the active socket at the
    deadline, so a receiver trickling 1 byte per socket-timeout
    window (which resets the per-recv timeout forever) is still
    cut off. Audit5 M4: shutdown(SHUT_RDWR) must come first -- a
    bare close() from the watchdog thread does not interrupt a
    recv blocked in the transport thread (notably http.client's
    getresponse() header parsing, which has no per-chunk timeout
    re-arming of ours), while shutdown wakes it with EOF/reset."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    deadline = request.deadline_monotonic
    if deadline is None:
        deadline = time.monotonic() + max(0.1, request.timeout)
    active: dict = {"sock": None, "expired": False}

    def _watchdog() -> None:
        # Mark expiry before waking the transport thread, so the
        # error it surfaces is classified "timeout" deterministically
        # rather than racing the monotonic clock check.
        active["expired"] = True
        sock = active.get("sock")
        if sock is not None:
            # Audit5 M4: shutdown first -- close() alone does not
            # wake a recv blocked in another thread (trickled
            # response headers inside getresponse()).
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    timer = threading.Timer(max(0.0, deadline - time.monotonic()),
                            _watchdog)
    timer.daemon = True
    timer.start()
    last_kind = "connect"
    try:
        for ip in request.ips[:4]:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WebhookTransportError("timeout")
            raw_sock = None
            try:
                raw_sock = socket.create_connection(
                    (ip, request.port),
                    timeout=min(CONNECT_TIMEOUT, remaining))
                active["sock"] = raw_sock
                raw_sock.settimeout(
                    max(0.05, deadline - time.monotonic()))
                # SNI + certificate verification use the original
                # hostname, while the socket goes to the validated
                # IP (anti-rebinding).
                tls_sock = context.wrap_socket(
                    raw_sock, server_hostname=request.host)
                raw_sock = None
                active["sock"] = tls_sock
                conn = http.client.HTTPSConnection(
                    request.host, request.port,
                    timeout=max(0.05, deadline - time.monotonic()),
                    context=context)
                conn.sock = tls_sock
                try:
                    conn.request("POST", request.path_query,
                                 body=request.body,
                                 headers=request.headers)
                    resp = conn.getresponse()
                    # Read capped, re-arming the socket timeout to
                    # the remaining budget before every chunk; the
                    # watchdog enforces the total even if bytes
                    # keep trickling in under the per-recv timeout.
                    read_total = 0
                    while read_total <= RESPONSE_READ_CAP:
                        left = deadline - time.monotonic()
                        if left <= 0:
                            raise WebhookTransportError("timeout")
                        tls_sock.settimeout(max(0.05, left))
                        chunk = resp.read1(
                            min(8192, RESPONSE_READ_CAP + 1
                                - read_total))
                        if not chunk:
                            break
                        read_total += len(chunk)
                    headers = {k.lower(): v
                               for k, v in resp.getheaders()}
                    return WebhookResponse(status=int(resp.status),
                                           headers=headers)
                finally:
                    conn.close()
                    active["sock"] = None
            except WebhookTransportError:
                raise
            except ssl.SSLError:
                # Certificate/TLS failure is a security signal:
                # stop here, do not shop around other IPs.
                if active["expired"] \
                        or deadline - time.monotonic() <= 0:
                    raise WebhookTransportError("timeout") from None
                raise WebhookTransportError("tls") from None
            except (socket.timeout, TimeoutError):
                last_kind = "timeout"
            except http.client.HTTPException:
                # Audit5 M4: watchdog shutdown mid-headers can
                # surface as BadStatusLine/IncompleteRead (not an
                # OSError) when the status line itself was still
                # trickling. That is the deadline firing, not a
                # protocol answer to record as delivered/network.
                last_kind = ("timeout" if active["expired"]
                             or deadline - time.monotonic() <= 0
                             else "network")
            except OSError:
                last_kind = ("timeout" if active["expired"]
                             or deadline - time.monotonic() <= 0
                             else "connect")
            finally:
                if raw_sock is not None:
                    try:
                        raw_sock.close()
                    except OSError:
                        pass
                active["sock"] = None
        raise WebhookTransportError(last_kind)
    finally:
        timer.cancel()


# -- service -------------------------------------------------------------------

def _iso(epoch: float) -> str:
    # Fuzz round 27: absurd epochs leaked raw TypeError/
    # OverflowError/ValueError; refuse typed like _safe_iso's
    # range (which returns None instead for stored values).
    if isinstance(epoch, bool) or not isinstance(epoch, (int, float)) \
            or not 0 <= epoch <= 4102444800 \
            or (isinstance(epoch, float)
                and not math.isfinite(epoch)):
        raise WebhookError("Samay sahi nahi hai.")
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat() \
        .replace("+00:00", "Z")


def _safe_iso(value) -> str | None:
    """ISO rendering that never raises on a poisoned stored value
    (Audit8 L5): non-number / NaN / out-of-range reads as None, so
    the admin can still list deliveries to inspect or clean up."""
    # Fuzz round 16: bound before converting -- a huge stored int
    # raised raw OverflowError from isfinite/fromtimestamp.
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not (0 <= value <= 4102444800):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    try:
        return _iso(value)
    except (OverflowError, OSError, ValueError):
        return None


def _stored_enabled(value) -> bool:
    """Audit20 platform L6: a stored endpoint is enabled ONLY
    when ``enabled`` is exactly integer 1 -- the same test the
    SQL paths use (``enabled=1`` in enqueue_event/_claim).
    Truthiness let a poisoned ``enabled=2`` or text ``'false'``
    row send test/manual deliveries while event/due paths
    skipped it. Every Python-side read goes through here."""
    return value is True or (type(value) is int and value == 1)


def _valid_cap(cap) -> bool:
    return isinstance(cap, int) and not isinstance(cap, bool) \
        and 0 <= cap <= 10000


def _clean_str_list(value, *, what: str, pattern: re.Pattern,
                    cap: int) -> list[str]:
    # Fuzz round 16: absurd cap/pattern/what refuse typed, never
    # raw TypeError or a bool/NaN cap silently passing.
    if not _valid_cap(cap) or not isinstance(what, str) \
            or not hasattr(pattern, "match"):
        raise WebhookError("List sahi nahi hai.")
    if value is None:
        return []
    if not isinstance(value, (list, tuple)) or len(value) > cap:
        raise WebhookError(f"{what} sahi nahi hai.")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not pattern.match(item):
            # Fuzz round 8 (Task 352): never repr the item into the
            # error -- a huge/poisoned item made an unbounded message.
            raise WebhookError(f"{what} sahi nahi hai.")
        if item not in out:
            out.append(item)
    return out


def _stored_str_list(raw, *, cap: int, pattern=None,
                     allowed=None) -> Optional[list]:
    """Parse a stored *_json column, or None if poisoned (Audit5 L2).

    Stored rows are revalidated, never trusted: invalid JSON, a
    non-list, non-string items, unknown events or bad table/field
    names all mean the row was tampered with or corrupted, and the
    caller must isolate that endpoint/delivery instead of crashing
    (or, worse, substring-matching events against a stored string).
    """
    if not _valid_cap(cap):
        return None
    if isinstance(raw, (str, bytes)) and len(raw) > 64 * 1024:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(value, list) or len(value) > cap:
        return None
    for item in value:
        # Fuzz round 16: surrogate/overlong stored items are
        # poisoned even with no pattern to catch them.
        if not isinstance(item, str) or len(item) > 512:
            return None
        try:
            item.encode("utf-8")
        except UnicodeEncodeError:
            return None
        if allowed is not None and item not in allowed:
            return None
        if pattern is not None and not pattern.match(item):
            return None
    return value


def _safe_attempts(row) -> int:
    """Stored attempts as an int; poisoned values count as spent
    (Audit5 L2) so the delivery dies instead of crashing _finish."""
    # Fuzz round 16: only a sane stored int counts; bool/float/
    # text/huge values are poisoned and count as spent, never
    # honoured (a huge attempts value wedged retry arithmetic).
    try:
        attempts = row["attempts"]
    except (TypeError, KeyError, IndexError):
        return MAX_ATTEMPTS
    if isinstance(attempts, bool) or not isinstance(attempts, int):
        return MAX_ATTEMPTS
    if attempts < 0:
        return 0
    return min(attempts, MAX_ATTEMPTS)


class WebhookService:
    """Endpoints + persistent delivery outbox (webhooks.db).

    ``transport``/``resolver``/``clock``/``jitter`` are injectable so
    tests run fully offline with a fake transport — no test ever
    makes a real external call."""

    def __init__(self, db_path, *, server_secret: str,
                 audit_fn: Optional[Callable[[dict], None]] = None,
                 transport: Optional[Callable] = None,
                 resolver: Optional[Callable[[str], Sequence[str]]] = None,
                 clock: Optional[Callable[[], float]] = None,
                 jitter: Optional[Callable[[float], float]] = None,
                 enabled: bool = True,
                 attempt_deadline_seconds: float =
                 ATTEMPT_DEADLINE_SECONDS,
                 deliver_budget_seconds: float =
                 DELIVER_DUE_BUDGET_SECONDS,
                 outbox_byte_budget: int = MAX_OUTBOX_BYTES,
                 hidden_fields_fn: Optional[
                     Callable[[str], Sequence[str]]] = None):
        if not server_secret:
            raise WebhookError("Server secret ke bina webhook nahi chalega.")
        self.db_path = str(db_path)
        self._server_secret = str(server_secret)
        self._audit_fn = audit_fn
        self._transport = transport or default_transport
        self._resolver = resolver or default_resolver
        self._clock = clock or time.time
        # Jitter spreads retries after an outage; tests pin it to 0.
        self._jitter = jitter if jitter is not None else (
            lambda delay: delay * (0.8 + 0.4 * secrets.randbelow(1000)
                                   / 1000.0))
        self.enabled = bool(enabled)
        # Audit13 L3: NaN/inf/text deadlines were accepted (NaN
        # made every deadline comparison False, wedging the
        # attempt logic). Refuse typed; small positives keep the
        # historical 0.05s floor, huge finite values clamp to an
        # hour so monotonic arithmetic can never overflow.
        for _name, _value in (
                ("attempt_deadline_seconds", attempt_deadline_seconds),
                ("deliver_budget_seconds", deliver_budget_seconds)):
            if not _finite_number(_value) or _value <= 0:
                raise WebhookError(
                    f"{_name} must be a finite number > 0")
        self._attempt_deadline = min(
            3600.0, max(0.05, float(attempt_deadline_seconds)))
        self._deliver_budget = min(
            3600.0, max(0.05, float(deliver_budget_seconds)))
        if isinstance(outbox_byte_budget, bool) \
                or not isinstance(outbox_byte_budget, int):
            raise WebhookError("outbox_byte_budget must be an int")
        self._outbox_byte_budget = max(1024, int(outbox_byte_budget))
        # Audit4 M4: current hidden columns per table, re-checked at
        # delivery time. None = no table knowledge (unit use); the
        # app always passes its fail-closed lookup.
        self._hidden_fields_fn = hidden_fields_fn
        self._lock = threading.RLock()
        # Audit5 L1: bounded resolver/transport attempt threads.
        self._attempt_slots = threading.BoundedSemaphore(
            MAX_ATTEMPT_THREADS)
        self._attempt_stats_lock = threading.Lock()
        self._attempt_stats = {"active": 0, "abandoned_total": 0,
                               "rejected_total": 0}
        prepare_private_sqlite(self.db_path)
        self._conn = sqlite3.connect(self.db_path,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            # Audit4 M3: let pruned history actually return pages.
            # Only takes effect on a fresh DB; existing DBs keep
            # their mode and simply reuse freed pages.
            self._conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS webhook_endpoints (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    host TEXT NOT NULL,
                    events_json TEXT NOT NULL,
                    tables_json TEXT NOT NULL,
                    fields_json TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    secret_salt TEXT NOT NULL,
                    consecutive_dead INTEGER NOT NULL DEFAULT 0,
                    created_by TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    endpoint_id TEXT NOT NULL
                        REFERENCES webhook_endpoints(id)
                        ON DELETE CASCADE,
                    event TEXT NOT NULL,
                    table_name TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL,
                    last_status_code INTEGER,
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    delivered_at REAL,
                    claimed_at REAL
                );
                CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due
                    ON webhook_deliveries(status, next_attempt_at);
                CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_ep
                    ON webhook_deliveries(endpoint_id, status);
                """)
            # Audit8 M6: payload_bytes column (migration for
            # existing DBs, backfilled once here) so outbox byte
            # accounting never scans payload bodies per write.
            cols = {r[1] for r in self._conn.execute(
                "PRAGMA table_info(webhook_deliveries)")}
            if "payload_bytes" not in cols:
                self._conn.execute(
                    "ALTER TABLE webhook_deliveries ADD COLUMN "
                    "payload_bytes INTEGER NOT NULL DEFAULT 0")
                self._conn.execute(
                    "UPDATE webhook_deliveries SET payload_bytes="
                    "LENGTH(CAST(payload_json AS BLOB))")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS "
                "idx_webhook_deliveries_status_bytes "
                "ON webhook_deliveries(status, payload_bytes)")
            # Keep payload_bytes honest even for direct-SQL writes
            # (restored/poisoned rows): triggers correct it in the
            # same transaction, accounting can never drift.
            self._conn.executescript("""
                CREATE TRIGGER IF NOT EXISTS trg_wh_bytes_ins
                AFTER INSERT ON webhook_deliveries
                WHEN NEW.payload_bytes <>
                     LENGTH(CAST(NEW.payload_json AS BLOB))
                BEGIN
                  UPDATE webhook_deliveries SET payload_bytes=
                    LENGTH(CAST(NEW.payload_json AS BLOB))
                  WHERE id=NEW.id;
                END;
                CREATE TRIGGER IF NOT EXISTS trg_wh_bytes_upd
                AFTER UPDATE OF payload_json ON webhook_deliveries
                WHEN NEW.payload_bytes <>
                     LENGTH(CAST(NEW.payload_json AS BLOB))
                BEGIN
                  UPDATE webhook_deliveries SET payload_bytes=
                    LENGTH(CAST(NEW.payload_json AS BLOB))
                  WHERE id=NEW.id;
                END;
                """)
            self._conn.commit()
        chmod_sqlite_files(self.db_path)

    # -- plumbing ---------------------------------------------------------
    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def _audit(self, event: dict) -> None:
        if self._audit_fn is None:
            return
        try:
            self._audit_fn(event)
        except Exception:
            # Audit must never break delivery, but a lost entry is
            # never silent either (Task 142: retry entries were
            # rejected by the audit log and vanished unnoticed).
            log.exception("webhook audit failed event=%s result=%s",
                          event.get("event"), event.get("result"))

    def _now(self) -> float:
        """Embedder clock, validated (Audit17 platform L5).

        A NaN/inf/huge/non-number clock refuses typed BEFORE any
        row is written or claimed, so no poisoned stamp is stored
        and no delivery wedges. _attempt keeps its older
        wall-clock fallback instead (a claimed delivery must
        finish); every other path goes through here."""
        try:
            now = self._clock()
        except Exception:
            raise WebhookError(
                "Ghadi (clock) sahi nahi hai — webhook roka gaya. "
                "/ Clock is not usable; refusing.",
                code="webhook_clock") from None
        if not _sane_epoch(now):
            raise WebhookError(
                "Ghadi (clock) sahi nahi hai — webhook roka gaya. "
                "/ Clock returned an absurd time; refusing.",
                code="webhook_clock")
        return float(now)

    def _require_enabled(self) -> None:
        if not self.enabled:
            raise WebhookError(
                "Webhook is machine par band hai "
                "(GHARBASE_WEBHOOKS_DISABLED).",
                code="webhook_disabled")

    @staticmethod
    def _endpoint_dict(row: sqlite3.Row) -> dict:
        # Audit5 L2: one poisoned row must not crash the whole list
        # (the admin still needs to see/delete it). Invalid stored
        # config shows as empty lists / a masked invalid URL; it is
        # never delivered to (enqueue/deliver revalidate strictly).
        try:
            display_url = validate_webhook_url(row["url"]).display
        except Exception:
            display_url = "(invalid stored URL)"

        def _ts(value):
            try:
                return _iso(value)
            except Exception:
                return str(value)

        return {
            "id": row["id"], "name": row["name"],
            "url": display_url, "host": row["host"],
            "events": _stored_str_list(
                row["events_json"], cap=16, allowed=EVENTS) or [],
            "tables": _stored_str_list(
                row["tables_json"], cap=MAX_TABLES,
                pattern=_TABLE_RE) or [],
            "fields": _stored_str_list(
                row["fields_json"], cap=MAX_FIELDS,
                pattern=_FIELD_RE) or [],
            "enabled": _stored_enabled(row["enabled"]),
            "consecutive_dead": row["consecutive_dead"],
            "created_by": row["created_by"],
            "created_at": _ts(row["created_at"]),
            "updated_at": _ts(row["updated_at"]),
        }

    def _get_row(self, endpoint_id: str) -> sqlite3.Row:
        row = self._conn.execute(
            "SELECT * FROM webhook_endpoints WHERE id=?",
            (str(endpoint_id),)).fetchone()
        if row is None:
            raise WebhookNotFound()
        return row

    def _secret_for(self, row: sqlite3.Row) -> str:
        return _secret_display(_derive_secret_bytes(
            self._server_secret, row["id"], row["secret_salt"]))

    # -- endpoint CRUD ------------------------------------------------------
    @staticmethod
    def _validate_config(name, events, tables, fields):
        if not isinstance(name, str) or not name.strip() \
                or len(name.strip()) > MAX_NAME_LENGTH \
                or any(ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f
                       or 0xd800 <= ord(c) <= 0xdfff
                       or c in _SPOOF_CHARS
                       for c in name):
            raise WebhookError("Webhook naam sahi nahi hai.")
        if events is None:
            events = list(EVENTS)
        if not isinstance(events, (list, tuple)) or not events \
                or any(e not in EVENTS for e in events):
            raise WebhookError(
                "Events sirf row.created / row.updated / "
                "row.deleted ho sakte hain.")
        events = list(dict.fromkeys(events))
        tables = _clean_str_list(tables, what="Tables",
                                 pattern=_TABLE_RE, cap=MAX_TABLES)
        fields = _clean_str_list(fields, what="Fields",
                                 pattern=_FIELD_RE, cap=MAX_FIELDS)
        return name.strip(), events, tables, fields

    def create_endpoint(self, name, url, *, events=None, tables=None,
                        fields=None, enabled: bool = True,
                        actor: str = "") -> tuple[dict, str]:
        """Create an endpoint; returns (endpoint, secret shown once).

        Audit4 L3: ``enabled`` is honoured at insert time, so a
        create-disabled endpoint is never briefly live (the old UI
        created enabled, then PATCHed off)."""
        self._require_enabled()
        if not isinstance(enabled, bool):
            raise WebhookError("enabled true ya false hona chahiye.")
        name, events, tables, fields = self._validate_config(
            name, events, tables, fields)
        parsed = validate_webhook_url(url)
        now = self._now()
        endpoint_id = uuid.uuid4().hex
        salt = secrets.token_hex(16)
        with self._lock:
            # Audit20 platform L4: the cap check and the insert
            # are ONE statement. Count-then-insert under only
            # this instance's lock let two services on one DB
            # both pass at 19 and land 21 endpoints; the
            # INSERT..SELECT..WHERE evaluates the count under
            # SQLite's write lock, so the cap holds across
            # instances/processes. rowcount 0 = cap reached.
            was_in_txn = self._conn.in_transaction
            cur = self._conn.execute(
                "INSERT INTO webhook_endpoints (id,name,url,host,"
                "events_json,tables_json,fields_json,enabled,"
                "secret_salt,created_by,created_at,updated_at) "
                "SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE "
                "(SELECT COUNT(*) FROM webhook_endpoints) < ?",
                (endpoint_id, name, parsed.url, parsed.host,
                 json.dumps(events), json.dumps(tables),
                 json.dumps(fields), int(enabled), salt,
                 str(actor)[:128],
                 now, now, MAX_ENDPOINTS))
            if cur.rowcount == 0:
                if not was_in_txn:
                    self._conn.rollback()
                raise WebhookError(
                    f"Zyada se zyada {MAX_ENDPOINTS} webhook ban sakte "
                    "hain. Pehle koi purana hatao.",
                    code="webhook_quota")
            self._conn.commit()
            row = self._get_row(endpoint_id)
        self._audit({"event": "webhook.create", "result": "success",
                     "endpoint_id": endpoint_id, "host": parsed.host,
                     "actor": str(actor)})
        return self._endpoint_dict(row), self._secret_for(row)

    def list_endpoints(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM webhook_endpoints ORDER BY created_at"
            ).fetchall()
        return [self._endpoint_dict(r) for r in rows]

    def get_endpoint(self, endpoint_id: str) -> dict:
        with self._lock:
            return self._endpoint_dict(self._get_row(endpoint_id))

    def update_endpoint(self, endpoint_id: str, *, name=None, url=None,
                        events=None, tables=None, fields=None,
                        enabled=None, actor: str = "") -> dict:
        self._require_enabled()
        with self._lock:
            row = self._get_row(endpoint_id)
            new_name = row["name"] if name is None else name
            # Audit5 L2: stored config is revalidated. A poisoned
            # column can be repaired by supplying a fresh value;
            # leaving it unsupplied is a clean refusal, never a
            # crash and never a silent reset to defaults.
            stored_events = _stored_str_list(
                row["events_json"], cap=16, allowed=EVENTS)
            stored_tables = _stored_str_list(
                row["tables_json"], cap=MAX_TABLES, pattern=_TABLE_RE)
            stored_fields = _stored_str_list(
                row["fields_json"], cap=MAX_FIELDS, pattern=_FIELD_RE)
            for supplied, stored, what in (
                    (events, stored_events, "events"),
                    (tables, stored_tables, "tables"),
                    (fields, stored_fields, "fields")):
                if supplied is None and stored is None:
                    raise WebhookError(
                        f"Stored webhook {what} kharab hai; "
                        f"{what} dobara bhejo taaki theek ho jaye.")
            new_events = stored_events if events is None else events
            new_tables = stored_tables if tables is None else tables
            new_fields = stored_fields if fields is None else fields
            new_name, new_events, new_tables, new_fields = \
                self._validate_config(new_name, new_events,
                                      new_tables, new_fields)
            parsed = validate_webhook_url(
                row["url"] if url is None else url)
            # Audit6 L14: enabled="false" (string) used to ENABLE the
            # endpoint via bool(). Only a real bool is accepted,
            # same as create.
            if enabled is not None and not isinstance(enabled, bool):
                raise WebhookError(
                    "enabled must be true or false (boolean), "
                    f"got {enabled!r}")
            new_enabled = _stored_enabled(row["enabled"]) \
                if enabled is None \
                else enabled
            # Audit4 M4: pending payloads were frozen under the old
            # config. If the admin narrows what may leave (field /
            # table / event removed) or repoints the URL, pending
            # deliveries are dropped, never sent under the new
            # config with old data. Widening keeps them (payloads
            # are re-filtered at delivery time regardless).
            # Audit5 M5: claimed ('sending') rows are dropped too.
            # A stale claim is reclaimable, and the reclaim joins
            # the endpoint's CURRENT url/config -- so a delivery
            # claimed under the old URL could be sent to the new
            # host with old-config data. Deleting the row revokes
            # it; an attempt genuinely on the wire right now cannot
            # be recalled, but its conditional _finish (status +
            # claimed_at) then matches nothing and writes nothing.
            old_fields = set(stored_fields or [])
            old_tables = set(stored_tables or [])
            old_events = set(stored_events or [])
            narrowing = (
                stored_events is None or stored_tables is None
                or stored_fields is None
                or bool(old_fields - set(new_fields))
                or bool(old_events - set(new_events))
                or (not old_tables and bool(new_tables))
                or bool(old_tables - set(new_tables))
                or parsed.url != row["url"])
            self._conn.execute(
                "UPDATE webhook_endpoints SET name=?,url=?,host=?,"
                "events_json=?,tables_json=?,fields_json=?,enabled=?,"
                "consecutive_dead=CASE WHEN ? THEN 0 "
                "ELSE consecutive_dead END,updated_at=? WHERE id=?",
                (new_name, parsed.url, parsed.host,
                 json.dumps(new_events), json.dumps(new_tables),
                 json.dumps(new_fields), int(new_enabled),
                 int(new_enabled and not _stored_enabled(row["enabled"])),
                 self._now(), endpoint_id))
            pending_dropped = 0
            sending_dropped = 0
            # Audit6 L15: re-enabling must not send deliveries queued
            # before the disable -- they are stale by definition.
            # Drop pending/sending on the disabled->enabled edge.
            # Audit18 platform M2: disabling keeps *pending* rows
            # visible for inspection, but claimed ('sending') rows
            # are marked dropped at once -- an attempt still in
            # DNS must not send to an endpoint the admin just
            # disabled. The pre-transport re-read in _attempt
            # is the backstop for cross-instance edits; this
            # marking revokes the
            # claim so its conditional finish also writes nothing.
            if new_enabled and not _stored_enabled(row["enabled"]):
                narrowing = True
            if narrowing:
                sending_dropped = self._conn.execute(
                    "SELECT COUNT(*) FROM webhook_deliveries WHERE "
                    "endpoint_id=? AND status='sending'",
                    (endpoint_id,)).fetchone()[0]
                cur = self._conn.execute(
                    "DELETE FROM webhook_deliveries WHERE "
                    "endpoint_id=? AND status IN ('pending','sending')",
                    (endpoint_id,))
                # pending_dropped is the honest total dropped by
                # this update (pending + claimed); sending_dropped
                # breaks out the claimed share.
                pending_dropped = cur.rowcount
            elif not new_enabled:
                # Mark, do not delete: the dropped claimed row
                # stays visible in delivery history with its
                # typed reason and unchanged attempt count.
                cur = self._conn.execute(
                    "UPDATE webhook_deliveries SET "
                    "status='dropped',claimed_at=NULL,"
                    "last_error='endpoint_disabled',updated_at=? "
                    "WHERE endpoint_id=? AND status='sending'",
                    (self._now(), endpoint_id))
                sending_dropped = cur.rowcount
                pending_dropped = cur.rowcount
            self._conn.commit()
            updated = self._get_row(endpoint_id)
        self._audit({"event": "webhook.update", "result": "success",
                     "endpoint_id": endpoint_id, "host": parsed.host,
                     "actor": str(actor),
                     "pending_dropped": pending_dropped,
                     "sending_dropped": sending_dropped})
        result = self._endpoint_dict(updated)
        result["pending_dropped"] = pending_dropped
        result["sending_dropped"] = sending_dropped
        return result

    def delete_endpoint(self, endpoint_id: str,
                        actor: str = "") -> dict:
        with self._lock:
            row = self._get_row(endpoint_id)
            pending = self._conn.execute(
                "SELECT COUNT(*) FROM webhook_deliveries WHERE "
                "endpoint_id=? AND status IN ('pending','sending')",
                (endpoint_id,)).fetchone()[0]
            self._conn.execute(
                "DELETE FROM webhook_endpoints WHERE id=?",
                (endpoint_id,))
            self._conn.commit()
        self._audit({"event": "webhook.delete", "result": "success",
                     "endpoint_id": endpoint_id, "host": row["host"],
                     "actor": str(actor),
                     "pending_dropped": pending})
        return {"deleted": True, "id": endpoint_id,
                "pending_dropped": pending}

    def rotate_secret(self, endpoint_id: str,
                      actor: str = "") -> tuple[dict, str]:
        """New salt -> new secret shown once; old secret dies at once.
        Pending deliveries will be signed with the new secret.
        Audit18 platform M2: claimed ('sending') deliveries are
        marked dropped at once -- an attempt still in DNS was
        claimed under the old salt and must not go out signed with the old secret;
        the pre-transport re-read in _attempt backstops
        cross-instance rotations."""
        self._require_enabled()
        with self._lock:
            row = self._get_row(endpoint_id)
            self._conn.execute(
                "UPDATE webhook_endpoints SET secret_salt=?,"
                "updated_at=? WHERE id=?",
                (secrets.token_hex(16), self._now(), endpoint_id))
            cur = self._conn.execute(
                "UPDATE webhook_deliveries SET "
                "status='dropped',claimed_at=NULL,"
                "last_error='endpoint_secret_rotated',updated_at=? "
                "WHERE endpoint_id=? AND status='sending'",
                (self._now(), endpoint_id))
            sending_dropped = cur.rowcount
            self._conn.commit()
            row = self._get_row(endpoint_id)
        self._audit({"event": "webhook.rotate", "result": "success",
                     "endpoint_id": endpoint_id, "host": row["host"],
                     "actor": str(actor),
                     "sending_dropped": sending_dropped})
        result = self._endpoint_dict(row)
        result["sending_dropped"] = sending_dropped
        return result, self._secret_for(row)

    # -- enqueue --------------------------------------------------------------
    def _outbox_bytes(self) -> int:
        # Audit8 M6: sum the stored per-row byte count via the
        # covering index; payload bodies are never scanned here.
        return int(self._conn.execute(
            "SELECT COALESCE(SUM(payload_bytes),0) "
            "FROM webhook_deliveries").fetchone()[0])

    def _prune_history_locked(self, *, byte_target: Optional[int] = None,
                              row_target: Optional[int] = None) -> int:
        """Delete oldest delivered/dead history until byte/row
        targets hold (Audit4 M3). Caller holds the lock; pending
        and sending rows are never touched. Audit8 M6: totals are
        read once and decremented by the rows actually deleted --
        no full rescan per batch."""
        total_bytes = self._outbox_bytes() \
            if byte_target is not None else 0
        history = self._conn.execute(
            "SELECT COUNT(*) FROM webhook_deliveries WHERE "
            "status IN ('delivered','dead','dropped')"
        ).fetchone()[0] if row_target is not None else 0
        pruned = 0
        while (byte_target is not None and total_bytes > byte_target) \
                or (row_target is not None and history > row_target):
            rows = self._conn.execute(
                "SELECT id,payload_bytes FROM webhook_deliveries "
                "WHERE status IN ('delivered','dead','dropped') "
                "ORDER BY updated_at LIMIT 100").fetchall()
            if not rows:
                break
            ids = [r[0] for r in rows]
            cur = self._conn.execute(
                "DELETE FROM webhook_deliveries WHERE id IN (%s)"
                % ",".join("?" * len(ids)), ids)
            if cur.rowcount == 0:
                break
            pruned += cur.rowcount
            history -= cur.rowcount
            total_bytes -= sum(int(r[1] or 0) for r in rows)
        return pruned

    def _enqueue(self, row: sqlite3.Row, *, event_id: str, event: str,
                 table: str, data: dict, now: float,
                 audit_drop: bool = True) -> Optional[str]:
        delivery_id = uuid.uuid4().hex
        # Audit11 L2: _json_safe budget-checks before expanding;
        # None here means the row's expansion exceeds the payload
        # budget (e.g. a shared-reference DAG) -- truncate to
        # id-only on the estimate, exact-check after dumps below.
        safe_data = _json_safe(data)
        payload = {"id": delivery_id, "event_id": event_id,
                   "event": event, "table": table,
                   "created_at": _iso(now),
                   "data": safe_data if safe_data is not None
                   else {"id": _json_safe(data.get("id"))}}
        if safe_data is None:
            payload["truncated"] = True
        blob = json.dumps(payload, ensure_ascii=False, allow_nan=False,
                          separators=(",", ":")).encode("utf-8")
        if len(blob) > MAX_PAYLOAD_BYTES \
                and not payload.get("truncated"):
            # Never send a silently cut row: id + honest truncated flag.
            payload["data"] = {"id": _json_safe(data.get("id"))}
            payload["truncated"] = True
            blob = json.dumps(payload, ensure_ascii=False,
                              allow_nan=False,
                              separators=(",", ":")).encode("utf-8")
        pending = self._conn.execute(
            "SELECT COUNT(*) FROM webhook_deliveries WHERE "
            "endpoint_id=? AND status IN ('pending','sending')",
            (row["id"],)).fetchone()[0]
        reason = None
        if pending >= MAX_PENDING_PER_ENDPOINT:
            reason = "pending_cap"
        elif self._outbox_bytes() + len(blob) \
                > self._outbox_byte_budget:
            # Audit4 M3: make room from history first; only drop
            # when pending/sending alone fill the byte budget.
            self._prune_history_locked(
                byte_target=self._outbox_byte_budget - len(blob))
            if self._outbox_bytes() + len(blob) \
                    > self._outbox_byte_budget:
                reason = "outbox_byte_cap"
        if reason is None:
            # Audit20 platform L4: re-check both caps inside the
            # INSERT statement itself. The counts above are a
            # fast path (and drive history pruning); on their
            # own they are check-then-insert under only this
            # instance's lock, so two services on one DB could
            # both pass at 999 pending and land 1001. The
            # INSERT..SELECT..WHERE evaluates pending + bytes
            # under SQLite's write lock; rowcount 0 = a cap
            # filled concurrently, classified by a re-read.
            cur = self._conn.execute(
                "INSERT INTO webhook_deliveries (id,event_id,"
                "endpoint_id,event,table_name,payload_json,"
                "payload_bytes,status,attempts,next_attempt_at,"
                "created_at,updated_at) "
                "SELECT ?,?,?,?,?,?,?,'pending',0,?,?,? WHERE "
                "(SELECT COUNT(*) FROM webhook_deliveries WHERE "
                "endpoint_id=? AND status IN "
                "('pending','sending')) < ? AND "
                "(SELECT COALESCE(SUM(payload_bytes),0) FROM "
                "webhook_deliveries) + ? <= ?",
                (delivery_id, event_id, row["id"], event, table,
                 blob.decode("utf-8"), len(blob), now, now, now,
                 row["id"], MAX_PENDING_PER_ENDPOINT,
                 len(blob), self._outbox_byte_budget))
            if cur.rowcount:
                return delivery_id
            pending = self._conn.execute(
                "SELECT COUNT(*) FROM webhook_deliveries WHERE "
                "endpoint_id=? AND status IN ('pending','sending')",
                (row["id"],)).fetchone()[0]
            reason = "pending_cap" \
                if pending >= MAX_PENDING_PER_ENDPOINT \
                or self._outbox_bytes() + len(blob) \
                <= self._outbox_byte_budget \
                else "outbox_byte_cap"
        if audit_drop:
            self._audit({"event": "webhook.enqueue_dropped",
                         "result": "denied", "outcome": "dropped",
                         "endpoint_id": row["id"],
                         "host": row["host"], "table": table,
                         "reason": reason, "dropped": 1})
        return None

    def enqueue_event(self, table: str, event: str, row_data: dict,
                      *, hidden_fields: Sequence[str] = ()) -> dict:
        """Queue one row event for every matching enabled endpoint.

        Only ``id`` + configured, present, non-hidden fields are put
        in the payload. Returns counts; never raises into the write
        path for a bad endpoint row (app also guards). Audit5 L2:
        each endpoint is isolated -- a poisoned stored row (invalid
        events/tables/fields JSON) or a failed insert drops only
        that endpoint, counted and audited, others still enqueue."""
        if not self.enabled or event not in EVENTS \
                or not isinstance(row_data, dict):
            return {"enqueued": 0, "dropped": 0}
        hidden = _hidden_field_set(hidden_fields)
        try:
            now = self._now()
        except WebhookError:
            # Audit17 L5: absurd clock -- enqueue nothing with a
            # poisoned stamp, and still never raise into the
            # write path (this method's contract).
            return {"enqueued": 0, "dropped": 0}
        event_id = uuid.uuid4().hex
        enqueued = dropped = 0
        dropped_by_endpoint: dict = {}
        dropped_host: dict = {}
        dropped_reason: dict = {}
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM webhook_endpoints WHERE enabled=1"
            ).fetchall()
            for row in rows:
                delivery_id = None
                reason = "cap"
                try:
                    events = _stored_str_list(
                        row["events_json"], cap=16, allowed=EVENTS)
                    tables = _stored_str_list(
                        row["tables_json"], cap=MAX_TABLES,
                        pattern=_TABLE_RE)
                    fields = _stored_str_list(
                        row["fields_json"], cap=MAX_FIELDS,
                        pattern=_FIELD_RE)
                    if events is None or tables is None \
                            or fields is None:
                        reason = "poisoned_config"
                        raise ValueError("poisoned stored config")
                    if event not in events:
                        continue
                    if tables and table not in tables:
                        continue
                    data = {"id": row_data.get("id")}
                    for field_name in fields:
                        if field_name == "id" or "*" in hidden \
                                or field_name in hidden:
                            continue
                        if field_name in row_data:
                            data[field_name] = row_data[field_name]
                    # Savepoint: a failed insert/prune for this
                    # endpoint rolls back only its own work.
                    self._conn.execute(
                        "SAVEPOINT webhook_enqueue_ep")
                    try:
                        delivery_id = self._enqueue(
                            row, event_id=event_id, event=event,
                            table=table, data=data, now=now,
                            audit_drop=False)
                    except Exception:
                        self._conn.execute(
                            "ROLLBACK TO webhook_enqueue_ep")
                        self._conn.execute(
                            "RELEASE webhook_enqueue_ep")
                        reason = "enqueue_error"
                        raise
                    self._conn.execute("RELEASE webhook_enqueue_ep")
                except Exception:
                    delivery_id = None
                    if reason == "cap":
                        reason = "enqueue_error"
                if delivery_id:
                    enqueued += 1
                else:
                    dropped += 1
                    # Audit4 M2: one aggregated audit per endpoint
                    # per event, never one per dropped child row.
                    dropped_by_endpoint[row["id"]] = (
                        dropped_by_endpoint.get(row["id"], 0) + 1)
                    dropped_host[row["id"]] = row["host"]
                    dropped_reason.setdefault(row["id"], reason)
            self._conn.commit()
        for ep_id, count in dropped_by_endpoint.items():
            self._audit({"event": "webhook.enqueue_dropped",
                         "result": "denied", "outcome": "dropped",
                         "endpoint_id": ep_id,
                         "host": dropped_host[ep_id], "table": table,
                         "reason": dropped_reason[ep_id],
                         "dropped": count})
        return {"enqueued": enqueued, "dropped": dropped,
                "event_id": event_id}

    def enqueue_test(self, endpoint_id: str, actor: str = "") -> str:
        """Queue a webhook.test ping (no row data at all).

        Audit14 L2: a DISABLED endpoint refuses typed here, at
        enqueue time. It used to queue happily, deliver_one then
        refused webhook_disabled, and the re-enable narrowing
        silently dropped the pending ping -- the admin was told
        "queued" for a ping that could never arrive."""
        self._require_enabled()
        now = self._now()
        with self._lock:
            row = self._get_row(endpoint_id)
            if not _stored_enabled(row["enabled"]):
                raise WebhookError(
                    "Ye webhook band hai; pehle chalu karo.",
                    code="webhook_disabled")
            delivery_id = self._enqueue(
                row, event_id=uuid.uuid4().hex, event=TEST_EVENT,
                table="", now=now,
                data={"message": "GharBase webhook test — "
                                 "sab theek hai."})
            self._conn.commit()
        if delivery_id is None:
            raise WebhookError(
                "Is webhook ke bahut saare delivery pending hain.",
                code="webhook_quota")
        self._audit({"event": "webhook.test", "result": "success",
                     "endpoint_id": endpoint_id, "host": row["host"],
                     "actor": str(actor)})
        return delivery_id

    # -- delivery ---------------------------------------------------------------
    def _claim(self, delivery_id: Optional[str],
               now: float) -> Optional[sqlite3.Row]:
        """Atomically claim one due delivery (or a specific one)."""
        # Audit17 L5 defence in depth: callers pass _now(), but a
        # direct absurd stamp must refuse typed before the claim
        # UPDATE binds it (NaN -> NULL -> raw IntegrityError).
        if not _sane_epoch(now):
            raise WebhookError(
                "Ghadi (clock) sahi nahi hai — webhook roka gaya. "
                "/ Clock returned an absurd time; refusing.",
                code="webhook_clock")
        stale_before = now - CLAIM_STALE_SECONDS
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if delivery_id is not None:
                    row = self._conn.execute(
                        "SELECT d.*, e.url AS ep_url, e.host AS ep_host,"
                        " e.enabled AS ep_enabled,"
                        " e.secret_salt AS ep_salt,"
                        " e.events_json AS ep_events,"
                        " e.tables_json AS ep_tables,"
                        " e.fields_json AS ep_fields"
                        " FROM webhook_deliveries d"
                        " JOIN webhook_endpoints e"
                        "   ON e.id=d.endpoint_id"
                        " WHERE d.id=? AND (d.status='pending'"
                        "   OR (d.status='sending'"
                        "       AND d.claimed_at<?))",
                        (delivery_id, stale_before)).fetchone()
                else:
                    row = self._conn.execute(
                        "SELECT d.*, e.url AS ep_url, e.host AS ep_host,"
                        " e.enabled AS ep_enabled,"
                        " e.secret_salt AS ep_salt,"
                        " e.events_json AS ep_events,"
                        " e.tables_json AS ep_tables,"
                        " e.fields_json AS ep_fields"
                        " FROM webhook_deliveries d"
                        " JOIN webhook_endpoints e"
                        "   ON e.id=d.endpoint_id"
                        " WHERE e.enabled=1 AND d.next_attempt_at<=?"
                        "   AND (d.status='pending'"
                        "     OR (d.status='sending'"
                        "         AND d.claimed_at<?))"
                        " ORDER BY d.next_attempt_at LIMIT 1",
                        (now, stale_before)).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    return None
                self._conn.execute(
                    "UPDATE webhook_deliveries SET status='sending',"
                    "claimed_at=?,updated_at=? WHERE id=?",
                    (now, now, row["id"]))
                self._conn.execute("COMMIT")
                # Audit4 M1: carry our claim stamp so _finish can
                # refuse to overwrite a later reclaim's state.
                claimed = dict(row)
                claimed["claimed_at"] = now
                return claimed
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def _finish(self, row: sqlite3.Row, *, status: str,
                status_code: Optional[int], error: str,
                next_attempt_at: Optional[float], now: float,
                count_attempt: bool = True) -> bool:
        """Record an attempt outcome. Audit4 M1: conditional on
        still owning the claim (status='sending' AND claimed_at
        unchanged); a stale attempt whose claim was reclaimed
        writes nothing and returns False."""
        # Audit13 L3 defence in depth: never bind a non-finite
        # timestamp (SQLite stores NaN as NULL -> NOT NULL crash
        # -> delivery wedged in "sending").
        # Audit17 L5: sane-epoch check (huge ints overflowed
        # isfinite; huge finite values poisoned stored stamps).
        if not _sane_epoch(now):
            now = time.time()
        if next_attempt_at is not None and not (
                _finite_number(next_attempt_at)
                and 0 <= next_attempt_at
                <= _MAX_SANE_EPOCH + 86400):
            next_attempt_at = now
        with self._lock:
            cur = self._conn.execute(
                "UPDATE webhook_deliveries SET status=?,attempts=?,"
                "next_attempt_at=?,last_status_code=?,last_error=?,"
                "delivered_at=?,claimed_at=NULL,updated_at=? "
                "WHERE id=? AND status='sending' AND claimed_at=?",
                (status,
                 _safe_attempts(row) + (1 if count_attempt else 0),
                 next_attempt_at if next_attempt_at is not None
                 else row["next_attempt_at"],
                 status_code, error,
                 now if status == "delivered" else None,
                 now, row["id"], row["claimed_at"]))
            if cur.rowcount == 0:
                self._conn.commit()
                return False
            if status == "delivered":
                self._conn.execute(
                    "UPDATE webhook_endpoints SET consecutive_dead=0 "
                    "WHERE id=?", (row["endpoint_id"],))
            elif status == "dead":
                self._conn.execute(
                    "UPDATE webhook_endpoints SET "
                    "consecutive_dead=consecutive_dead+1 WHERE id=?",
                    (row["endpoint_id"],))
                ep = self._conn.execute(
                    "SELECT consecutive_dead,host,enabled FROM "
                    "webhook_endpoints WHERE id=?",
                    (row["endpoint_id"],)).fetchone()
                if ep and _stored_enabled(ep["enabled"]) and \
                        ep["consecutive_dead"] >= AUTO_DISABLE_DEAD:
                    self._conn.execute(
                        "UPDATE webhook_endpoints SET enabled=0,"
                        "updated_at=? WHERE id=?",
                        (now, row["endpoint_id"]))
                    self._audit({
                        "event": "webhook.auto_disabled",
                        "result": "denied", "outcome": "auto_disabled",
                        "endpoint_id": row["endpoint_id"],
                        "host": ep["host"],
                        "reason": "consecutive_dead"})
            self._conn.commit()
            return True

    def attempt_thread_stats(self) -> dict:
        """Audit5 L1 pool visibility: active (incl. abandoned still
        running), abandoned_total, rejected_total, limit."""
        with self._attempt_stats_lock:
            return {**self._attempt_stats,
                    "limit": MAX_ATTEMPT_THREADS}

    def _call_with_deadline(self, fn, deadline: float):
        """Run fn() in a daemon thread, waiting only until the
        monotonic deadline (Audit4 M1). A hanging resolver or a
        trickling transport cannot hold the caller past it; the
        abandoned thread only computes a value -- all DB writes
        happen in the caller, and the default transport's watchdog
        closes its socket at the same deadline.

        Audit5 L1: threads come from a bounded pool. The slot is
        released by the worker thread itself when it actually
        exits, so abandoned threads count against the bound and
        cannot accumulate; when the pool is full the caller waits
        only until its own deadline, then fails as ``timeout``
        without spawning anything."""
        wait = max(0.0, deadline - time.monotonic())
        if not self._attempt_slots.acquire(timeout=wait):
            with self._attempt_stats_lock:
                self._attempt_stats["rejected_total"] += 1
            raise WebhookTransportError("timeout")
        if deadline - time.monotonic() <= 0:
            self._attempt_slots.release()
            with self._attempt_stats_lock:
                self._attempt_stats["rejected_total"] += 1
            raise WebhookTransportError("timeout")
        box: dict = {}

        def run() -> None:
            try:
                box["value"] = fn()
            except BaseException as exc:  # re-raised in caller
                box["error"] = exc
            finally:
                with self._attempt_stats_lock:
                    self._attempt_stats["active"] -= 1
                self._attempt_slots.release()

        worker = threading.Thread(target=run, daemon=True,
                                  name="webhook-attempt")
        with self._attempt_stats_lock:
            self._attempt_stats["active"] += 1
        try:
            worker.start()
        except BaseException:
            with self._attempt_stats_lock:
                self._attempt_stats["active"] -= 1
            self._attempt_slots.release()
            raise
        worker.join(max(0.0, deadline - time.monotonic()))
        if worker.is_alive():
            with self._attempt_stats_lock:
                self._attempt_stats["abandoned_total"] += 1
            raise WebhookTransportError("timeout")
        if "error" in box:
            raise box["error"]
        return box.get("value")

    def _rebuild_body(self, row) -> Optional[bytes]:
        """Audit4 M4: re-filter the frozen payload against the
        endpoint's CURRENT events/tables/fields and the table's
        current hidden columns. Returns None when the delivery no
        longer matches the config at all (caller drops it).

        Audit5 L2: poisoned stored rows return None (drop, send
        nothing) instead of crashing -- invalid events/tables/
        fields JSON, a non-dict payload, non-dict ``data``, or an
        oversized stored payload.

        Audit11 L1: a stored payload carrying a lone surrogate
        ("\\ud800") crashed the final encode on every attempt, so
        the row looped in 'sending' forever (stale-claim reclaim,
        never dead/dropped). Fresh row values are sanitised at
        enqueue, so a surrogate here means a poisoned/restored
        row: drop it (return None), never alter-and-send, never
        loop. Any other unencodable identity field drops too."""
        raw_payload = row["payload_json"]
        if isinstance(raw_payload, (str, bytes)) \
                and len(raw_payload) > MAX_PAYLOAD_BYTES:
            return None
        try:
            payload = json.loads(raw_payload)
        except (ValueError, TypeError, RecursionError):
            return None
        if not isinstance(payload, dict):
            return None
        # Audit6 M3: rebuild from an allowlist, never preserve
        # stored top-level keys verbatim. Identity fields come
        # from the delivery row, not the (possibly poisoned)
        # payload; only event_id/created_at survive, as bounded
        # strings.
        def _bounded_str(value):
            return value if isinstance(value, str) \
                and len(value) <= 128 else ""
        base = {"id": row["id"],
                "event_id": _bounded_str(payload.get("event_id")),
                "event": row["event"],
                "table": row["table_name"],
                "created_at": _bounded_str(payload.get("created_at"))}
        if row["event"] == TEST_EVENT:
            # Test pings carry no row data by construction; a
            # poisoned stored payload must not smuggle any out.
            base["data"] = {"message": "GharBase webhook test — "
                                       "sab theek hai."}
            try:
                return json.dumps(base, ensure_ascii=False,
                                  allow_nan=False,
                                  separators=(",", ":")).encode("utf-8")
            except (ValueError, TypeError, RecursionError,
                    UnicodeEncodeError):
                return None
        events = _stored_str_list(row["ep_events"], cap=16,
                                  allowed=EVENTS)
        tables = _stored_str_list(row["ep_tables"], cap=MAX_TABLES,
                                  pattern=_TABLE_RE)
        fields = _stored_str_list(row["ep_fields"], cap=MAX_FIELDS,
                                  pattern=_FIELD_RE)
        if events is None or tables is None or fields is None:
            return None
        if row["event"] not in events:
            return None
        if tables and row["table_name"] not in tables:
            return None
        hidden: set = set()
        if self._hidden_fields_fn is not None:
            try:
                hidden = _hidden_field_set(
                    self._hidden_fields_fn(row["table_name"]))
            except Exception:
                hidden = {"*"}  # fail closed: id only
        data = payload.get("data")
        if not isinstance(data, dict):
            return None
        kept = {"id": data.get("id")}
        for field_name in fields:
            if field_name == "id" or "*" in hidden \
                    or field_name in hidden:
                continue
            if field_name in data:
                kept[field_name] = data[field_name]
        # Audit11 L1: surrogate in a kept field = poisoned stored
        # payload; drop instead of crashing the encode forever.
        # (A surrogate in a field no longer kept is simply not
        # sent, like any other filtered-out value.)
        if _contains_surrogate(kept):
            return None
        # Audit7 L14: a stored payload may carry literal NaN
        # (json.loads accepts it); never re-emit it.
        # Audit11 L2: None = over the expansion budget; a stored
        # payload within the raw cap cannot legitimately trip it,
        # so drop rather than send silently-cut data.
        safe_kept = _json_safe(kept)
        if safe_kept is None:
            return None
        base["data"] = safe_kept
        if payload.get("truncated") is True:
            base["truncated"] = True
        try:
            return json.dumps(base, ensure_ascii=False,
                              allow_nan=False,
                              separators=(",", ":")).encode("utf-8")
        except (ValueError, TypeError, RecursionError,
                UnicodeEncodeError):
            return None

    def _revoked_reason(self, row) -> Optional[str]:
        """Audit18 platform M2: re-read the endpoint (and the
        claim itself) from the DB and judge whether this claimed
        delivery may still go out under its claim-time snapshot.

        Returns None when unchanged, else a typed reason:
        endpoint_deleted / endpoint_disabled /
        endpoint_url_changed / endpoint_secret_rotated /
        endpoint_config_changed (narrowed events/tables/fields)
        / delivery_no_longer_claimed (row deleted, reclaimed by
        a newer attempt, or a poisoned claim snapshot). Widening
        config and renaming do not revoke: the body was rebuilt
        under the narrower claim-time config, so sending it
        discloses nothing the admin has since withdrawn. Reads
        go to the DB every call, so edits from another service
        instance on the same file are seen too."""
        try:
            endpoint_id = row["endpoint_id"]
            delivery_id = row["id"]
            claimed_at = row["claimed_at"]
            ep_url = row["ep_url"]
            ep_host = row["ep_host"]
            ep_salt = row["ep_salt"]
            ep_events = row["ep_events"]
            ep_tables = row["ep_tables"]
            ep_fields = row["ep_fields"]
        except Exception:
            return "delivery_no_longer_claimed"
        with self._lock:
            ep = self._conn.execute(
                "SELECT url,host,enabled,secret_salt,events_json,"
                "tables_json,fields_json FROM webhook_endpoints "
                "WHERE id=?", (endpoint_id,)).fetchone()
            if ep is None:
                return "endpoint_deleted"
            if not _stored_enabled(ep["enabled"]):
                return "endpoint_disabled"
            if ep["url"] != ep_url or ep["host"] != ep_host:
                return "endpoint_url_changed"
            if ep["secret_salt"] != ep_salt:
                return "endpoint_secret_rotated"
            delivery = self._conn.execute(
                "SELECT status,claimed_at FROM webhook_deliveries "
                "WHERE id=?", (delivery_id,)).fetchone()
            if delivery is None \
                    or delivery["status"] != "sending" \
                    or delivery["claimed_at"] != claimed_at:
                return "delivery_no_longer_claimed"
            claimed_cfg = (
                _stored_str_list(ep_events, cap=16, allowed=EVENTS),
                _stored_str_list(ep_tables, cap=MAX_TABLES,
                                 pattern=_TABLE_RE),
                _stored_str_list(ep_fields, cap=MAX_FIELDS,
                                 pattern=_FIELD_RE))
            current_cfg = (
                _stored_str_list(ep["events_json"], cap=16,
                                 allowed=EVENTS),
                _stored_str_list(ep["tables_json"], cap=MAX_TABLES,
                                 pattern=_TABLE_RE),
                _stored_str_list(ep["fields_json"], cap=MAX_FIELDS,
                                 pattern=_FIELD_RE))
        if any(cfg is None for cfg in claimed_cfg + current_cfg):
            return "endpoint_config_changed"
        (old_events, old_tables, old_fields) = (
            set(cfg) for cfg in claimed_cfg)
        (new_events, new_tables, new_fields) = (
            set(cfg) for cfg in current_cfg)
        narrowing = (
            bool(old_events - new_events)
            or bool(old_fields - new_fields)
            or (not old_tables and bool(new_tables))
            or bool(old_tables - new_tables))
        if narrowing:
            return "endpoint_config_changed"
        return None

    def _drop_revoked(self, row, *, now: float, reason: str) -> dict:
        """Audit18 platform M2: finish a revoked claimed delivery
        as dropped, count no attempt, send nothing. When the
        admin edit already deleted the row (delete cascade,
        narrowing, disable/rotate claimed-row drop) the outcome
        is still dropped -- no newer attempt owns it. Only a row
        that still exists under a different claim is stale."""
        finished = self._finish(
            row, status="dropped", status_code=None,
            error=reason, next_attempt_at=None,
            now=now, count_attempt=False)
        gone = False
        if not finished:
            with self._lock:
                existing = self._conn.execute(
                    "SELECT status FROM webhook_deliveries "
                    "WHERE id=?", (row["id"],)).fetchone()
                # Deleted by the edit (cascade/narrowing) or
                # already marked dropped by it (disable/rotate):
                # either way this delivery is dropped, not stale.
                gone = existing is None \
                    or existing["status"] == "dropped"
        if finished or gone:
            def _get(key):
                try:
                    return row[key]
                except Exception:
                    return ""
            self._audit({
                "event": "webhook.delivery", "result": "denied",
                "outcome": "dropped",
                "endpoint_id": _get("endpoint_id"),
                "host": _get("ep_host"), "table": _get("table_name"),
                "delivery_event": _get("event"),
                "attempt": _safe_attempts(row),
                "reason": reason})
            return {"delivery_id": row["id"], "status": "dropped",
                    "attempt": _safe_attempts(row),
                    "status_code": None, "error": reason}
        return {"delivery_id": row["id"], "status": "stale",
                "attempt": _safe_attempts(row),
                "status_code": None, "error": reason}

    def _attempt(self, row, *,
                 deadline_seconds: Optional[float] = None) -> dict:
        """One delivery attempt. SSRF checks run here, every time:
        URL shape, then DNS, then all-public-IPs, then pinned send.
        Audit4 M1: the whole attempt shares one total deadline.
        Audit18 platform M2: the endpoint is re-read before DNS
        and again immediately before transport; a disable /
        delete / URL-change / secret-rotation / narrowing after
        claim drops the delivery typed instead of sending."""
        # Audit13 L3 + Audit17 L5: an absurd embedder clock would
        # poison next_attempt_at; fall back to the wall clock
        # rather than wedge the claimed delivery. (Not _now():
        # raising here would strand the claim in 'sending'.)
        try:
            now = self._clock()
        except Exception:
            now = None
        if not _sane_epoch(now):
            now = time.time()
        attempt_no = _safe_attempts(row) + 1
        budget = self._attempt_deadline
        if deadline_seconds is not None:
            # Audit13 L3: a NaN budget silently disabled the
            # deadline (min/max with NaN); ignore non-finite.
            if _finite_number(deadline_seconds):
                budget = min(budget,
                             max(0.05, float(deadline_seconds)))
        deadline = time.monotonic() + budget
        # Audit18 platform M2: first re-read, before DNS. An
        # endpoint disabled/deleted/repointed/rotated/narrowed
        # after claim drops here without even resolving. A
        # failed re-read fails closed (drop), never sends.
        try:
            reason = self._revoked_reason(row)
        except Exception:
            reason = "delivery_no_longer_claimed"
        if reason is not None:
            return self._drop_revoked(row, now=now, reason=reason)
        body = self._rebuild_body(row)
        if body is None:
            # Config narrowed past this delivery (or payload
            # corrupt): drop it, send nothing, count no attempt.
            return self._drop_revoked(
                row, now=now, reason="revoked_by_config")
        status_code: Optional[int] = None
        error = ""
        retry_after: Optional[float] = None
        try:
            parsed = validate_webhook_url(row["ep_url"])
            if parsed.is_ip_literal:
                ips = [parsed.host]
            else:
                # Audit10 platform L1: validate ALL resolver answers
                # (bounded iteration, so a hostile/buggy resolver
                # cannot materialise an unbounded list either);
                # >MAX_DNS_ANSWERS refuses the whole delivery.
                # Audit13 L3: the ITERATION runs inside the deadline
                # call too -- a generator resolver that yields one
                # answer then sleeps used to hold deliver_due past
                # both budgets, because only the resolver call
                # itself was deadline-bounded. Answer __str__ runs
                # in there as well.
                def _resolve_all(host=parsed.host):
                    answers = self._resolver(host)
                    if isinstance(answers, (str, bytes)) \
                            or answers is None:
                        raise WebhookTransportError("dns")
                    resolved = []
                    try:
                        for answer in answers:
                            resolved.append(str(answer))
                            if len(resolved) > MAX_DNS_ANSWERS:
                                raise WebhookError(
                                    "Webhook host bahut zyada DNS jawab "
                                    "de raha hai; delivery roki gayi.",
                                    code="webhook_blocked_address")
                    except WebhookError:
                        raise
                    except Exception:
                        raise WebhookTransportError("dns") from None
                    return resolved
                ips = self._call_with_deadline(_resolve_all, deadline)
            if not ips:
                raise WebhookTransportError("dns")
            if not all(is_public_ip(ip) for ip in ips):
                # Mixed/private DNS answer: refuse the whole delivery.
                # Recorded as blocked_address, retried with backoff in
                # case DNS is fixed; never connected to.
                raise WebhookError(
                    "Webhook host private address par ja raha hai; "
                    "delivery roki gayi.",
                    code="webhook_blocked_address")
            # Audit18 platform M2: final re-read immediately
            # before signing/transport. DNS may have taken up
            # to the attempt deadline; an admin disable /
            # delete / URL-change / rotation / narrowing in
            # that window drops the delivery typed here --
            # never send to the old host with the old secret.
            # A failed re-read fails closed the same way.
            try:
                reason = self._revoked_reason(row)
            except Exception:
                reason = "delivery_no_longer_claimed"
            if reason is not None:
                return self._drop_revoked(
                    row, now=now, reason=reason)
            # Rebuild under the current hidden-column set too:
            # a column hidden while DNS ran must not ride out
            # in the body frozen before DNS (Audit4 M4 shape).
            body = self._rebuild_body(row)
            if body is None:
                return self._drop_revoked(
                    row, now=now, reason="revoked_by_config")
            secret = _secret_display(_derive_secret_bytes(
                self._server_secret, row["endpoint_id"],
                row["ep_salt"]))
            timestamp = int(now)
            headers = {
                "Content-Type": "application/json",
                "User-Agent": USER_AGENT,
                "Host": parsed.host_header,
                "X-GharBase-Event": row["event"],
                "X-GharBase-Delivery": row["id"],
                "X-GharBase-Attempt": str(attempt_no),
                "X-GharBase-Signature": sign_payload(
                    secret, body, timestamp),
            }
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WebhookTransportError("timeout")
            request = WebhookRequest(
                url=parsed.url, host=parsed.host, port=parsed.port,
                path_query=parsed.path_query,
                # All answers validated above; pin only the first
                # few for connecting (Audit10 platform L1).
                ips=tuple(ips[:MAX_PINNED_IPS]),
                headers=headers, body=body, timeout=remaining,
                deadline_monotonic=deadline)
            response = self._call_with_deadline(
                lambda: self._transport(request), deadline)
            # Audit13 L3 (same wedge class): a hostile transport
            # status (huge int) overflowed SQLite in _finish and
            # left the delivery in "sending"; only plausible HTTP
            # codes are recorded, anything else is a network error.
            if isinstance(response.status, bool) \
                    or not isinstance(response.status, int) \
                    or not 100 <= response.status <= 599:
                raise WebhookTransportError("network")
            status_code = response.status
            if 200 <= status_code < 300:
                finished = self._finish(
                    row, status="delivered",
                    status_code=status_code, error="",
                    next_attempt_at=None, now=now)
                if not finished:
                    return {"delivery_id": row["id"],
                            "status": "stale",
                            "attempt": attempt_no,
                            "status_code": status_code}
                self._audit({
                    "event": "webhook.delivery", "result": "success",
                    "outcome": "delivered",
                    "endpoint_id": row["endpoint_id"],
                    "host": row["ep_host"], "table": row["table_name"],
                    "delivery_event": row["event"],
                    "attempt": attempt_no, "status_code": status_code})
                return {"delivery_id": row["id"], "status": "delivered",
                        "attempt": attempt_no,
                        "status_code": status_code}
            error = f"http_{status_code}"
            raw_retry = (response.headers or {}).get("retry-after")
            if status_code in (429, 503) and raw_retry:
                # Audit14 L2: delay-seconds AND HTTP-date forms.
                retry_after = _parse_retry_after(raw_retry, now)
        except WebhookError as exc:
            error = exc.code
        except WebhookTransportError as exc:
            error = exc.kind
        except Exception:
            error = "network"
        if attempt_no >= MAX_ATTEMPTS:
            finished = self._finish(row, status="dead",
                                    status_code=status_code,
                                    error=error,
                                    next_attempt_at=None, now=now)
            result_status = "dead"
            next_at = None
        else:
            delay = BACKOFF_SECONDS[min(attempt_no - 1,
                                        len(BACKOFF_SECONDS) - 1)]
            # Audit13 L3: a jitter callable returning NaN crashed
            # _finish (SQLite NOT NULL on next_attempt_at) and left
            # the delivery stuck in "sending" with attempts=0;
            # inf/negative/huge/raising jitter wedged or parked it
            # likewise. Any unusable jitter falls back to the plain
            # backoff; usable values clamp to [0, 1 day].
            try:
                jittered = float(self._jitter(delay))
            except Exception:
                jittered = float(delay)
            if not math.isfinite(jittered):
                jittered = float(delay)
            delay = min(86400.0, max(0.0, jittered))
            if retry_after is not None:
                delay = max(delay, retry_after)
            next_at = now + delay
            finished = self._finish(row, status="pending",
                                    status_code=status_code,
                                    error=error,
                                    next_attempt_at=next_at, now=now)
            result_status = "pending"
        if not finished:
            # Claim was reclaimed while we ran; the newer attempt
            # owns the row. Write no audit outcome for this one.
            return {"delivery_id": row["id"], "status": "stale",
                    "attempt": attempt_no,
                    "status_code": status_code, "error": error}
        self._audit({
            "event": "webhook.delivery",
            "result": "failure" if result_status == "dead" else "retry",
            "outcome": result_status if result_status == "dead"
            else "retry",
            "next_attempt_at": _iso(next_at) if next_at else None,
            "endpoint_id": row["endpoint_id"], "host": row["ep_host"],
            "table": row["table_name"],
            "delivery_event": row["event"], "attempt": attempt_no,
            "status_code": status_code, "error": error})
        return {"delivery_id": row["id"], "status": result_status,
                "attempt": attempt_no, "status_code": status_code,
                "error": error,
                "next_attempt_at": _iso(next_at) if next_at else None}

    def deliver_one(self, delivery_id: str) -> dict:
        """Attempt one specific delivery now (admin test ping path).
        A disabled endpoint's delivery is refused, not sent."""
        self._require_enabled()
        row = self._claim(str(delivery_id), self._now())
        if row is None:
            raise WebhookNotFound("Delivery nahi mili ya chal rahi hai.")
        if not _stored_enabled(row["ep_enabled"]):
            with self._lock:
                self._conn.execute(
                    "UPDATE webhook_deliveries SET status='pending',"
                    "claimed_at=NULL WHERE id=? AND status='sending' "
                    "AND claimed_at=?",
                    (row["id"], row["claimed_at"]))
                self._conn.commit()
            self._audit({
                "event": "webhook.delivery", "result": "denied",
                "outcome": "disabled",
                "endpoint_id": row["endpoint_id"],
                "host": row["ep_host"], "table": row["table_name"],
                "delivery_event": row["event"],
                "reason": "endpoint_disabled"})
            raise WebhookError(
                "Ye webhook band hai; pehle chalu karo.",
                code="webhook_disabled")
        return self._attempt(row)

    def deliver_due(self, limit: int = 20) -> dict:
        """Attempt due deliveries (jobs worker / scheduler entry).

        Audit4 M1: bounded by elapsed time as well as count, so
        one run returns inside its budget however slow receivers
        are; the 30s scheduler drain picks up the rest."""
        # Audit13 L3: limit=NaN raised raw ValueError from int();
        # mirror list_deliveries' typed int check.
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise WebhookError("limit must be an int")
        if not self.enabled:
            return {"attempted": 0, "delivered": 0, "retry": 0,
                    "dead": 0, "disabled": True}
        summary = {"attempted": 0, "delivered": 0, "retry": 0,
                   "dead": 0, "dropped": 0, "stale": 0, "error": 0}
        run_deadline = time.monotonic() + self._deliver_budget
        for _ in range(max(1, min(int(limit), 100))):
            remaining = run_deadline - time.monotonic()
            if remaining <= 0:
                break
            row = self._claim(None, self._now())
            if row is None:
                break
            try:
                result = self._attempt(row,
                                       deadline_seconds=remaining)
            except Exception:
                # Audit5 L2: one poisoned delivery must not crash
                # the whole run; it stays 'sending' until the stale
                # claim reclaim, other deliveries still proceed.
                log.exception("webhook delivery attempt crashed "
                              "delivery=%s", row["id"])
                summary["attempted"] += 1
                summary["error"] += 1
                continue
            summary["attempted"] += 1
            if result["status"] in ("delivered", "dead", "dropped",
                                    "stale"):
                summary[result["status"]] += 1
            else:
                summary["retry"] += 1
        return summary

    # -- status -----------------------------------------------------------------
    def list_deliveries(self, endpoint_id: str,
                        limit: int = 20) -> list[dict]:
        """Recent delivery metadata only — payload bodies (row data)
        are never returned by the API."""
        # Audit8 L5: limit=NaN raised raw ValueError from min/max.
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise WebhookError("limit must be an int")
        with self._lock:
            self._get_row(endpoint_id)
            rows = self._conn.execute(
                "SELECT id,event_id,event,table_name,status,attempts,"
                "next_attempt_at,last_status_code,last_error,"
                "created_at,delivered_at FROM webhook_deliveries "
                "WHERE endpoint_id=? ORDER BY created_at DESC LIMIT ?",
                (endpoint_id, max(1, min(limit, 100)))).fetchall()
        return [{
            "id": r["id"], "event_id": r["event_id"],
            "event": r["event"], "table": r["table_name"],
            "status": r["status"], "attempts": r["attempts"],
            "next_attempt_at": _safe_iso(r["next_attempt_at"]),
            "last_status_code": r["last_status_code"],
            "last_error": r["last_error"],
            "created_at": _safe_iso(r["created_at"]),
            "delivered_at": _safe_iso(r["delivered_at"]),
        } for r in rows]

    def has_enabled_endpoints(self) -> bool:
        """Cheap publish-path check (Audit8 M6): counts() scans
        delivery statuses and must not run on every row write."""
        if not self.enabled:
            return False
        with self._lock:
            return self._conn.execute(
                "SELECT EXISTS(SELECT 1 FROM webhook_endpoints "
                "WHERE enabled=1)").fetchone()[0] == 1

    def counts(self) -> dict:
        with self._lock:
            endpoints = self._conn.execute(
                "SELECT COUNT(*) FROM webhook_endpoints").fetchone()[0]
            by_status = dict(self._conn.execute(
                "SELECT status,COUNT(*) FROM webhook_deliveries "
                "GROUP BY status").fetchall())
            outbox_bytes = self._outbox_bytes()
        return {"enabled": self.enabled, "endpoints": endpoints,
                "deliveries": by_status,
                "outbox_bytes": outbox_bytes,
                "outbox_byte_budget": self._outbox_byte_budget,
                "attempt_threads": self.attempt_thread_stats()}

    def prune(self, *, keep_delivered_days: int = 30) -> dict:
        """Drop old delivered/dead history; pending is never pruned.
        Audit4 M3: history is also capped by row count and by the
        shared outbox byte budget, not only by age."""
        # Audit7 L7: keep_delivered_days=-1 put the cutoff in the
        # future and deleted ALL history; NaN/text shapes likewise
        # must refuse, not prune.
        if not _finite_number(keep_delivered_days) \
                or not 0 <= keep_delivered_days <= 36500:
            raise WebhookError(
                "keep_delivered_days must be a finite number "
                "between 0 and 36500")
        cutoff = self._now() - keep_delivered_days * 86400
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM webhook_deliveries WHERE "
                "status IN ('delivered','dead','dropped') "
                "AND updated_at<?",
                (cutoff,))
            pruned = cur.rowcount
            pruned += self._prune_history_locked(
                byte_target=self._outbox_byte_budget,
                row_target=MAX_HISTORY_ROWS)
            self._conn.commit()
            try:
                self._conn.execute("PRAGMA incremental_vacuum(256)")
            except sqlite3.Error:
                pass
            return {"pruned": pruned}
