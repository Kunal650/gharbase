"""GharBase Python SDK — stdlib only (urllib), zero dependencies.

Wave 3 Task 20 of "10,000 Agents, Ek Cloud"; live-conformance fixed in
Wave 5 Task 35 against the canonical server (cookie session + CSRF
token on every mutation, raw-body file upload, /api/v1/events SSE,
column:op:JSON-value filters). Server contract is the source of truth.

    from gharbase_sdk import GharBaseClient

    gb = GharBaseClient("http://127.0.0.1:8765")
    gb.login("ram@example.com", "mera-lamba-password")
    page = gb.list_rows("grahak", filters=[("balance", "gte", 100)],
                        sort="-balance", limit=50)
    for row in page["rows"]:
        print(row["name"], row["balance"])
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, BinaryIO, Dict, Iterable, Iterator, List, Optional, Tuple, Union

from .errors import (
    GharBaseError, MfaRequiredError, NetworkError, ProtocolError,
    ValidationError, error_from_envelope,
)

__version__ = "0.2.0"

_TABLE_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_FILTER_OPS = {"eq", "ne", "gt", "gte", "lt", "lte", "contains", "search",
               "search_hi", "in", "is_null"}
_MAX_LIMIT = 100  # Task 12 hard clamp

#: Default cap for one buffered response body (Audit4 M6).
DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
#: Default cap for one buffered SSE line/event (Audit4 M6).
DEFAULT_MAX_SSE_EVENT_BYTES = 1024 * 1024
#: Default cap for one upload body (Audit8 L10). Matches the server
#: per-file default (10 MiB); raise it only if the server was
#: configured with a larger max_file_bytes. Checked BEFORE reading
#: the whole file into memory.
DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 * 1024
#: Default iter_rows page bound (Audit8 L10): a server returning
#: ever-incrementing cursors must not loop forever. Pass
#: max_pages=None explicitly for an unbounded iteration.
DEFAULT_MAX_PAGES = 10_000
#: Server SSE ``retry:`` hints are clamped into this range (M4).
SSE_RETRY_MIN_MS = 250
SSE_RETRY_MAX_MS = 30_000


def clamp_sse_retry(ms) -> int:
    """Clamp a server SSE retry hint to 250..30000 ms (Audit4 M4).

    Fuzz11: the hint is server-controlled; absurd shapes (None,
    text, NaN/inf, huge) clamp to the floor instead of raising
    Type/Value/OverflowError into the SSE loop. (Audit13 L8
    re-checked this: NaN/inf/text clamp, never raw. The JS SDK
    clamps non-finite hints to the ceiling instead; both are
    bounded, the floor here is the Fuzz11-recorded choice.)"""
    if isinstance(ms, bool) or not isinstance(ms, (int, float)):
        return SSE_RETRY_MIN_MS
    if isinstance(ms, float) and not math.isfinite(ms):
        return SSE_RETRY_MIN_MS
    if ms <= SSE_RETRY_MIN_MS:
        return SSE_RETRY_MIN_MS
    if ms >= SSE_RETRY_MAX_MS:
        return SSE_RETRY_MAX_MS
    return int(ms)


#: Fuzz round 30: a cap past 1 GiB is not a memory bound at all;
#: refuse it instead of silently disabling the protection.
_MAX_CAP_BYTES = 1024 * 1024 * 1024


def _check_cap(value, name) -> int:
    label = name if isinstance(name, str) and name and len(name) <= 64 \
        else "cap"
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 1 <= value <= _MAX_CAP_BYTES:
        raise ValidationError(
            f"{label} positive int (bytes) hona chahiye / "
            f"{label} must be a positive integer byte cap "
            f"(max {_MAX_CAP_BYTES})")
    return value


def _check_timeout(value, name="timeout") -> float:
    # Fuzz11: bound-compare before isfinite/float (huge int raised
    # OverflowError). A year is generous for any request timeout.
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not (0 < value <= 366 * 86400) \
            or not math.isfinite(value):
        raise ValidationError(
            f"{name} positive number hona chahiye / "
            f"{name} must be a positive finite number of seconds")
    return float(value)


def _is_loopback_host(hostname) -> bool:
    """Loopback per Audit4 M3: localhost, 127.0.0.0/8, ::1."""
    host = str(hostname).strip().lower().rstrip(".")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False



# Audit28 platform L2: wildcard-DNS names embedding a
# private IP (127.0.0.1.sslip.io, 127-0-0-1.nip.io) and
# loopback/router resolver hosts refuse at config time,
# like webhooks; a public embedded IP stays legal.
_RESOLVER_HOSTS = ("traefik.me", "local.gd",
                   "routerlogin.net", "tplinkwifi.net",
                   # Audit29 L2: DDNS/tunnel suffixes and
                   # the GCP metadata alias refuse too.
                   "metadata.goog",
                   "duckdns.org", "no-ip.org", "no-ip.com",
                   "no-ip.biz", "no-ip.info", "dynu.net",
                   "afraid.org", "mooo.com", "chickenkiller.com",
                   "strangled.net", "ignorelist.com", "ngrok-free.app",
                   "ngrok.io", "ngrok.app", "trycloudflare.com",
                   "loca.lt", "localtunnel.me", "serveo.net",
                   "pagekite.me", "bore.pub", "localhost.run",
                   "zrok.io", "fuf.me", "ddns.net",
                   "dyndns.org", "changeip.com",
                   # Audit30 L2: next DDNS/tunnel suffixes
                   # and metadata.* hostnames (SDK LAN
                   # names .local/.test/.example/.invalid
                   # stay deliberate for self-hosting).
                   "ddnsfree.com", "dynu.com", "dyn.com", "dyndns.com", "noip.com", "dnsdynamic.org",
                   "zoneedit.com", "dnsmadeeasy.com", "cloudns.net", "he.net", "dynv6.net", "ipv64.net",
                   "desec.io", "cfargotunnel.com", "tunnel.pyjam.as", "pyjam.as", "expose.dev", "sharedwithexpose.com",
                   "instatunnel.my", "tunnelmole.net", "tunnelmole.com", "pinggy.link", "pinggy.io", "ssh-j.com",
                   "localhost.direct", "localtest.me", "lvh.me", "vcap.me", "metadata.server", "metadata.host",
                   "metadata.ad", "metadata.dc", "metadata.site", "metadata.google.com", "metadata.azure.internal", "metadata.local",
                   "metadata.internal", "metadata.corp", "metadata.lan", "metadata.home", "metadata.private", "instance-data",
                   "instance-data.ec2.internal", "compute-metadata", "computemetadata", "metadata.google.internal", "metadata.exchange",
                   # Audit31 L2: next service suffixes, legacy DynDNS/DDNS/tunnel suffixes and metadata hostnames (gaming/brand final labels zoom/teams/webex/whereby/gather/spatial/vrchat/roblox/minecraft/steam/battle/blizzard/riot/valorant and SDK LAN .localdomain/home.arpa stay deliberate legal).
                   "cloudflareaccess.com", "ngrok-free.dev", "telebit.io", "telebit.cloud", "ts.net",
                   "netbird.io", "zerotier.com", "husarnet.com", "outray.dev", "no-ip.net",
                   "dyndns-home.com", "dyndns-office.com", "dyndns-remote.com", "dyndns-server.com",
                   "dyndns-web.com", "dyndns-wiki.com", "dyndns-blog.com", "dyndns-at-home.com",
                   "dyndns-at-work.com", "dyndns-pics.com", "dyndns-ip.com", "dyndns.info", "dyndns.tv",
                   "dyndns.ws", "dyndns.name", "dyndns.mobi", "dyndns.cc", "dyndns.pro", "dyndns.biz",
                   "dyndns.us", "homeip.net", "homelinux.com", "homelinux.net", "homelinux.org",
                   "dnsalias.com", "dnsalias.net", "dnsalias.org", "dnsdojo.com", "dontexist.com",
                   "dontexist.net", "doomdns.com", "getmyip.com", "gotdns.com", "hobby-site.com",
                   "homeftp.net", "homeunix.com", "is-a-geek.com", "is-a-chef.com", "is-an-engineer.com",
                   "is-a-linux-user.org", "kicks-ass.net", "mine.nu", "selfip.com", "selfip.net",
                   "servebbs.com", "serveftp.net", "servegame.org", "servehttp.com", "serveirc.com",
                   "servemp3.com", "servep2p.com", "servepics.com", "servequake.com", "serveusers.com",
                   "simple-url.com", "thruhere.net", "freeddns.org", "ddns.me", "dynu.org", "changeip.net",
                   "changeip.org", "dnsdynamic.net", "zoneedit.net", "cloudns.org", "metadata.azure.com",
                   "imds.azure.com", "instance-metadata", "instance-metadata.internal", "cloud-metadata",
                   "cloud-metadata.internal", "openstack-metadata", "metadata-service",
                   "metadata-service.internal", "instance-data-compute", "metadata-compute",
                   "compute-metadata.internal", "metadata.ec2.internal", "metadata.aws.internal",
                   "metadata.gcp.internal", "metadata.openstack.internal", "metadata.alibaba.internal",
                   "metadata.oracle.internal", "metadata.oci.internal", "metadata.compute.internal",
                   "imds.local", "imds.internal", "imds.corp", "imds.lan", "metadata2.google.internal",
                   # Audit32 L2: next service/device suffixes, router/NAS/No-IP-legacy DDNS + tunnel suffixes, metadata.google/metadata.<cloud>.com + metadata.openstack.org (CMS/brand final labels appwrite/pocketbase/directus/strapi/keystone/sanity/contentful/wordpress/drupal/joomla/magento/shopify/woocommerce/prestashop/opencart and SDK LAN .localdomain/home.arpa/.example/private IPs stay deliberate legal).
                   "ddnss.de", "hopto.org", "zapto.org", "sytes.net", "myftp.org", "myvnc.com",
                   "dlinkddns.com", "tplinkdns.com", "asuscomm.com", "mynetgear.com",
                   "synology.me", "quickconnect.to", "myqnapcloud.com", "qnapcloud.com",
                   "wd2go.com", "mycloud.com", "ngrok.dev", "netbird.cloud", "zerotier.one",
                   "twingate.com", "tailscale.com", "tailscale.net", "headscale.net",
                   "metadata.google", "metadata.aliyun.com", "metadata.alibabacloud.com",
                   "metadata.tencent.com", "metadata.baidu.com", "metadata.huawei.com",
                   "metadata.digitalocean.com", "metadata.linode.com", "metadata.vultr.com",
                   "metadata.hetzner.com", "metadata.ovh.com", "metadata.scaleway.com",
                   "metadata.upcloud.com", "metadata.oraclecloud.com", "metadata.ibm.com",
                   "metadata.sap.com", "metadata.vmware.com", "metadata.nutanix.com",
                   "metadata.openstack.org", "ec2-metadata", "ecs-metadata", "task-metadata",
                   "container-metadata", "metadata.ecs.internal", "metadata.aks.internal",
                   "metadata.gke.internal", "metadata.eks.internal", "imds.azure.internal",
                   # Audit33 L2: next service/device suffixes, FreeDNS/No-IP-legacy/Dynu DDNS + tunnel suffixes (plex.direct incl. embedded-IP forms), metadata.<cloud>.com + metadata.aws/ec2/oci (CMS/brand final labels ghost/hugo/jekyll/gatsby/nextjs/nuxt/svelte/astro/eleventy/hexo/pelican/mkdocs/docusaurus/gitbook/mediawiki/dokuwiki/bookstack/outline/wikijs/xwiki/redmine/mantis/bugzilla/xiaomi/daikin/mitsubishi/panasonic/toshiba/sharp/hitachi/fujitsu/gree/midea/bosch/siemens/miele/electrolux/frigidaire/kenmore/haier/hisense, zoom/webex/whereby and SDK LAN .example lookalikes/private metadata IPs stay deliberate legal; example.com stays legal).
                   "crabdance.com", "twilightparadox.com", "theworkpc.com", "serveftp.com",
                   "servegame.com", "serveminecraft.net", "serveblog.net", "servecool.com",
                   "servebeer.com", "dynns.com", "dynns.org", "dynns.net", "tunnelto.dev",
                   "dataplicity.com", "remote.it", "balena-cloud.com", "openziti.io",
                   "netfoundry.io", "plex.direct", "ddns.org", "ddns.info", "ddns.biz", "ddns.us",
                   "ddns.eu", "ddns.de", "metadata.oci.oraclecloud.com", "metadata.oracle.com",
                   "metadata.ibmcloud.com", "metadata.bluemix.net", "metadata.softlayer.com",
                   "metadata.rackspace.com", "metadata.rackspacecloud.com", "metadata.akamai.com",
                   "metadata.ovhcloud.com", "metadata.exoscale.com", "metadata.exoscale.ch",
                   "metadata.cloudscale.ch", "metadata.infomaniak.com", "metadata.hostinger.com",
                   "metadata.namecheap.com", "metadata.godaddy.com", "metadata.aws",
                   "metadata.ec2", "metadata.oci",
                   # Audit34 L2: next service/device suffixes, DDNS/tunnel names, metadata.<cloud>.com + metadata.<svc>.{cloud,server,host,ad,dc,site}, localho.st embedded-IP (CMS/productivity + appliance final labels wordpress..smartsheet/whirlpool..youview, deliberate-legal public hosting run.app/vercel.app-class and SDK LAN names stay legal; example.com stays legal).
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
                   "dyndns-free.com", "dyndns-mail.com", "noip.me", "dedyn.io", "dynamic-dns.net",
                   "ddns.mobi", "ddns.name", "ddns.cc", "ddns.tv", "ddns.ws", "dynu.biz",
                   "dynu.info", "dynu.us", "dynu.eu", "dynu.de", "dynu.ca", "dynu.me", "dynu.tv",
                   "dynu.ws", "dynu.mobi", "dynu.name", "dynu.cc", "devtunnels.ms", "tunnels.dev",
                   "openvpn.net", "openvpn.cloud", "twingate.io", "zscaler.net", "zscaler.com",
                   "netskope.com", "cloudflare-gateway.com", "warp.plus", "lndo.site", "ddev.site",
                   "localho.st", "metadata.contabo.com", "metadata.ionos.com", "metadata.civo.com",
                   "metadata.kamatera.com", "metadata.hostwinds.com", "metadata.greencloud.com",
                   "metadata.racknerd.com", "metadata.buyvm.com", "metadata.virmach.com",
                   "metadata.netcup.com", "metadata.hosthatch.com", "metadata.servarica.com",
                   "metadata.crunchbits.com", "metadata.terrahost.com", "metadata.clouvider.com",
                   "metadata.alexhost.com", "metadata.flokinet.com", "metadata.orangewebsite.com",
                   "metadata.gcp.cloud", "metadata.gcp.server", "metadata.gcp.host",
                   "metadata.gcp.ad", "metadata.gcp.dc", "metadata.gcp.site",
                   "metadata.google.cloud", "metadata.google.server", "metadata.google.host",
                   "metadata.google.ad", "metadata.google.dc", "metadata.google.site",
                   "metadata.aws.cloud", "metadata.aws.server", "metadata.aws.host",
                   "metadata.aws.ad", "metadata.aws.dc", "metadata.aws.site", "metadata.ec2.cloud",
                   "metadata.ec2.server", "metadata.ec2.host", "metadata.ec2.ad",
                   "metadata.ec2.dc", "metadata.ec2.site", "metadata.azure.cloud",
                   "metadata.azure.server", "metadata.azure.host", "metadata.azure.ad",
                   "metadata.azure.dc", "metadata.azure.site", "metadata.oci.cloud",
                   "metadata.oci.server", "metadata.oci.host", "metadata.oci.ad",
                   "metadata.oci.dc", "metadata.oci.site", "metadata.oracle.cloud",
                   "metadata.oracle.server", "metadata.oracle.host", "metadata.oracle.ad",
                   "metadata.oracle.dc", "metadata.oracle.site", "metadata.ibm.cloud",
                   "metadata.ibm.server", "metadata.ibm.host", "metadata.ibm.ad",
                   "metadata.ibm.dc", "metadata.ibm.site", "metadata.alibaba.cloud",
                   "metadata.alibaba.server", "metadata.alibaba.host", "metadata.alibaba.ad",
                   "metadata.alibaba.dc", "metadata.alibaba.site", "metadata.aliyun.cloud",
                   "metadata.aliyun.server", "metadata.aliyun.host", "metadata.aliyun.ad",
                   "metadata.aliyun.dc", "metadata.aliyun.site", "metadata.tencent.cloud",
                   "metadata.tencent.server", "metadata.tencent.host", "metadata.tencent.ad",
                   "metadata.tencent.dc", "metadata.tencent.site", "metadata.baidu.cloud",
                   "metadata.baidu.server", "metadata.baidu.host", "metadata.baidu.ad",
                   "metadata.baidu.dc", "metadata.baidu.site", "metadata.volcengine.cloud",
                   "metadata.volcengine.server", "metadata.volcengine.host",
                   "metadata.volcengine.ad", "metadata.volcengine.dc", "metadata.volcengine.site",
                   "metadata.huawei.cloud", "metadata.huawei.server", "metadata.huawei.host",
                   "metadata.huawei.ad", "metadata.huawei.dc", "metadata.huawei.site",
                   "metadata.openstack.cloud", "metadata.openstack.server",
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
                   # Audit35 L2 resolver/DDNS/metadata (appliance bosch/panasonic/toshiba/hitachi + public hosting stay legal).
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
                   # Audit36 L2 resolver/DDNS/metadata + fritz.box.
                   "no-ip.us", "no-ip.eu", "no-ip.de", "no-ip.ca", "no-ip.me", "no-ip.tv",
                   "feste-ip.net", "spdns.de", "goip.de", "selfhost.de", "twodns.de",
                   "ddns-home.de", "myfritz.net", "banyan.com", "perimeter81.com",
                   "catonetworks.com", "aryaka.com", "cradlepoint.com", "peplink.com",
                   "teltonika.com", "digi.com", "lantronix.com", "moxa.com", "advantech.com",
                   "siemens.com", "rockwell.com", "schneider.com", "abb.com", "duckdns.net",
                   "localtunnel.net", "pagekite.net", "inlets.net", "frp.io", "nps.io",
                   "devtunnels.dev", "lhr.life", "netmaker.io", "nebula.io", "defined.net",
                   "firezone.dev", "wireguard.io", "openvpn.io", "pritunl.io", "outline.io",
                   "shadowsocks.io", "v2ray.io", "fritz.box", "metadata.hostinger.com",
                   "metadata.hostinger.cloud", "metadata.hostinger.server",
                   "metadata.bluehost.com", "metadata.bluehost.cloud",
                   "metadata.bluehost.server", "metadata.godaddy.com",
                   "metadata.godaddy.cloud", "metadata.godaddy.server",
                   "metadata.namecheap.com", "metadata.namecheap.cloud",
                   "metadata.namecheap.server", "metadata.dreamhost.com",
                   "metadata.dreamhost.cloud", "metadata.dreamhost.server",
                   "metadata.siteground.com", "metadata.siteground.cloud",
                   "metadata.siteground.server", "metadata.a2hosting.com",
                   "metadata.a2hosting.cloud", "metadata.a2hosting.server",
                   "metadata.inmotion.com", "metadata.inmotion.cloud",
                   "metadata.inmotion.server", "metadata.greengeeks.com",
                   "metadata.greengeeks.cloud", "metadata.greengeeks.server",
                   "metadata.hostgator.com", "metadata.hostgator.cloud",
                   "metadata.hostgator.server", "metadata.liquidweb.com",
                   "metadata.liquidweb.cloud", "metadata.liquidweb.server",
                   "metadata.wpengine.com", "metadata.wpengine.cloud",
                   "metadata.wpengine.server", "metadata.kinsta.com", "metadata.kinsta.cloud",
                   "metadata.kinsta.server", "metadata.pantheon.com",
                   "metadata.pantheon.cloud", "metadata.pantheon.server",
                   "metadata.platformsh.com", "metadata.platformsh.cloud",
                   "metadata.platformsh.server", "metadata.acquia.com",
                   "metadata.acquia.cloud", "metadata.acquia.server", "metadata.heroku.com",
                   "metadata.heroku.cloud", "metadata.heroku.server", "metadata.render.com",
                   "metadata.render.cloud", "metadata.render.server", "metadata.railway.com",
                   "metadata.railway.cloud", "metadata.railway.server", "metadata.flyio.com",
                   "metadata.flyio.cloud", "metadata.flyio.server", "metadata.deno.com",
                   "metadata.deno.cloud", "metadata.deno.server", "metadata.netlify.com",
                   "metadata.netlify.cloud", "metadata.netlify.server", "metadata.vercel.com",
                   "metadata.vercel.cloud", "metadata.vercel.server", "metadata.surge.com",
                   "metadata.surge.cloud", "metadata.surge.server", "metadata.firebase.com",
                   "metadata.firebase.cloud", "metadata.firebase.server",
                   "metadata.supabase.com", "metadata.supabase.cloud",
                   "metadata.supabase.server", "metadata.planetscale.com",
                   "metadata.planetscale.cloud", "metadata.planetscale.server",
                   "metadata.neon.com", "metadata.neon.cloud", "metadata.neon.server",
                   "metadata.turso.com", "metadata.turso.cloud", "metadata.turso.server",
                   "metadata.upstash.com", "metadata.upstash.cloud", "metadata.upstash.server",
                   "metadata.cockroach.com", "metadata.cockroach.cloud",
                   "metadata.cockroach.server", "metadata.yugabyte.com",
                   "metadata.yugabyte.cloud", "metadata.yugabyte.server", "metadata.tidb.com",
                   "metadata.tidb.cloud", "metadata.tidb.server", "metadata.singlestore.com",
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


_EMBEDDED_NUMERIC_RE = re.compile(r"0x[0-9a-f]+|[0-9]+\Z")


def _embedded_private_host(host: str) -> bool:
    dns = host.lower().removesuffix(".")
    if any(dns == name or dns.endswith("." + name)
           for name in _RESOLVER_HOSTS):
        return True
    for suffix in (".sslip.io", ".nip.io", ".xip.io"):
        if not dns.endswith(suffix):
            continue
        # Audit30 L2: suffix-label spellings
        # (127.0.0.1.app.sslip.io, 127-0-0-1-app.sslip.io)
        # embed the same address; see webhooks.
        tokens = re.split(r"[.-]", dns[:-len(suffix)])
        runs, current = [], []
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
            # Audit32 L2: bare wildcard-DNS name with no
            # numeric token (x.sslip.io) refuses; a lone
            # short number before a word stays legal.
            return not runs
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
            return True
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
        return not ipaddress.IPv4Address(packed).is_global
    return False


def _parse_base_url(base_url):
    """Validate base_url (Audit4 M3); return (origin, scheme, host).

    Must be an http(s) ORIGIN: host present, no userinfo, no query,
    no fragment, path empty or "/" only. Plain http is refused for
    non-loopback hosts. Errors never echo the raw value, so
    userinfo can never leak into logs/repr.
    """
    def bad(why):
        return ValidationError(
            f"base_url sahi nahi hai ({why}) / base_url must be an "
            f"http(s) origin like 'https://example.com' or "
            f"'http://127.0.0.1:8765' — no userinfo, query, "
            f"fragment or path")
    if not isinstance(base_url, str) or not base_url:
        raise bad("string chahiye")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f
           for ch in base_url) or "\\" in base_url:
        raise bad("whitespace/control/backslash")
    if "?" in base_url or "#" in base_url:
        raise bad("query/fragment nahi chalega")
    parsed = urllib.parse.urlsplit(base_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise bad("sirf http/https chalega")
    if "@" in parsed.netloc or parsed.username or parsed.password:
        raise bad("userinfo (user:password@) nahi chalega")
    try:
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise bad("host/port sahi nahi hai") from None
    if not host:
        raise bad("host khali hai")
    if "%" in host:
        raise bad("host sahi nahi hai")
    # Audit15 platform L5: nonsense shapes both SDKs accepted --
    # port 0 (never connectable), underscore host (not a DNS
    # name), trailing double dot. Refuse typed at construction.
    if port == 0:
        raise bad("port 0 nahi chalega")
    if "_" in host:
        raise bad("host me underscore nahi chalega")
    if host.endswith(".."):
        raise bad("host sahi nahi hai")
    # Audit21 platform M2: judge the Kelvin sign on the raw
    # authority -- urlsplit's hostname case-folds it to
    # plain ASCII "k" (a different domain) before the
    # non-ASCII check below can see it, so credentials/API
    # key went to k.example.com. Capital sigma folds to
    # sigma (unambiguous, stays legit); a literal final
    # sigma is a deviation character and refuses below.
    if "\u212a" in parsed.netloc:
        raise bad("host ke is akshar ka punycode (xn--) roop "
                  "likho; ye spelling dusre domain par ja "
                  "sakti hai")
    # Audit27 platform M2: NFKC-variant letters inside an
    # IDN label (fullwidth/circled/math/ligature/modifier
    # spellings of a plain letter, micro sign, Ohm/
    # Angstrom signs, degree-C/F) collapse onto the plain
    # domain when the label also carries a real IDN
    # character, so the encoded form is xn-- and the
    # check below passed. Judge the mapping on the RAW
    # authority (hostname already case-folds Ohm to omega
    # and Angstrom to a-ring): a non-ASCII character
    # whose NFKC form differs from itself refuses typed
    # (write the xn-- form; Ohm/Angstrom are canonical
    # singletons, so canonical equivalence alone would
    # pass them). Legit
    # IDN letters are NFKC-stable, decomposed sequences
    # pass per-character, ASCII/xn-- unaffected.
    _raw_host27 = parsed.netloc
    if not _raw_host27.startswith("["):
        _raw_host27 = _raw_host27.split(":")[0]
        if any(ord(ch) > 0x7f
               and unicodedata.normalize("NFKC", ch) != ch
               for ch in _raw_host27):
            raise bad("host ke is akshar ka punycode (xn--) "
                      "roop likho; ye spelling dusre domain "
                      "par ja sakti hai")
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
            # Audit34 platform L6: next IDNA sweep --
            # Arabic Supplement/Samaritan/Mandaic RTL
            # letters (U+0757/U+0767/U+0777/U+0807/
            # U+0847 class) beside an LTR letter, and
            # newest-script tail codepoints (Sunuwar
            # U+11C37/U+11C47, Todhri U+105F7, Garay
            # U+10D97-U+10DE7, Tulu-Tigalari U+119E7/
            # U+119F7, Tai Yo U+1E6F7 class), were
            # accepted here and refused by the JS SDK
            # (UTS46). The tails are unassigned (Cn)
            # in this Python's Unicode table and the
            # RTL letters fail the IDNA bidi rule
            # beside any LTR letter, not only ASCII:
            # refuse both classes typed; the xn--
            # form and pure-RTL labels stay legal.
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
                    # Audit29 L3 ancient-RTL/Cyrillic-Ext-C/
                    # Mende typed labels (xn-- still works).
                    or 0x1C80 <= ord(ch) <= 0x1C8F
                    or 0x10800 <= ord(ch) <= 0x1093F
                    or 0x10980 <= ord(ch) <= 0x10AFF
                    or 0x10B00 <= ord(ch) <= 0x10BAF
                    or 0x10C00 <= ord(ch) <= 0x10C4F
                    or 0x10E80 <= ord(ch) <= 0x10EBF
                    or 0x10F00 <= ord(ch) <= 0x10F6F
                    or 0x10FB0 <= ord(ch) <= 0x10FFF
                    or 0x1E800 <= ord(ch) <= 0x1E8DF
                    # Audit31 L6: Hanifi Rohingya JS (UTS46)
                    # refuses typed; refuse here too.
                    or 0x10D00 <= ord(ch) <= 0x10D8F
                    # Audit32 L6: Devanagari Ext-B / Gurung
                    # Khema / Sidetic / Beria Erfe / Khitan
                    # Small (JS refuses or case-folds to a
                    # different domain; refuse typed).
                    or 0x11B60 <= ord(ch) <= 0x11B8F
                    or 0x16100 <= ord(ch) <= 0x1613F
                    or 0x10940 <= ord(ch) <= 0x1097F
                    or 0x16EA0 <= ord(ch) <= 0x16EDF
                    or 0x18B00 <= ord(ch) <= 0x18DFF
                    # Audit33 L6: Arabic U+0620, NKo tail,
                    # newest-script tails (JS UTS46 refuses
                    # typed; refuse here too, xn-- works).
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
                    # Audit32 L6: Devanagari Ext-B / Gurung
                    # Khema / Sidetic / Beria Erfe / Khitan
                    # Small (JS refuses or case-folds to a
                    # different domain; refuse typed).
                    or 0x11B60 <= ord(ch) <= 0x11B8F
                    or 0x16100 <= ord(ch) <= 0x1613F
                    or 0x10940 <= ord(ch) <= 0x1097F
                    or 0x16EA0 <= ord(ch) <= 0x16EDF
                    or 0x18B00 <= ord(ch) <= 0x18DFF
                    # Audit33 L6: Arabic U+0620, NKo tail,
                    # newest-script tails (JS UTS46 refuses
                    # typed; refuse here too, xn-- works).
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
                raise bad("host ke is akshar ka punycode (xn--) "
                          "roop likho; ye spelling dusre domain "
                          "par ja sakti hai")
    if ":" not in host:
        # Audit28 platform L2: LDH label validation and
        # unicode-digit final labels. ASCII punctuation
        # in a label (x.a!b, x.+, x.1,000) is not a DNS
        # name, and an all-Nd final label (x.\u0661\u0662\u0663,
        # x.\u0967\u0968\u0969) is a numeric TLD spelling
        # however it punycodes; IDN labels with letters
        # (münchen.de, example.\u092d\u093e\u0930\u0924) stay legal.
        _raw_labels28 = host.removesuffix(".").split(".")
        if any(ord(ch) < 0x80
               and not (ch.isalnum() or ch == "-")
               for label in _raw_labels28 for ch in label):
            raise bad("host sahi nahi hai")
        _is_ip28 = False
        try:
            ipaddress.ip_address(host.removesuffix("."))
            _is_ip28 = True
        except ValueError:
            pass
        if not _is_ip28 and _raw_labels28 \
                and _raw_labels28[-1] and all(
                unicodedata.category(ch) == "Nd"
                for ch in _raw_labels28[-1]):
            raise bad("host sahi nahi hai")
    if not host.isascii():
        # Audit15 L5: IDN origin punycoded like the JS SDK
        # (münchen.de -> xn--mnchen-3ya.de) instead of keeping a
        # verbatim origin that fails later at connect/header
        # encoding. Stdlib idna codec; refusal stays typed.
        # Audit21 platform M2: that codec is IDNA2003 with
        # transitional mapping -- sharp s to "ss", final
        # sigma to sigma, ZWJ/ZWNJ dropped, ligature/
        # fullwidth labels NFKC-mapped onto plain ASCII --
        # so faß.example.com silently became the DIFFERENT
        # fass.example.com (JS SDK: xn--fa-hia). Fail closed
        # like webhooks/proxy (Audit20 M2) instead of
        # guessing the UTS46 non-transitional spelling:
        # deviation characters refuse whole, and a non-ASCII
        # label that does not encode to punycode (xn--)
        # refuses -- write the xn-- form (or the plain
        # ASCII domain, if that is really the one meant).
        # Legit IDN labels still encode to xn--.
        # Audit22 platform L2: nameprep-ignored chars
        # (soft hyphen U+00AD, CGJ U+034F, U+1806,
        # U+200B, U+2060, U+FEFF) drop out of a label
        # that still encodes to xn--, silently sending
        # credentials to the collapsed domain; refuse
        # them with the deviation set. Audit24 M3:
        # U+180B-180D/180F, U+17B4/17B5, U+2066-206F,
        # variation selectors and U+061C join the set
        # (JS SDK parity).
        if any(ch in host
               for ch in "\u00df\u03c2\u200c\u200d\u00ad\u034f\u1806\u200b\u2060\ufeff" + "\u061c\u17b4\u17b5\u180b\u180c\u180d\u180f" + "".join(chr(c) for c in range(0x2066, 0x2070)) + "".join(chr(c) for c in range(0xFE00, 0xFE10))) \
                or any(0xE0100 <= ord(ch) <= 0xE01EF
                       for ch in host):
            raise bad("host ke is akshar ka punycode (xn--) "
                      "roop likho; ye spelling dusre domain "
                      "par ja sakti hai")
        trailing_dot = host.endswith(".")
        labels = host.removesuffix(".").split(".")
        ascii_labels = []
        for label in labels:
            try:
                ascii_label = label.encode("idna").decode(
                    "ascii")
            except (UnicodeError, ValueError):
                raise bad("host sahi nahi hai") from None
            if not label.isascii() \
                    and not ascii_label.startswith("xn--"):
                raise bad("host ke is hisse ka punycode "
                          "(xn--) roop likho; ye spelling "
                          "dusre domain par ja sakti hai")
            ascii_labels.append(ascii_label)
        host = ".".join(ascii_labels)
        if trailing_dot:
            host += "."
    if parsed.path.strip("/"):
        raise bad("path nahi chalega")
    # Fuzz round 37 (Task 532): a 50k-char host was accepted
    # whole over https and echoed twice into the plain-http
    # refusal (100k error). DNS names are bounded: total
    # <=253, each label 1..63, no leading/trailing hyphen.
    # IPv6 literals (colon) are not DNS names; skip them.
    if ":" not in host:
        dns = host.removesuffix(".")
        labels = dns.split(".")
        if len(dns) > 253 or any(
                not label or len(label) > 63
                or label.startswith("-") or label.endswith("-")
                for label in labels):
            raise bad("host sahi nahi hai")
        # Audit25 platform L7: numeric final label is not a
        # DNS TLD (example.123; JS refuses it). A valid IPv4
        # literal stays legal.
        # Audit27 platform L2: canonical IPv4 only -- a
        # leading-zero/octal/hex/binary/scientific spelling
        # (0177.0.0.1, 0x7f.1, 127.1) is refused, never
        # reinterpreted by a resolver. Single-label numeric
        # spellings (0b1111111, 1e3) refuse the same way.
        is_ipv4 = len(labels) == 4 and all(
            label.isascii() and label.isdigit()
            and int(label) <= 255
            and (len(label) == 1 or not label.startswith("0"))
            for label in labels)
        _numeric_label = re.compile(
            r"(?:0x[0-9a-f]*|0b[01]*|0o[0-7]*|00x[0-9a-f]+"
            r"|\+[0-9]+|[0-9]+(?:e[+-]?[0-9]*)?)\Z",
            re.IGNORECASE)
        if not is_ipv4 and all(
                _numeric_label.match(label)
                for label in labels):
            raise bad("host sahi nahi hai")
        # Audit26 platform L3: hex-numeric final label
        # (example.0x7f) and alternative-root suffixes
        # (.gnu/.zkey/.bazar/.coin/.emc/.lib/.ncp/.root)
        # refuse too, like webhooks. (.local LAN names
        # stay legal; only alternative roots refuse.)
        # Audit27 platform L2: next alternative roots and
        # binary/octal/scientific/plus final labels.
        last_label = labels[-1].lower()
        if not is_ipv4 and labels[-1].isascii() and (
                _numeric_label.match(last_label)
                or last_label in ("gnu", "zkey", "bazar",
                                  "coin", "emc", "lib",
                                  "ncp", "root", "tor", "freenet", "ipfs", "p2p", "web3", "nft", "x", "dao", "blockchain", "bitcoin", "sol", "hns", "kred", "luxe", "bbs", "chan", "cyb", "epic", "fur", "geek", "gopher", "indy", "libre", "micro", "neo", "null", "o", "oss", "oz", "parody", "pirate", "ti", "uu", "ku", "te", "velo", "dns", "glue", "onion-service", "hidden-service", "i2p-service", "garlic", "meshnet", "yggdrasil", "cjdns", "hyperboria", "dn42", "chaosnet", "uucp", "bitnet",
                                  # Audit28 L2 next roots/services.
                                  "mesh", "ygg", "chaos", "earn",
                                  "pod", "node", "namespace",
                                  "cluster", "svc", "k8s",
                                  "kubernetes", "mesos", "nomad",
                                  "vault", "etcd", "zookeeper",
                                  "rabbitmq", "kafka", "redis",
                                  "postgres", "mysql", "mongo",
                                  "elasticsearch",
                                  # Audit29 L2 next roots/services
                                  # (.ar/.box real roots stay legal).
                                  "avax", "bnb", "matic", "polygon", "arb",
                                  "base", "sui", "apt", "near", "dot", "ksm",
                                  "atom", "osmo", "inj", "sei", "tia",
                                  "hbar", "algo", "xtz", "tezos", "flow",
                                  "icp", "kas", "ton", "trx", "xrp", "doge",
                                  "ltc", "bch", "zec", "xmr", "dash", "fil",
                                  "storj", "sia", "lokinet", "loki", "snode",
                                  "oxen", "hyphanet", "retroshare",
                                  "tribler", "ipns", "libp2p", "multiaddr",
                                  "peer", "dweb", "dat", "hyper", "ssb",
                                  "scuttlebutt", "nostr", "npub", "relay",
                                  "matrix", "mastodon", "fediverse",
                                  "activitypub", "atproto", "bsky",
                                  "bluesky", "deployment", "ingress",
                                  "endpoint", "configmap", "statefulset",
                                  "daemonset", "replicaset", "cronjob",
                                  "container", "sidecar", "istio", "envoy",
                                  "linkerd", "memcached", "nats", "pulsar",
                                  "activemq", "artemis", "cassandra",
                                  "scylla", "couchdb", "couchbase", "neo4j",
                                  "arangodb", "influxdb", "clickhouse",
                                  "duckdb", "sqlite", "mariadb", "percona",
                                  "oracle", "sqlserver", "mssql", "db2",
                                  "sybase", "informix", "firebird",
                                  "telekom", "vodafone", "airtel", "jio",
                                  "bsnl", "tplink", "dlink", "netgear",
                                  "asus", "linksys", "zyxel", "mikrotik",
                                  "ubiquiti", "unifi", "openwrt", "pfsense",
                                  "opnsense", "synology", "qnap", "mycloud",
                                  "seagate", "buffalo", "drobo",
                                  # Audit30 L2 next roots/
                                  # services (real .sky/.ee/
                                  # .orange/.site/.vet/.sc/
                                  # .aws/.sites/.etc/.ad and
                                  # public .three/.o2/.tim/
                                  # .act/.den/.dc/.exchange/
                                  # .mail/.fly/.render/.pages
                                  # stay legal).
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
                                  # Audit31 L2 service suffixes.
                                  "wpad", "isatap", "broadcasthost", "teredo", "6to4", "nat64", "dns64",
                                  "dhcp", "bootp", "pxe", "tftp", "nfs", "smb", "cifs", "afp", "webdav",
                                  "caldav", "carddav", "ldap", "ldaps", "kerberos", "radius", "tacacs",
                                  "snmp", "syslog", "ntp", "mdns", "llmnr", "netbios", "wins", "samba",
                                  "cups", "ipp", "airprint", "chromecast", "airplay", "dlna", "upnp", "ssdp",
                                  "zigbee", "zwave", "matter", "homekit", "alexa", "smartthings", "hubitat",
                                  "homeassistant", "hass", "openhab", "domoticz", "pihole", "adguard",
                                  "unbound", "powerdns", "adhoc", "dht", "bittorrent", "hypercore",
                                  "element", "signal", "telegram", "whatsapp", "threema", "briar", "session",
                                  "simplex", "tox", "jami", "bigbluebutton", "fidonet", "gemini", "spartan",
                                  "nex", "finger", "whois", "daytime", "chargen", "echo", "discard", "quote",
                                  "systat", "netstat", "systat2", "time2",
                                  # Audit32 L2 service/device suffixes.
                                  "lpd", "printer", "scanner", "fax", "voip", "sips", "h323",
                                  "mgcp", "rtp", "srtp", "turn", "stun", "ice", "dtls", "quic",
                                  "capnp", "msgpack", "bson", "cbor", "soap", "websocket",
                                  "socketio", "postgresql", "mongodb", "duplicati", "restic",
                                  "borg", "rsync", "rclone", "minio", "ceph", "gluster", "iscsi",
                                  "esphome", "tasmota", "shelly", "sonoff", "tuya", "smartlife",
                                  "yeelight", "lifx", "nanoleaf", "govee", "wiz", "hue", "tradfri",
                                  "ring", "nest", "arlo", "wyze", "blink", "eufy", "reolink",
                                  "hikvision", "dahua", "axis", "frigate", "blueiris",
                                  "zoneminder", "motioneye", "shinobi", "scrypted", "homebridge",
                                  "hoobs", "hyperion", "wled", "ledfx", "xlights", "falcon",
                                  "kulp",
                                  # Audit33 L2 service/device suffixes (+i2p parity).
                                  "snmptrap", "cast", "miracast", "bluetooth", "thread", "ifttt",
                                  "zapier", "nodered", "jeedom", "fhem", "iobroker", "technitium",
                                  "blocky", "dnsmasq", "squid", "privoxy", "jabber", "irc", "znc",
                                  "mumble", "murmur", "teamspeak", "mattermost", "rocket", "zulip",
                                  "bacnet", "modbus", "opcua", "profinet", "ethercat", "canopen",
                                  "knx", "dali", "enocean", "insteon", "lutron", "crestron",
                                  "control4", "aqara", "mijia", "roomba", "irobot", "ecovacs",
                                  "roborock", "dreame", "lockly", "august", "schlage", "kwikset",
                                  "ultraloq", "ecobee", "honeywell", "sensi", "emerson", "venstar",
                                  "aprilaire", "carrier", "trane", "lennox", "goodman", "rheem",
                                  "york", "asustor", "terramaster", "lacie", "sandisk", "kingston",
                                  "crucial", "belkin", "amplifi", "eero", "orbi", "velop", "deco",
                                  "archer", "nighthawk", "ruckus", "aruba", "meraki", "libsql",
                                  "trino", "presto", "spark", "hadoop", "hdfs", "hive", "impala",
                                  "aerospike", "gitea", "forgejo", "gogs", "sourcehut", "pagure",
                                  "phabricator", "gerrit", "appveyor", "concourse", "drone",
                                  "woodpecker", "argocd", "flux", "spinnaker", "rundeck", "pulumi",
                                  "vagrant", "packer", "redpanda", "airflow", "prefect", "dagster",
                                  "luigi", "supervisor", "monit", "nagios", "zabbix", "icinga",
                                  "sensu", "prometheus", "grafana", "graphite", "telegraf",
                                  "victoriametrics", "thanos", "tempo", "jaeger", "zipkin",
                                  "splunk", "graylog", "fluentd", "fluentbit", "logstash",
                                  "kibana", "filebeat", "metricbeat", "dovecot", "postfix", "exim",
                                  "sendmail", "zimbra", "mailcow", "mailu", "modoboa", "iredmail",
                                  "exchange", "autodiscover", "activesync", "onedrive",
                                  "openmeetings", "gotomeeting", "bluejeans", "chime", "roku",
                                  "firetv", "appletv", "androidtv", "googletv", "shield", "mibox",
                                  "i2p",
                                  # Audit34 L2 service/device suffixes (docker stays SDK LAN, webhook refuses).
                                  "wemo", "kasa", "tapo", "meross", "switchbot", "amcrest",
                                  "lorex", "swann", "hanwha", "uniview", "tiandy", "geovision",
                                  "vivotek", "mobotix", "pelco", "avigilon", "milestone",
                                  "genetec", "fortinet", "fortigate", "paloalto", "sonicwall",
                                  "watchguard", "sophos", "checkpoint", "juniper", "cisco",
                                  "arista", "canon", "epson", "brother", "lexmark", "ricoh",
                                  "xerox", "kyocera", "konica", "zebra", "datalogic", "cognex",
                                  "keyence", "wago", "beckhoff", "abb", "schneider", "rockwell",
                                  "omron", "fanuc", "kuka", "yaskawa", "dobot", "vespa", "riak",
                                  "leveldb", "rocksdb", "snowflake", "bigquery", "redshift",
                                  "databricks", "kinesis", "pubsub", "eventhub", "servicebus",
                                  "sqs", "sns", "coap", "podman", "containerd",
                                  "portainer", "helm", "kustomize", "skaffold", "buildkite",
                                  "earthly", "dagger", "bazel", "gradle", "maven", "nuget", "npm",
                                  "yarn", "pnpm", "bun", "deno", "datadog", "newrelic",
                                  "dynatrace", "appdynamics", "sumologic", "loggly", "papertrail",
                                  "vector", "sentry", "rollbar", "bugsnag", "honeybadger",
                                  "logrocket", "fullstory", "hotjar", "mixpanel", "amplitude",
                                  "segment", "heap", "pendo", "slack", "discord", "guilded",
                                  "revolt", "wire", "viber", "wechat", "kakao", "zalo", "plex",
                                  "jellyfin", "emby", "kodi", "vlc", "ffmpeg", "obs", "twitch",
                                  "youtube", "vimeo", "bilibili", "kick", "rumble", "navidrome",
                                  "airsonic", "subsonic", "mopidy", "volumio", "sonos", "bose",
                                  # Audit35 L2 service/device suffixes.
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
                                  "denon", "marantz", "yamaha", "onkyo", "pioneer", "jbl",
                                  # Audit36 L2 service/device + LAN/alt-root suffixes.
                                  "sengled", "ewelink", "loxone", "savant", "elan", "urc",
                                  "rti", "alarmdotcom", "adt", "vivint", "simplisafe",
                                  "wisenet", "idis", "exacq", "nightowl", "zmodo", "resideo",
                                  "daikin", "mitsubishi", "fujitsu", "haier", "midea", "gree",
                                  "aux", "hisense", "tcl", "vizio", "harman", "devialet",
                                  "naim", "linn", "bluesound", "wiim", "auralic", "lumin",
                                  "ddwrt", "untangle", "barracuda", "extreme", "brocade",
                                  "dell", "hpe", "lenovo", "supermicro", "gigabyte", "asrock",
                                  "msi", "evga", "zotac", "sapphire", "xfx", "powercolor",
                                  "lg", "bosch", "panasonic", "toshiba", "hitachi", "priv",
                                  "home", "lan", "local", "internal", "intranet", "corp",
                                  "arpa", "onion", "bit", "eth", "crypto", "zil", "wallet",
                                  "private", "localdomain",
                                  )):
            raise bad("host sahi nahi hai")
        if not is_ipv4 and _embedded_private_host(dns):
            raise bad("host sahi nahi hai")
        # Audit37 platform L2 registrable-label
        # TLD-variant matching (see table above);
        # SDK LAN/private-IP deliberate accepts
        # (x.localhost, x.docker, 169.254.169.254,
        # bare myserver) are untouched.
        if not is_ipv4 and _audit37_host_blocked(
                dns.lower()):
            raise bad("host sahi nahi hai")
    if scheme == "http" and not _is_loopback_host(host):
        raise ValidationError(
            f"base_url http://{host} loopback nahi hai — password/"
            f"session/API key cleartext jayenge. https use karo, ya "
            f"server isi machine par hai to http://127.0.0.1 / "
            f"http://localhost / http://[::1] use karo / plain http "
            f"is loopback-only; use https for {host}")
    host_display = f"[{host}]" if ":" in host else host
    origin = f"{scheme}://{host_display}"
    if port is not None:
        origin += f":{port}"
    return origin, scheme, host


def _check_secret_value(value, what) -> str:
    """Token/API-key values must not inject cookies/headers (M2):
    no ';', whitespace or control characters."""
    # Fuzz round 32: a 100k-char or lone-surrogate secret was
    # accepted whole (header/cookie injection surface + stall).
    if not isinstance(value, str) or not value or len(value) > 4096 \
            or any(ch == ";" or ch.isspace() or ord(ch) < 0x20
                   or ord(ch) == 0x7f for ch in value):
        raise ValidationError(
            f"{what} khali nahi ho sakta aur usme ';' ya whitespace "
            f"nahi chalega / {what} must be a non-empty string "
            f"without ';' or whitespace")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValidationError(
            f"{what} sahi text nahi hai / {what} must be valid text"
        ) from None
    return value


_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _cookie_path_matches(cookie_path, request_path) -> bool:
    """RFC 6265 path-match: /admin matches /admin/x, not /administrator."""
    # Fuzz11: non-string paths never match (stored cookie junk).
    # Fuzz round 33: exact str, absolute, bounded -- a hostile
    # subclass raised from len()/startswith(), an empty/relative
    # stored path matched every request (session cookie sent to
    # paths it was not scoped to), and a 100k request path did
    # unbounded compare work.
    if type(cookie_path) is not str \
            or type(request_path) is not str \
            or not cookie_path.startswith("/") \
            or len(cookie_path) > 4096 \
            or len(request_path) > 8192:
        return False
    if cookie_path == "/":
        return True
    if request_path == cookie_path:
        return True
    return request_path.startswith(cookie_path) and (
        cookie_path.endswith("/")
        or request_path[len(cookie_path)] == "/")


# Audit4 L2: explicit API-key route allowlist (server contract,
# Task 33) instead of a "/api/v1/tables" prefix. Admin routes stay
# included because the server deliberately accepts admin-scoped
# keys there; scopes are enforced server-side. Unknown/future
# sub-routes under /tables do NOT receive the key, and neither do
# auth/health/files/events/webhooks.
_API_KEY_ROUTE_RE = re.compile(
    r"^/api/v1/tables(?:"
    r"|/[a-z][a-z0-9_]{0,62}(?:/permissions"
    r"|/rows(?:/[^/]+)?"
    r"|/reference-options/[^/]+"
    r"|/import(?:/preview)?"
    r"|/export(?:\.csv)?"
    r")?)?$")


def _is_api_key_route(path: str) -> bool:
    # Fuzz round 30: a non-text path crashed the regex raw; it
    # simply never receives the API key.
    if not isinstance(path, str):
        return False
    return bool(_API_KEY_ROUTE_RE.match(path))


def _safe_filename(name, fallback=None):
    """Audit4 L8: server filenames are untrusted. Return a bare
    basename (no directories/traversal, no control chars) so apps
    joining it to a folder cannot be escaped."""
    # Fuzz round 33: the fallback is cleaned the same way -- an
    # absurd fallback (100k chars, surrogate, "../evil.txt") was
    # returned verbatim as the filename. Exact str only, so a
    # hostile subclass cannot raise from encode()/strip().
    def _clean(value):
        if type(value) is not str:
            return None
        cleaned = re.sub(
            r"[\x00-\x1f\x7f]", "",
            value.encode("utf-8", "replace").decode("utf-8"))
        parts = [part for part in re.split(r"[\\/]+", cleaned)
                 if part.strip()]
        base = parts[-1].strip().rstrip(". ") if parts else ""
        if not base or base in (".", ".."):
            return None
        return base[:255].rstrip(". ") or None

    return _clean(name) or _clean(fallback)


@dataclass
class Event:
    """One Server-Sent Event. ``data`` is parsed JSON when possible."""

    event: str = "message"
    data: Any = None
    id: Optional[str] = None
    retry: Optional[int] = None


def _check_table(table: str) -> str:
    if not isinstance(table, str) or not _TABLE_RE.match(table):
        # Fuzz round 30: never echo an unbounded caller value.
        raise ValidationError(
            f"Invalid table name {table!r:.80}: "
            f"must match ^[a-z][a-z0-9_]{{0,62}}$")
    return table


def _check_id(value, what="id") -> str:
    # Fuzz11: None used to become the literal id "None" and a
    # surrogate raised UnicodeEncodeError from quote().
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValidationError(f"Invalid {what}: {value!r:.80}")
    # Fuzz round 32: a 400-digit / negative int id was quoted and
    # sent whole; ids are row ids or bounded hex text.
    if isinstance(value, int) and not 0 <= value <= 2 ** 63 - 1:
        raise ValidationError(f"Invalid {what}: {value!r:.80}")
    text = str(value).strip()
    if not text or len(text) > 512 or "/" in text or "\\" in text \
            or text in (".", ".."):
        raise ValidationError(f"Invalid {what}: {value!r:.80}")
    try:
        return urllib.parse.quote(text, safe="")
    except UnicodeEncodeError:
        raise ValidationError(f"Invalid {what}: {value!r:.80}") from None


def _check_pagination(limit, offset):
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or not 1 <= limit <= _MAX_LIMIT:
            raise ValidationError(
                f"limit must be an int in 1..{_MAX_LIMIT}, "
                f"got {limit!r:.80}")
    if isinstance(offset, bool) or not isinstance(offset, int) \
            or not 0 <= offset <= 2 ** 63 - 1:
        raise ValidationError(
            f"offset must be a non-negative int, got {offset!r:.80}")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Audit4 H1: redirects kabhi follow mat karo.

    urllib ka default handler 301/302/303 par Cookie, Bearer API
    key aur X-CSRF-Token dusre origin ko bhej deta tha. None
    return karne se urllib HTTPError uthata hai, jise _open
    typed ProtocolError (redirect_refused) mein badalta hai.
    Server API ka koi sahi redirect nahi hai.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GharBaseClient:
    """Client for one GharBase server (single origin).

    Auth is cookie + CSRF based (verified live, Task 35): ``setup()`` /
    ``login()`` store the session cookie and the ``csrf_token`` from the
    response; every mutating request sends ``X-CSRF-Token``.
    ``logout()`` clears both. MFA accounts (Task 92): ``login()``
    raises :class:`MfaRequiredError` carrying the challenge token
    (no session exists yet) unless ``mfa_code=`` /
    ``mfa_code_provider=`` completes the second step in the same
    call; ``complete_mfa_login()`` finishes it manually. Pass
    ``session_token=`` to resume an
    existing session (the CSRF token is then fetched lazily via
    ``/auth/me`` before the first mutation). ``api_key=`` is sent as
    ``Authorization: Bearer <key>`` only on the explicit table
    routes in ``_API_KEY_ROUTE_RE`` (Task 33 server contract):
    list/create tables, describe, permissions, rows (incl.
    search_hi filters), reference-options, CSV import/preview and
    export. The server enforces scopes there (admin routes need an
    admin-scoped key); the key is never sent to
    auth/health/files/events/webhooks or unknown sub-routes, where
    it would earn 403 ``api_key_not_allowed_here``.
    ``logout()`` and an MFA-required login clear the API key too
    (Audit4 M1) — call ``set_api_key()`` to re-enable it.
    ``base_url`` must be an http(s) origin (no userinfo/query/
    fragment/path); plain http is loopback-only (M3). ``timeout``
    is an overall deadline for connect + headers + the whole
    non-SSE body (M5); a timeout does NOT mean a write was not
    committed — check before retrying, there is no idempotency
    key. Bodies are capped (``max_response_bytes``, default
    16 MiB) and one SSE line/event at ``max_sse_event_bytes``
    (default 1 MiB) (M6).
    """

    def __init__(self, base_url: str, *, timeout: float = 15.0,
                 session_token: Optional[str] = None,
                 session_cookie: str = "gb_session",
                 api_key: Optional[str] = None,
                 language: str = "hi",
                 max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
                 max_sse_event_bytes: int = DEFAULT_MAX_SSE_EVENT_BYTES,
                 max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES):
        # Audit4 M3: origin only, http loopback-only, no userinfo
        # ever stored (so repr/errors cannot leak it).
        self.base_url, self._scheme, self._host = _parse_base_url(base_url)
        self.timeout = _check_timeout(timeout)
        self.max_response_bytes = _check_cap(
            max_response_bytes, "max_response_bytes")
        self.max_sse_event_bytes = _check_cap(
            max_sse_event_bytes, "max_sse_event_bytes")
        self.max_upload_bytes = _check_cap(
            max_upload_bytes, "max_upload_bytes")
        if not isinstance(session_cookie, str) \
                or not _COOKIE_NAME_RE.match(session_cookie):
            raise ValidationError(
                "session_cookie sahi cookie naam hona chahiye / "
                "session_cookie must be a valid cookie name")
        # Accept either the plain name or its __Host- variant; the
        # jar only ever stores these two names (Audit4 M2).
        plain = session_cookie[len("__Host-"):] \
            if session_cookie.startswith("__Host-") else session_cookie
        self.session_cookie = plain
        self._host_session_cookie = "__Host-" + plain
        self.api_key = None if not api_key else _check_secret_value(
            api_key, "api_key")
        if not isinstance(language, str) or any(
                ord(ch) < 0x20 or ord(ch) == 0x7f for ch in language):
            raise ValidationError("language sahi nahi hai")
        self.language = language
        # name -> {value, path, secure, domain, expires_at}
        self._cookies: Dict[str, dict] = {}
        self._csrf_token: Optional[str] = None
        self.user: Optional[dict] = None
        if session_token is not None:
            self.set_session_token(session_token)
        self._opener = urllib.request.build_opener(
            _NoRedirectHandler())

    # -- credential setters (Audit4 M1/M2) -----------------------------

    def set_api_key(self, api_key: Optional[str]) -> None:
        """Set/replace the table-route API key; None/"" clears it."""
        self.api_key = None if not api_key else _check_secret_value(
            api_key, "api_key")

    def clear_api_key(self) -> None:
        """Drop the API key: table requests send no Authorization
        after this (also done by logout()/MFA-required login)."""
        self.api_key = None

    def set_session_token(self, token: Optional[str]) -> None:
        """Resume/replace the session token (plain cookie, Path=/).
        None/"" clears both session cookie names. Values with ';'
        or whitespace are rejected (cookie injection, M2)."""
        if not token:
            self._cookies.pop(self.session_cookie, None)
            self._cookies.pop(self._host_session_cookie, None)
            return
        _check_secret_value(token, "session_token")
        self._cookies.pop(self._host_session_cookie, None)
        self._cookies[self.session_cookie] = {
            "value": token, "path": "/", "secure": False,
            "domain": None, "expires_at": None}

    # -- plumbing ------------------------------------------------------

    def _prune_cookies(self):
        now = time.time()
        for name in [n for n, e in self._cookies.items()
                     if e["expires_at"] is not None
                     and e["expires_at"] <= now]:
            del self._cookies[name]

    def _cookie_header(self, request_path):
        """At most one session cookie (canonical, Audit4 M2): on
        https only __Host- when eligible, on http only the plain
        name. Path/Secure/Domain/Expires honoured; Secure plain
        cookies also go over http loopback, __Host- never http."""
        self._prune_cookies()
        if not self._cookies:
            return None

        def eligible(name):
            entry = self._cookies.get(name)
            if entry is None:
                return None
            if not _cookie_path_matches(entry["path"], request_path):
                return None
            domain = entry["domain"]
            if domain and not (self._host == domain
                               or self._host.endswith("." + domain)):
                return None
            if name == self._host_session_cookie:
                return entry if self._scheme == "https" else None
            if entry["secure"] and self._scheme != "https" \
                    and not (self._scheme == "http"
                             and _is_loopback_host(self._host)):
                return None
            return entry

        if self._scheme == "https":
            entry = eligible(self._host_session_cookie)
            if entry is not None:
                return f"{self._host_session_cookie}={entry['value']}"
        entry = eligible(self.session_cookie)
        if entry is not None:
            return f"{self.session_cookie}={entry['value']}"
        return None

    def _headers(self, extra=None, path=""):
        headers = {
            "Accept": "application/json",
            "Accept-Language": self.language,
            "User-Agent": f"GharBase-Python-SDK/{__version__}",
        }
        cookie = self._cookie_header(path or "/")
        if cookie:
            headers["Cookie"] = cookie
        # Task 41 merge: the wired server (Task 33) accepts keys ONLY as
        # Authorization: Bearer <redacted> and ONLY on the explicit table
        # routes in _API_KEY_ROUTE_RE (Audit4 L2) -- sending it
        # elsewhere earns 403 api_key_not_allowed_here, so scope it.
        if self.api_key and _is_api_key_route(path):
            # Re-validate: api_key is a public attribute and may
            # have been assigned directly after construction.
            _check_secret_value(self.api_key, "api_key")
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self._csrf_token:
            headers["X-CSRF-Token"] = self._csrf_token
        if extra:
            headers.update(extra)
        return headers

    def _store_cookies(self, headers, status):
        """Cookie jar (Audit4 M2): only the session cookie name and
        its __Host- variant, only from 2xx responses (never 3xx or
        >=400). Expires/Max-Age honoured (past/<=0/empty deletes);
        __Host- refused unless https + Secure + Path=/ + no Domain;
        Path/Secure honoured when sending."""
        if not (200 <= status < 300):
            return
        now = time.time()
        for raw in headers.get_all("Set-Cookie") or []:
            first, _, attr_text = raw.partition(";")
            name, _, value = first.partition("=")
            name, value = name.strip(), value.strip()
            if name not in (self.session_cookie,
                            self._host_session_cookie):
                continue
            if len(value) >= 2 and value.startswith('"') \
                    and value.endswith('"'):
                value = value[1:-1]
            attrs = {}
            for part in attr_text.split(";"):
                key, _, attr_value = part.partition("=")
                key = key.strip().lower()
                if key and key not in attrs:
                    attrs[key] = attr_value.strip() if _ else True
            expires_at = None
            delete = value == ""
            max_age = attrs.get("max-age")
            if isinstance(max_age, str) \
                    and re.fullmatch(r"-?\d+", max_age):
                if max_age.startswith("-") or max_age.strip("0") == "":
                    delete = True
                elif len(max_age) > 12:
                    expires_at = now + 10 ** 12  # effectively permanent
                else:
                    expires_at = now + int(max_age)
            elif isinstance(attrs.get("expires"), str):
                try:
                    when = parsedate_to_datetime(attrs["expires"])
                    stamp = when.replace(
                        tzinfo=when.tzinfo or timezone.utc).timestamp() \
                        if when is not None else None
                except (TypeError, ValueError, OverflowError, OSError):
                    stamp = None
                if stamp is not None:
                    if stamp <= now:
                        delete = True
                    else:
                        expires_at = stamp
            if delete:
                self._cookies.pop(name, None)
                continue
            try:
                _check_secret_value(value, "session cookie")
            except ValidationError:
                continue  # malformed value never enters the jar
            path_attr = attrs.get("path")
            path = path_attr if isinstance(path_attr, str) \
                and path_attr.startswith("/") else "/"
            secure = "secure" in attrs
            domain = None
            domain_attr = attrs.get("domain")
            if isinstance(domain_attr, str) and domain_attr:
                domain = domain_attr.lower().lstrip(".").rstrip(".")
                if name == self._host_session_cookie:
                    continue  # __Host- forbids Domain
                try:
                    ipaddress.ip_address(self._host)
                    ip_like = True
                except ValueError:
                    ip_like = False
                if ip_like:
                    if self._host != domain:
                        continue
                elif not (self._host == domain
                          or self._host.endswith("." + domain)):
                    continue  # Domain does not cover this host
            if name == self._host_session_cookie and (
                    self._scheme != "https" or not secure
                    or path != "/"):
                continue  # __Host- over http / no Secure / Path!=/
            self._cookies[name] = {
                "value": value, "path": path, "secure": secure,
                "domain": domain, "expires_at": expires_at}

    @staticmethod
    def _set_socket_timeout(response, seconds):
        """Best-effort: reach the socket under urllib's wrappers."""
        candidates = [response, getattr(response, "fp", None),
                      getattr(getattr(response, "fp", None), "raw", None)]
        for obj in candidates:
            sock = getattr(obj, "_sock", None) if obj is not None else None
            if sock is not None and hasattr(sock, "settimeout"):
                try:
                    sock.settimeout(seconds)
                    return True
                except OSError:
                    return False
        return False

    def _open(self, request, timeout=None):
        """Open one request; return (response, deadline).

        ``timeout`` (default: client timeout) is the overall
        budget for connect + headers + body (Audit4 M5); the
        deadline is handed to _read_capped for the body phase.
        Cookies are stored only from 2xx responses (M2) — an
        HTTPError (>=400) stores nothing. Redirects are never
        followed (Audit4 H1): any 3xx raises ProtocolError
        (code="redirect_refused") and its cookies are not stored.
        """
        budget = self.timeout if timeout is None \
            else _check_timeout(timeout)
        deadline = time.monotonic() + budget
        try:
            response = self._opener.open(request, timeout=budget)
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                exc.close()
                raise ProtocolError(
                    "Server ne redirect bheja; suraksha ke liye roka "
                    "gaya / server sent a redirect; refused for safety",
                    code="redirect_refused", status=exc.code) from exc
            self._store_cookies(exc.headers, exc.code)
            return exc, deadline  # HTTPError is also a readable response
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise NetworkError(
                f"GharBase server tak nahi pahunch paye / cannot reach "
                f"{self.base_url}: {exc}",
                code="timeout" if time.monotonic() >= deadline
                else "network_error") from exc
        if 300 <= response.getcode() < 400:
            response.close()
            raise ProtocolError(
                "Server ne redirect bheja; suraksha ke liye roka gaya "
                "/ server sent a redirect; refused for safety",
                code="redirect_refused", status=response.getcode())
        self._store_cookies(response.headers, response.getcode())
        if time.monotonic() >= deadline:
            response.close()
            raise NetworkError(
                f"Server ne {budget}s me jawab nahi diya / request "
                f"timed out after {budget}s", code="timeout")
        return response, deadline

    def _read_capped(self, response, deadline, cap=None):
        """Read a whole non-SSE body under the overall deadline
        (drip-feed cannot exceed it, M5) and the size cap (M6).
        Over-cap raises ProtocolError; deadline raises
        NetworkError(code="timeout"). Closes the response."""
        cap = self.max_response_bytes if cap is None \
            else _check_cap(cap, "max_response_bytes")
        status = response.getcode()
        try:
            declared = response.headers.get("Content-Length")
            try:
                declared = int(declared) if declared is not None else None
            except (TypeError, ValueError):
                declared = None
            if declared is not None and declared > cap:
                raise ProtocolError(
                    f"Server ka jawab bahut bada hai (>{cap} bytes) / "
                    f"response body exceeds the {cap}-byte cap "
                    f"(max_response_bytes)",
                    code="response_too_large", status=status)
            chunks, total = [], 0
            read_chunk = getattr(response, "read1", None) or response.read
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise NetworkError(
                        "Server ne samay par jawab pura nahi diya / "
                        "response body did not finish within the "
                        "timeout", code="timeout", status=status)
                # Per-read socket timeout = time left, so a silent
                # drip cannot stretch past the deadline either.
                self._set_socket_timeout(response, remaining)
                try:
                    chunk = read_chunk(65536)
                except (TimeoutError, OSError) as exc:
                    raise NetworkError(
                        "Server ne samay par jawab pura nahi diya / "
                        "response body did not finish within the "
                        "timeout" if time.monotonic() >= deadline
                        else "Server se sampark toot gaya / "
                        "connection lost while reading the response",
                        code="timeout"
                        if time.monotonic() >= deadline
                        else "network_error",
                        status=status) from exc
                if not chunk:
                    break
                total += len(chunk)
                if total > cap:
                    raise ProtocolError(
                        f"Server ka jawab bahut bada hai (>{cap} "
                        f"bytes) / response body exceeds the "
                        f"{cap}-byte cap (max_response_bytes)",
                        code="response_too_large", status=status)
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            response.close()

    def _error_from_body(self, raw, status, headers):
        try:
            payload = json.loads(raw.decode("utf-8"))
            error = payload.get("error") if isinstance(payload, dict) else {}
        except (UnicodeDecodeError, json.JSONDecodeError,
                RecursionError):
            # Audit8 L2: deeply nested envelope, not a raw crash.
            error = {}
        return error_from_envelope(
            status, error, retry_after=self._retry_after(headers))

    @staticmethod
    def _retry_after(headers):
        # Fuzz round 30: absurd headers / negative or absurd
        # hints are no hint, never a raw crash or a nonsense wait.
        try:
            raw = headers.get("Retry-After")
        except Exception:
            return None
        if raw is None:
            return None
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return None
        return value if 0 <= value <= 86400 else None

    def _capture_auth(self, data):
        if isinstance(data, dict):
            if data.get("csrf_token"):
                self._csrf_token = data["csrf_token"]
            if isinstance(data.get("user"), dict):
                self.user = data["user"]

    def _ensure_csrf(self):
        """Mutations need X-CSRF-Token. After session_token= resume we
        may not have it yet; /auth/me returns it. No-op when known or
        when clearly logged out (server will answer 401)."""
        if self._csrf_token or not self._cookies:
            return
        try:
            self.me()
        except GharBaseError:
            pass  # let the real request surface the real error

    def _request_json(self, method, path, *, body=None, params=None,
                      mutating=None):
        if mutating is None:
            mutating = method in ("POST", "PATCH", "PUT", "DELETE") \
                and path not in ("/api/v1/auth/login",
                                 "/api/v1/auth/login/mfa",
                                 "/api/v1/setup")
        if mutating:
            self._ensure_csrf()
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data, headers = None, self._headers(path=path)
        if body is not None:
            try:
                # Audit4 L12: NaN/Infinity are not valid JSON.
                data = json.dumps(body, ensure_ascii=False,
                                  allow_nan=False).encode("utf-8")
            except (ValueError, RecursionError) as exc:
                raise ValidationError(
                    "Body JSON me nahi badla (NaN/Infinity ya bahut "
                    "gehra nesting) / body is not JSON-safe") from exc
            headers["Content-Type"] = "application/json; charset=utf-8"
        request = urllib.request.Request(url, data=data, headers=headers,
                                         method=method)
        response, deadline = self._open(request)
        status = response.getcode()
        # Overall deadline + size cap cover the body (M5/M6).
        raw = self._read_capped(response, deadline)
        if not raw:
            if 200 <= status < 300:
                return None
            raise error_from_envelope(status, {},
                                      retry_after=self._retry_after(response.headers))
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError,
                RecursionError) as exc:
            # Audit8 L2: deep nesting is a protocol error, typed.
            if status >= 400:
                raise error_from_envelope(
                    status, {}, retry_after=self._retry_after(response.headers)) from exc
            raise ProtocolError(
                f"Server ne JSON envelope nahi bheja (HTTP {status})",
                status=status) from exc
        if not isinstance(payload, dict) or "ok" not in payload:
            raise ProtocolError(
                "Response GharBase envelope {ok, data|error} nahi hai",
                status=status)
        if payload["ok"] is True:
            if status >= 400:
                raise ProtocolError(
                    f"Envelope ok=true lekin HTTP {status}", status=status)
            self._capture_auth(payload.get("data"))
            return payload.get("data")
        raise error_from_envelope(status, payload.get("error"),
                                  retry_after=self._retry_after(response.headers))

    # -- auth ----------------------------------------------------------

    def health(self) -> dict:
        """Public health: bare liveness {status, service} (detail is
        admin-only); use setup_status() for needs_setup."""
        return self._request_json("GET", "/api/v1/health")

    def setup_status(self) -> dict:
        """``{"needs_setup": bool}`` — first admin bana hai ya nahi."""
        return self._request_json("GET", "/api/v1/setup/status")

    def setup(self, email: str, password: str, setup_token: str) -> dict:
        """Create the first admin (one-time token printed by the server
        console at first start). Logs the new admin in; returns user.

        Audit4 L5: like ``login()``, stale local auth is dropped
        first, so a failed setup cannot leave the old session/user
        in place and the setup request carries no old cookie/CSRF.
        """
        self._clear_auth_state()
        data = self._request_json(
            "POST", "/api/v1/setup",
            body={"email": email, "password": password,
                  "setup_token": setup_token})
        return data.get("user", data) if isinstance(data, dict) else data

    def _clear_auth_state(self, *, clear_api_key=False):
        self._cookies.clear()
        self._csrf_token = None
        self.user = None
        # Audit4 M1: logout / MFA-pending must not leave the scoped
        # API key working behind a "logged out" client.
        if clear_api_key:
            self.clear_api_key()

    @staticmethod
    def _check_mfa_code(code) -> str:
        if isinstance(code, bool):
            raise ValidationError("MFA code khali nahi ho sakta / MFA code is required")
        if isinstance(code, int):
            code = f"{code:06d}"
        if not isinstance(code, str) or not code.strip():
            raise ValidationError("MFA code khali nahi ho sakta / MFA code is required")
        return code.strip()

    def login(self, email: str, password: str, *,
              mfa_code=None, mfa_code_provider=None) -> dict:
        """Log in; stores the session cookie. Returns the user dict.

        MFA accounts (Task 92): the password step alone mints NO
        session. Without a code this raises ``MfaRequiredError``
        (``.challenge_token``, ``.expires_at``; local auth state
        AND any API key are cleared so no stale session/key can be
        mistaken for this login — ``set_api_key()`` again after
        MFA if key access is still wanted)
        and the caller finishes with ``complete_mfa_login()``.
        Or pass ``mfa_code=`` (TOTP/recovery code, used only if the
        server asks) or ``mfa_code_provider=`` — a callable receiving
        ``{"challenge_token", "expires_at", "message_hi",
        "message_hinglish"}`` and returning the code (returning
        None/"" re-raises ``MfaRequiredError`` with the same
        challenge). There is no bypass: a session exists only after
        the server accepts the second step. Audit3 L2: any login
        attempt first drops local auth state, so a failed
        account-switch login cannot leave the old session answering
        ``me()`` as the old user.
        """
        if mfa_code is not None and mfa_code_provider is not None:
            raise ValidationError(
                "mfa_code ya mfa_code_provider, dono nahi / pass one")
        if mfa_code is not None:
            mfa_code = self._check_mfa_code(mfa_code)
        if mfa_code_provider is not None and not callable(mfa_code_provider):
            raise ValidationError("mfa_code_provider callable hona chahiye")
        self._clear_auth_state()
        data = self._request_json(
            "POST", "/api/v1/auth/login",
            body={"email": email, "password": password})
        if isinstance(data, dict) and data.get("mfa_required"):
            challenge = data.get("challenge_token")
            if not isinstance(challenge, str) or not challenge:
                raise ProtocolError(
                    "Server ne mfa_required bheja par challenge_token nahi",
                    status=200)
            # No session was minted; drop any stale local auth AND
            # the API key (Audit4 M1) so neither can be mistaken
            # for this pending login.
            self._clear_auth_state(clear_api_key=True)
            required = MfaRequiredError(
                data.get("message_hi") or data.get("message_hinglish")
                or "Password sahi hai. Ab authenticator app ka code dalo.",
                challenge_token=challenge,
                expires_at=data.get("expires_at"),
                message_hi=data.get("message_hi"),
                message_hinglish=data.get("message_hinglish"),
                message_en="Password accepted; MFA code required.")
            code = mfa_code
            if code is None and mfa_code_provider is not None:
                code = mfa_code_provider({
                    "challenge_token": challenge,
                    "expires_at": data.get("expires_at"),
                    "message_hi": data.get("message_hi"),
                    "message_hinglish": data.get("message_hinglish"),
                })
                if code is None or (isinstance(code, str)
                                    and not code.strip()):
                    raise required
                code = self._check_mfa_code(code)
            if code is None:
                raise required
            return self.complete_mfa_login(challenge, code)
        return data.get("user", data) if isinstance(data, dict) else data

    def complete_mfa_login(self, challenge_token: str, code) -> dict:
        """Second login step (Task 92): challenge + TOTP/recovery
        code -> session. Returns the user dict and stores the
        session cookie/CSRF. Wrong/expired/burned challenge raises
        ``AuthError`` (code ``mfa_invalid``); no session is minted
        and local auth state stays cleared. The challenge is
        short-lived and attempt-capped server-side — after it dies,
        start again from ``login()``."""
        if not isinstance(challenge_token, str) \
                or not challenge_token.strip():
            raise ValidationError(
                "challenge_token khali nahi ho sakta / challenge_token is required")
        code = self._check_mfa_code(code)
        self._clear_auth_state()
        data = self._request_json(
            "POST", "/api/v1/auth/login/mfa",
            body={"challenge_token": challenge_token.strip(),
                  "code": code})
        return data.get("user", data) if isinstance(data, dict) else data

    # Short alias, same second step.
    login_mfa = complete_mfa_login

    def logout(self) -> None:
        """Log out server-side and drop local cookies/CSRF/user AND
        the API key (always, even if the server call fails;
        Audit4 M1). ``set_api_key()`` re-enables key access."""
        try:
            self._request_json("POST", "/api/v1/auth/logout", body={})
        finally:
            self._clear_auth_state(clear_api_key=True)

    def me(self) -> dict:
        """Current logged-in user dict; raises AuthError if not logged
        in. Also refreshes the stored CSRF token."""
        data = self._request_json("GET", "/api/v1/auth/me")
        return data.get("user", data) if isinstance(data, dict) else data

    # -- table admin ---------------------------------------------------

    def list_tables(self) -> list:
        """Names of tables this user may read."""
        data = self._request_json("GET", "/api/v1/tables")
        return data.get("tables", []) if isinstance(data, dict) else data

    def create_table(self, name: str, columns: list) -> dict:
        """Create a table (admin). ``columns`` is a list of dicts like
        ``{"name": "balance", "type": "int", "required": True}``;
        server column types: text/int/real/bool/datetime/json.
        Returns the table description."""
        _check_table(name)
        data = self._request_json(
            "POST", "/api/v1/tables",
            body={"name": name, "columns": columns})
        return data.get("table", data) if isinstance(data, dict) else data

    def describe_table(self, name: str) -> dict:
        _check_table(name)
        data = self._request_json("GET", f"/api/v1/tables/{name}")
        return data.get("table", data) if isinstance(data, dict) else data

    def set_table_permissions(self, name: str, *, read_rule=None,
                              write_rule=None, owner_only=None,
                              admin_password=None) -> dict:
        """Admin: open/close a table. Rules: "admin"/"member"/"public".
        WIDENING (more permissive rule, owner_only True->False)
        needs ``admin_password`` (Audit8 M1 step-up); narrowing
        does not."""
        _check_table(name)
        body = {k: v for k, v in (("read_rule", read_rule),
                                  ("write_rule", write_rule),
                                  ("owner_only", owner_only),
                                  ("admin_password", admin_password))
                if v is not None}
        data = self._request_json(
            "PATCH", f"/api/v1/tables/{name}/permissions", body=body)
        return data.get("table", data) if isinstance(data, dict) else data

    # -- table CRUD ----------------------------------------------------

    def list_rows(self, table: str, *,
                  filters: Optional[Iterable[Tuple[str, str, Any]]] = None,
                  sort: Optional[str] = None,
                  limit: Optional[int] = 50,
                  offset: int = 0,
                  cursor: Optional[str] = None) -> dict:
        """One page: ``{"rows", "limit", "offset", "total", "next_cursor"}``.

        Deep paging: pass the previous page's ``next_cursor`` as
        ``cursor`` (keyset seek, same cost at any depth) instead of a
        large ``offset``. Offset still works for shallow pages.

        ``filters`` is a list of ``(column, operator, value)`` with
        operators eq/ne/gt/gte/lt/lte/contains/search/search_hi/in/is_null
        (search = every term must appear exactly, Task 60; search_hi =
        Hindi-samajhkar khoj — synonyms/nukta-fold/Hinglish, Task 111;
        exact search/contains keep nukta distinctions). Each filter
        travels as ``filter=column:op:<JSON value>`` (the server's real
        format, Task 35) so values keep their types: int stays int,
        Hindi text stays text, ``in`` takes a list, ``is_null`` a bool.
        """
        _check_table(table)
        _check_pagination(limit, offset)
        if cursor is not None and offset:
            raise ValidationError("offset ya cursor, dono nahi / pass either offset or cursor")
        params: List[Tuple[str, str]] = [("offset", str(offset))]
        if cursor is not None:
            params.append(("cursor", str(cursor)))
        if limit is not None:
            params.append(("limit", str(limit)))
        if sort:
            params.append(("sort", sort))
        for item in filters or []:
            try:
                column, op, value = item
            except (TypeError, ValueError) as exc:
                raise ValidationError(
                    f"Filter (column, operator, value) hona chahiye: {item!r}") from exc
            # Audit4 L1: column is interpolated into the filter
            # grammar, so it must be a plain identifier (JS held).
            if not isinstance(column, str) or not _TABLE_RE.match(column):
                raise ValidationError(
                    f"Invalid filter column {column!r}: must match "
                    "^[a-z][a-z0-9_]{0,62}$")
            if op not in _FILTER_OPS:
                raise ValidationError(
                    f"Unknown filter operator {op!r}; allowed: {sorted(_FILTER_OPS)}")
            try:
                # Audit4 L12: NaN/Infinity dump as invalid JSON.
                encoded = json.dumps(value, ensure_ascii=False,
                                     allow_nan=False)
            except (ValueError, TypeError, RecursionError) as exc:
                raise ValidationError(
                    f"Filter value JSON me nahi badla / not JSON-safe: "
                    f"{value!r}") from exc
            params.append(("filter", f"{column}:{op}:{encoded}"))
        return self._request_json(
            "GET", f"/api/v1/tables/{table}/rows", params=params)

    def iter_rows(self, table: str, *, page_size: int = 100,
                  max_pages: Optional[int] = DEFAULT_MAX_PAGES,
                  **kwargs) -> Iterator[dict]:
        """Yield every matching row, paging automatically (keyset cursor
        when the server provides one, offset fallback for old servers).

        Audit8 L10: bounded by ``max_pages`` (default 10,000 pages;
        pass None explicitly for unbounded) so a buggy/hostile server
        returning ever-incrementing cursors cannot loop forever."""
        if max_pages is not None and (isinstance(max_pages, bool)
                                      or not isinstance(max_pages, int)
                                      or max_pages < 1):
            raise ValidationError(
                "max_pages positive int ya None hona chahiye / "
                "max_pages must be a positive int or None")
        offset = kwargs.pop("offset", 0)
        cursor = kwargs.pop("cursor", None)
        seen_cursors = set()
        pages = 0
        while True:
            if max_pages is not None and pages >= max_pages:
                raise ProtocolError(
                    f"iter_rows {max_pages} pages se aage gaya / "
                    "pagination page bound exceeded (max_pages)")
            pages += 1
            page = self.list_rows(table, limit=page_size, offset=offset,
                                  cursor=cursor, **kwargs)
            if not isinstance(page, dict) \
                    or not isinstance(page.get("rows", []), list):
                raise ProtocolError(
                    "Server ka page shape sahi nahi hai / "
                    "malformed rows page")
            rows = page.get("rows", [])
            yield from rows
            if not rows:
                return
            cursor = page.get("next_cursor")
            if cursor:
                # Audit4 L7: a repeating cursor would loop forever.
                if str(cursor) in seen_cursors:
                    raise ProtocolError(
                        "Server ne wahi cursor dobara bheja / "
                        "repeating pagination cursor")
                seen_cursors.add(str(cursor))
                offset = 0
                continue
            if "next_cursor" in page:
                return  # server says: no more pages
            offset += len(rows)
            total = page.get("total")
            # Audit8 L10: a non-int total was a raw TypeError here.
            if total is not None and (isinstance(total, bool)
                                      or not isinstance(total, int)
                                      or total < 0):
                raise ProtocolError(
                    "Server ka total sahi nahi hai / "
                    "malformed total in rows page")
            if (total is not None and offset >= total) \
                    or len(rows) < page_size:
                return

    def get_row(self, table: str, row_id) -> dict:
        _check_table(table)
        data = self._request_json(
            "GET", f"/api/v1/tables/{table}/rows/{_check_id(row_id, 'row id')}")
        return data.get("row", data) if isinstance(data, dict) else data

    def insert_row(self, table: str, values: dict) -> dict:
        _check_table(table)
        if not isinstance(values, dict):
            raise ValidationError("values ek dict hona chahiye")
        data = self._request_json(
            "POST", f"/api/v1/tables/{table}/rows", body=values)
        return data.get("row", data) if isinstance(data, dict) else data

    def update_row(self, table: str, row_id, values: dict) -> dict:
        _check_table(table)
        if not isinstance(values, dict) or not values:
            raise ValidationError("values non-empty dict hona chahiye")
        data = self._request_json(
            "PATCH", f"/api/v1/tables/{table}/rows/{_check_id(row_id, 'row id')}",
            body=values)
        return data.get("row", data) if isinstance(data, dict) else data

    def delete_row(self, table: str, row_id) -> dict:
        _check_table(table)
        return self._request_json(
            "DELETE", f"/api/v1/tables/{table}/rows/{_check_id(row_id, 'row id')}")


    # -- reference options / Hindi search / CSV (Tasks 110/111/95/103) --

    def reference_options(self, table: str, column: str, *,
                          query: Optional[str] = None, limit: int = 100,
                          selected: Optional[int] = None) -> dict:
        """Picker options for a ``reference`` column (Task 110/116):
        ``{"options": [{"id", "label"}], "total", "truncated", ...}``
        — only rows visible to you under the target table's rules;
        hidden columns are never searched or shown. ``query`` is a
        literal substring over the visible label/id; ``selected``
        pins the current value first only if it is visible too.
        API keys need read scope on this table (and, server-side,
        the target table)."""
        _check_table(table)
        if not isinstance(column, str) or not _TABLE_RE.match(column):
            raise ValidationError(f"Invalid column name {column!r}")
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or not 1 <= limit <= 500:
            raise ValidationError("limit 1..500 ka int ho")
        if selected is not None and (isinstance(selected, bool)
                                     or not isinstance(selected, int)
                                     or selected < 1):
            raise ValidationError("selected positive int ho")
        params: List[Tuple[str, str]] = [("limit", str(limit))]
        if query:
            params.append(("q", str(query)))
        if selected is not None:
            params.append(("selected", str(selected)))
        return self._request_json(
            "GET", f"/api/v1/tables/{table}/reference-options/{column}",
            params=params)

    def search_hi(self, table: str, column: str, term: str, **kwargs) -> dict:
        """Hindi-samajhkar khoj (Task 111): forgiving search where
        किताब also finds पुस्तक/kitab/book and क़िला/किला fold
        together — only in this mode; exact ``search``/``contains``
        keep nukta distinctions. Extra kwargs go to ``list_rows``
        (sort/limit/offset/cursor); combine with more filters via
        ``filters=[(column, "search_hi", term), ...]`` directly."""
        if not isinstance(column, str) or not _TABLE_RE.match(column):
            raise ValidationError(f"Invalid column name {column!r}")
        if not isinstance(term, str) or not term.strip():
            raise ValidationError("search_hi ko asal shabd chahiye / term is required")
        filters = [(column, "search_hi", term)] + list(kwargs.pop("filters", []) or [])
        return self.list_rows(table, filters=filters, **kwargs)

    def preview_csv_import(self, table: str, file_id: str, *,
                           mapping: Optional[dict] = None) -> dict:
        """CSV import dry-run (Task 95): the .csv must already be in
        your upload jail (``upload_file`` first). Returns the plan
        ``{"headers", "mapping", "total_rows", "valid_count",
        "errors", "error_count", "warnings", "sample", ...}`` —
        nothing is written. ``mapping`` maps CSV header -> column
        name (or None to ignore); omitted = exact-name suggestions."""
        _check_table(table)
        body: Dict[str, Any] = {"file_id": file_id}
        if mapping is not None:
            body["mapping"] = mapping
        data = self._request_json(
            "POST", f"/api/v1/tables/{table}/import/preview", body=body)
        return data.get("import", data) if isinstance(data, dict) else data

    def import_csv(self, table: str, file_id: str, *,
                   mapping: Optional[dict] = None,
                   mode: str = "all_or_nothing") -> dict:
        """Import a jailed .csv (Task 95). ``mode="all_or_nothing"``
        (default: any row error imports nothing) or ``"skip_errors"``.
        Rows belong to you; hidden columns cannot be imported.
        Returns the plan plus ``imported`` / ``imported_ids``."""
        _check_table(table)
        if mode not in ("all_or_nothing", "skip_errors"):
            raise ValidationError(
                "mode all_or_nothing ya skip_errors ho")
        body: Dict[str, Any] = {"file_id": file_id, "mode": mode}
        if mapping is not None:
            body["mapping"] = mapping
        data = self._request_json(
            "POST", f"/api/v1/tables/{table}/import", body=body)
        return data.get("import", data) if isinstance(data, dict) else data

    def import_csv_file(self, table: str, source, *,
                        filename: Optional[str] = None,
                        mapping: Optional[dict] = None,
                        mode: str = "all_or_nothing",
                        preview_only: bool = False) -> dict:
        """Upload + import in one call: ``source`` is a path, bytes
        or binary file object (see ``upload_file``; filename must
        end .csv). ``preview_only=True`` uploads and dry-runs only.
        The uploaded file stays in your jail afterwards."""
        record = self.upload_file(
            source, filename=filename or "import.csv")
        if preview_only:
            return self.preview_csv_import(table, record["id"],
                                           mapping=mapping)
        return self.import_csv(table, record["id"], mapping=mapping,
                               mode=mode)

    def export_csv(self, table: str) -> dict:
        """Formula-safe CSV export (Task 103). Returns
        ``{"body": bytes, "text": str, "filename", "exported_rows",
        "total_rows", "truncated"}`` — truncation (10,000-row /
        16 MiB caps) is reported, never silent. Hidden columns are
        never exported to members; owner-only rules apply. The
        body is held in memory under ``max_response_bytes``
        (default 16 MiB, Audit4 M6); past it ProtocolError."""
        _check_table(table)
        path = f"/api/v1/tables/{table}/export.csv"
        request = urllib.request.Request(
            self.base_url + path, headers=self._headers(path=path),
            method="GET")
        response, deadline = self._open(request)
        status, headers = response.getcode(), response.headers
        raw = self._read_capped(response, deadline)
        if status >= 400:
            raise self._error_from_body(raw, status, headers)
        def _int_header(name):
            try:
                return int(headers.get(name))
            except (TypeError, ValueError):
                return None
        disposition = headers.get("Content-Disposition") or ""
        match = re.search(r'filename="([^"]+)"', disposition)
        return {
            "body": raw,
            "text": raw.decode("utf-8-sig", errors="replace"),
            # Audit4 L8: basename only, never "../../x.csv".
            "filename": _safe_filename(
                match.group(1) if match else None, f"{table}.csv"),
            "exported_rows": _int_header("X-GharBase-Exported-Rows"),
            "total_rows": _int_header("X-GharBase-Total-Rows"),
            "truncated": (headers.get("X-GharBase-Truncated") or "")
            .lower() == "true",
        }

    # -- webhooks admin (Task 117; admin session only) -----------------

    def list_webhooks(self) -> dict:
        """``{"webhooks": [...], "counts": {...}}`` — secrets and
        payloads are never listed. Admin session only; API keys
        cannot manage webhooks."""
        return self._request_json("GET", "/api/v1/webhooks")

    def create_webhook(self, name: str, url: str, *,
                       events: Optional[list] = None,
                       tables: Optional[list] = None,
                       fields: Optional[list] = None,
                       admin_password: Optional[str] = None) -> dict:
        """Create a webhook endpoint (admin). ``url`` must be public
        HTTPS (SSRF rules server-side). Returns ``{"webhook",
        "signing_secret", "warning_*"}`` — the secret is shown
        exactly once; copy it now, never log it. Payloads carry
        only ``id`` + configured ``fields``; hidden columns never
        leave, even if configured."""
        # Audit8 M1: creating an exfil endpoint needs step-up.
        body: Dict[str, Any] = {"name": name, "url": url}
        for key, value in (("events", events), ("tables", tables),
                           ("fields", fields),
                           ("admin_password", admin_password)):
            if value is not None:
                body[key] = value
        return self._request_json("POST", "/api/v1/webhooks", body=body)

    def get_webhook(self, webhook_id) -> dict:
        """``{"webhook", "deliveries"}`` for one endpoint (admin)."""
        return self._request_json(
            "GET", f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}")

    def update_webhook(self, webhook_id, **changes) -> dict:
        """Patch name/url/events/tables/fields/enabled (admin).
        Unknown keys are refused client-side. Returns the endpoint."""
        # admin_password: Audit8 M1 step-up for url/scope/enable.
        allowed = {"name", "url", "events", "tables", "fields",
                   "enabled", "admin_password"}
        unknown = set(changes) - allowed
        if unknown or not changes:
            raise ValidationError(
                f"update_webhook keys {sorted(allowed)} mein se hon; "
                f"galat: {sorted(unknown)}")
        data = self._request_json(
            "PATCH", f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}",
            body=changes)
        return data.get("webhook", data) if isinstance(data, dict) else data

    def delete_webhook(self, webhook_id, *,
                       admin_password: Optional[str] = None) -> dict:
        # Audit9 L6: step-up required (admin_password).
        body = ({"admin_password": admin_password}
                if admin_password is not None else {})
        return self._request_json(
            "DELETE",
            f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}",
            body=body)

    def rotate_webhook_secret(self, webhook_id, *,
                              admin_password: Optional[str] = None) -> dict:
        """New signing secret, shown once; the old one stops
        immediately. Returns ``{"webhook", "signing_secret", ...}``.
        Audit9 L6: step-up required (admin_password)."""
        body = ({"admin_password": admin_password}
                if admin_password is not None else {})
        return self._request_json(
            "POST",
            f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}"
            "/rotate-secret", body=body)

    def test_webhook(self, webhook_id, *,
                     admin_password: Optional[str] = None) -> dict:
        """Enqueue a test delivery and make one bounded attempt now;
        returns ``{"delivery": {...}}`` (failures stay queued).
        Audit9 L6: step-up required (admin_password)."""
        body = ({"admin_password": admin_password}
                if admin_password is not None else {})
        return self._request_json(
            "POST",
            f"/api/v1/webhooks/{_check_id(webhook_id, 'webhook id')}/test",
            body=body)

    # -- files ---------------------------------------------------------

    # Server extension allowlist (storage.py); checked client-side so
    # the error is clear before uploading bytes.
    _ALLOWED_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf",
                     ".txt", ".csv", ".md", ".zip", ".docx", ".xlsx"}

    def upload_file(self, source: Union[str, os.PathLike, bytes, BinaryIO],
                    *, filename: Optional[str] = None) -> dict:
        """Upload one file; returns the file record ``{id, ...}``.

        ``source`` may be a path, raw bytes, or a binary file object.
        Wire format (server contract, Task 35): raw bytes as the body
        of ``POST /api/v1/files?filename=<name>`` — NOT multipart.
        The server re-checks extension + magic bytes and quotas; the
        filename extension must be in the allowlist (png/jpg/gif/webp/
        pdf/txt/csv/md/zip/docx/xlsx), so bytes need ``filename=``.
        Bodies over ``max_upload_bytes`` (default 10 MiB, the server
        per-file default) are refused before being read whole.
        """
        # Audit8 L10: size cap checked BEFORE the whole file is read
        # into memory (a multi-GB file used to load fully just to
        # earn a server 413). Extension is validated first too.
        cap = self.max_upload_bytes

        def too_big():
            return ValidationError(
                f"File bahut badi hai (>{cap} bytes) / upload exceeds "
                f"the {cap}-byte cap (max_upload_bytes); server ka "
                "per-file default 10 MiB hai")

        path = None
        if isinstance(source, (str, os.PathLike)):
            path = os.fspath(source)
            filename = filename or os.path.basename(path)
        elif isinstance(source, (bytes, bytearray)):
            if len(source) > cap:
                raise too_big()
        elif hasattr(source, "read"):
            filename = filename or os.path.basename(
                getattr(source, "name", "") or "")
        else:
            raise ValidationError(
                "source path, bytes ya binary file object hona chahiye")
        safe_name = re.sub(r'[\r\n"\\/]', "_", filename or "").strip()
        ext = os.path.splitext(safe_name)[1].lower()
        if ext not in self._ALLOWED_EXTS:
            raise ValidationError(
                f"filename extension {ext or '(none)'!r} allowed nahi hai; "
                f"chalega: {sorted(self._ALLOWED_EXTS)} — "
                "bytes upload me filename='note.txt' jaisa naam do")
        if path is not None:
            if os.path.getsize(path) > cap:
                raise too_big()
            with open(path, "rb") as handle:
                content = handle.read(cap + 1)
        elif isinstance(source, (bytes, bytearray)):
            content = bytes(source)
        else:
            chunks, total = [], 0
            while total <= cap:
                chunk = source.read(min(1024 * 1024, cap + 1 - total))
                if not chunk:
                    break
                if not isinstance(chunk, (bytes, bytearray)):
                    raise ValidationError(
                        "file object binary mode me khula hona chahiye")
                chunks.append(bytes(chunk))
                total += len(chunk)
            content = b"".join(chunks)
        if len(content) > cap:
            raise too_big()
        self._ensure_csrf()
        url = self.base_url + "/api/v1/files?" + urllib.parse.urlencode(
            {"filename": safe_name})
        headers = self._headers(
            {"Content-Type": "application/octet-stream"},
            path="/api/v1/files")
        request = urllib.request.Request(
            url, data=content, headers=headers, method="POST")
        response, deadline = self._open(request)
        status = response.getcode()
        raw = self._read_capped(response, deadline)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError,
                RecursionError) as exc:
            if status >= 400:
                raise error_from_envelope(status, {}) from exc
            raise ProtocolError(
                "Upload response JSON envelope nahi hai", status=status) from exc
        if isinstance(payload, dict) and payload.get("ok") is True:
            data = payload.get("data") or {}
            return data.get("file", data) if isinstance(data, dict) else data
        raise error_from_envelope(
            status, payload.get("error") if isinstance(payload, dict) else {},
            retry_after=self._retry_after(response.headers))

    def list_files(self, *, limit: Optional[int] = 50, offset: int = 0) -> dict:
        """``{"files": [...], "limit", "offset", "total"}``.

        Server gap (Task 35): the server returns only ``files`` — no
        total. ``limit``/``offset`` echo the request; ``total`` is
        None until the server sends it (never faked).
        """
        _check_pagination(limit, offset)
        params = [("offset", str(offset))]
        if limit is not None:
            params.append(("limit", str(limit)))
        data = self._request_json("GET", "/api/v1/files", params=params)
        if isinstance(data, dict):
            data.setdefault("limit", limit)
            data.setdefault("offset", offset)
            data.setdefault("total", None)
        return data

    def _open_download(self, file_id):
        path = f"/api/v1/files/{_check_id(file_id, 'file id')}"
        request = urllib.request.Request(
            self.base_url + path, headers=self._headers(path=path),
            method="GET")
        response, deadline = self._open(request)
        status, headers = response.getcode(), response.headers
        if status >= 400:
            raw = self._read_capped(response, deadline)
            raise self._error_from_body(raw, status, headers)
        return response, deadline

    def download_file(self, file_id) -> bytes:
        """Raw bytes of one file (not an envelope response), held
        in memory under ``max_response_bytes`` (default 16 MiB,
        Audit4 M6); past it ProtocolError. ``download_to`` streams
        to disk under the same cap/deadline."""
        response, deadline = self._open_download(file_id)
        return self._read_capped(response, deadline)

    def download_to(self, file_id, dest: Union[str, os.PathLike]) -> str:
        """Stream a download into ``dest``; returns the path written.

        Chunks go to a temp file in the destination directory and
        are renamed into place only on success, so a cap/timeout/
        network failure leaves no partial file at ``dest``. The
        ``max_response_bytes`` cap and overall ``timeout`` deadline
        still apply (Audit4 M5/M6)."""
        dest_path = os.fspath(dest)
        response, deadline = self._open_download(file_id)
        status = response.getcode()
        cap = self.max_response_bytes
        dest_dir = os.path.dirname(os.path.abspath(dest_path))
        tmp_path = None
        try:
            declared = response.headers.get("Content-Length")
            try:
                declared = int(declared) if declared is not None else None
            except (TypeError, ValueError):
                declared = None
            if declared is not None and declared > cap:
                raise ProtocolError(
                    f"Server ka jawab bahut bada hai (>{cap} bytes) / "
                    f"response body exceeds the {cap}-byte cap "
                    f"(max_response_bytes)",
                    code="response_too_large", status=status)
            fd, tmp_path = tempfile.mkstemp(
                dir=dest_dir, prefix=".gharbase-download-")
            total = 0
            read_chunk = getattr(response, "read1", None) or response.read
            with os.fdopen(fd, "wb") as handle:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise NetworkError(
                            "Server ne samay par jawab pura nahi diya / "
                            "response body did not finish within the "
                            "timeout", code="timeout", status=status)
                    self._set_socket_timeout(response, remaining)
                    try:
                        chunk = read_chunk(65536)
                    except (TimeoutError, OSError) as exc:
                        raise NetworkError(
                            "Server ne samay par jawab pura nahi diya / "
                            "response body did not finish within the "
                            "timeout"
                            if time.monotonic() >= deadline else
                            "Server se sampark toot gaya / connection "
                            "lost while reading the response",
                            code="timeout"
                            if time.monotonic() >= deadline
                            else "network_error",
                            status=status) from exc
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > cap:
                        raise ProtocolError(
                            f"Server ka jawab bahut bada hai (>{cap} "
                            f"bytes) / response body exceeds the "
                            f"{cap}-byte cap (max_response_bytes)",
                            code="response_too_large", status=status)
                    handle.write(chunk)
            os.replace(tmp_path, dest_path)
            tmp_path = None
            return dest_path
        finally:
            response.close()
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def delete_file(self, file_id) -> dict:
        """Delete one of my files; returns ``{"deleted": True, "id"}``."""
        return self._request_json(
            "DELETE", f"/api/v1/files/{_check_id(file_id, 'file id')}")

    # -- realtime (SSE) ------------------------------------------------

    def subscribe(self, table: Optional[str] = None, *,
                  timeout: Optional[float] = None) -> Iterator[Event]:
        """Yield realtime :class:`Event`s from
        ``GET /api/v1/events?table=<table>`` (server contract, Task 35;
        table is required — the server has no all-tables stream).

        Events are ``row.created`` / ``row.updated`` / ``row.deleted``
        with ``data = {"table": ..., "row": {...}}``. Heartbeat comment
        frames are skipped. Closing the generator (``break`` +
        ``gen.close()``) closes the connection.

        Connect/headers are bounded by ``timeout`` (default: the
        client timeout); the stream itself is then long-lived
        (Audit4 M5). An explicit ``timeout=`` also acts as the
        idle socket timeout while streaming. Server ``retry:``
        hints are clamped to 250..30000 ms (M4; this SDK does not
        auto-reconnect — wrap in your own loop). One SSE line/event
        is capped at ``max_sse_event_bytes`` (default 1 MiB, M6);
        past it ProtocolError is raised and the connection dropped.
        """
        if table is None:
            raise ValidationError(
                "subscribe ko table ka naam chahiye / table is required")
        _check_table(table)
        path = "/api/v1/events"
        url = self.base_url + path + "?" + urllib.parse.urlencode(
            {"table": table})
        headers = self._headers({"Accept": "text/event-stream"},
                                path=path)
        request = urllib.request.Request(url, headers=headers, method="GET")
        budget = self.timeout if timeout is None \
            else _check_timeout(timeout)
        response, deadline = self._open(request, timeout=budget)
        status = response.getcode()
        if status >= 400:
            raw = self._read_capped(response, deadline)
            raise self._error_from_body(raw, status, response.headers)
        # Headers accepted: stream is long-lived. Only an explicit
        # timeout stays as the idle socket timeout.
        self._set_socket_timeout(response, timeout)
        try:
            yield from _parse_sse(
                _bounded_lines(response, self.max_sse_event_bytes),
                max_event_bytes=self.max_sse_event_bytes)
        except (TimeoutError, OSError) as exc:
            raise NetworkError(
                "Realtime connection toot gaya / realtime stream "
                "connection lost", code="network_error") from exc
        finally:
            response.close()

    @property
    def session_token(self) -> Optional[str]:
        """Current session token (for resume via ``session_token=``),
        or None when logged out. Canonical name wins (Audit4 M2):
        on https the __Host- cookie, on http only the plain one.
        Treat it like a password."""
        self._prune_cookies()
        if self._scheme == "https":
            entry = self._cookies.get(self._host_session_cookie) \
                or self._cookies.get(self.session_cookie)
        else:
            entry = self._cookies.get(self.session_cookie)
        return entry["value"] if entry else None

    def __repr__(self):
        # base_url is a validated origin — never userinfo (M3).
        return f"GharBaseClient({self.base_url!r})"


def _bounded_lines(response, max_bytes: int) -> Iterator[bytes]:
    """Yield ``\\n``-terminated lines from a stream without ever
    buffering more than ``max_bytes`` for one line (Audit4 M6).
    Scans only newly arrived bytes (no O(n^2) rescan)."""
    # Fuzz round 33: an absurd cap crashed the compare raw or
    # silently disabled the bound; it is a typed protocol
    # refusal like an over-cap line.
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) \
            or not 1 <= max_bytes <= _MAX_CAP_BYTES:
        raise ProtocolError(
            "Realtime cap sahi nahi hai / SSE byte cap must be a "
            "positive integer", code="sse_bad_cap")
    buffer = bytearray()
    pos = 0  # consumed offset (Audit9 platform L6: deleting
    # from the front per line memmoved the remainder each time
    # -- quadratic on tiny lines; compact amortised instead)
    start = 0  # scan offset inside buffer
    read_chunk = getattr(response, "read1", None) or response.read
    while True:
        newline = buffer.find(b"\n", start)
        if newline != -1:
            line = bytes(buffer[pos:newline + 1])
            pos = newline + 1
            start = pos
            if pos == len(buffer):
                buffer.clear()
                pos = start = 0
            elif pos >= 65536:
                del buffer[:pos]
                start -= pos
                pos = 0
            yield line
            continue
        start = len(buffer)
        if len(buffer) - pos > max_bytes:
            raise ProtocolError(
                f"Realtime event bahut bada hai (>{max_bytes} bytes) / "
                f"SSE line/event exceeds the {max_bytes}-byte cap",
                code="sse_event_too_large")
        chunk = read_chunk(65536)
        if not chunk:
            break
        # Fuzz round 33: a stream returning non-bytes crashed
        # extend() raw, and one returning far more than asked
        # was buffered whole before the cap check -- unbounded
        # memory from a hostile/buggy server.
        if not isinstance(chunk, (bytes, bytearray)) \
                or len(chunk) > 65536:
            raise ProtocolError(
                "Realtime stream sahi nahi hai / SSE stream "
                "returned an absurd chunk", code="sse_bad_chunk")
        buffer.extend(chunk)
    if len(buffer) > pos:
        if len(buffer) - pos > max_bytes:
            raise ProtocolError(
                f"Realtime event bahut bada hai (>{max_bytes} bytes) / "
                f"SSE line/event exceeds the {max_bytes}-byte cap",
                code="sse_event_too_large")
        yield bytes(buffer[pos:])


def _parse_sse(lines: Iterable[bytes], *,
               max_event_bytes: int = DEFAULT_MAX_SSE_EVENT_BYTES
               ) -> Iterator[Event]:
    """Parse an SSE byte-line stream (spec: fields, comments, multi-line
    ``data:``, blank line dispatches). ``retry:`` hints are clamped
    to 250..30000 ms (Audit4 M4); one line/event past
    ``max_event_bytes`` raises ProtocolError (M6)."""
    max_event_bytes = _check_cap(max_event_bytes, "max_sse_event_bytes")
    # Fuzz round 30: absurd line containers/items leaked raw
    # TypeError/AttributeError into the SSE loop; they are a
    # typed protocol refusal instead.
    if isinstance(lines, (str, bytes, bytearray)):
        raise ProtocolError(
            "Realtime stream sahi nahi hai / SSE lines must be "
            "an iterable of byte lines", code="sse_bad_lines")
    try:
        iterator = iter(lines)
    except TypeError:
        raise ProtocolError(
            "Realtime stream sahi nahi hai / SSE lines must be "
            "an iterable of byte lines", code="sse_bad_lines") from None
    event_name, data_lines, event_id, retry = "message", [], None, None
    data_bytes = 0
    for raw in iterator:
        if not isinstance(raw, (bytes, bytearray)):
            raise ProtocolError(
                "Realtime stream sahi nahi hai / SSE lines must "
                "be byte lines", code="sse_bad_lines")
        if len(raw) > max_event_bytes:
            raise ProtocolError(
                f"Realtime event bahut bada hai (>{max_event_bytes} "
                f"bytes) / SSE line/event exceeds the "
                f"{max_event_bytes}-byte cap",
                code="sse_event_too_large")
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            if data_lines or event_name != "message":
                text = "\n".join(data_lines)
                try:
                    data: Any = json.loads(text) if text else None
                except (json.JSONDecodeError, RecursionError):
                    # Audit8 L2: deep data falls back to text like
                    # any other non-JSON payload, never a raw crash.
                    data = text
                yield Event(event=event_name, data=data,
                            id=event_id, retry=retry)
            event_name, data_lines, retry = "message", [], None
            data_bytes = 0
            continue
        if line.startswith(":"):
            continue  # heartbeat comment
        field, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if field == "data":
            data_bytes += len(value.encode("utf-8")) + 1
            if data_bytes > max_event_bytes:
                raise ProtocolError(
                    f"Realtime event bahut bada hai "
                    f"(>{max_event_bytes} bytes) / SSE line/event "
                    f"exceeds the {max_event_bytes}-byte cap",
                    code="sse_event_too_large")
            data_lines.append(value)
        elif field == "event":
            event_name = value or "message"
        elif field == "id" and "\x00" not in value:
            event_id = value
        elif field == "retry" and value.isascii() and value.isdigit():
            # Clamp (M4); length guard avoids huge-int conversion.
            retry = SSE_RETRY_MAX_MS if len(value) > 10 \
                else clamp_sse_retry(int(value))
    # Trailing event without final blank line is dropped per SSE spec.


__all__ = ["GharBaseClient", "Event", "__version__", "GharBaseError",
           "DEFAULT_MAX_RESPONSE_BYTES", "DEFAULT_MAX_SSE_EVENT_BYTES",
           "DEFAULT_MAX_UPLOAD_BYTES", "DEFAULT_MAX_PAGES",
           "SSE_RETRY_MIN_MS", "SSE_RETRY_MAX_MS", "clamp_sse_retry"]
