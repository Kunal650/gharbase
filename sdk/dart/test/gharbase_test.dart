/// Zero-dependency tests: `dart run test/gharbase_test.dart`
/// (package:test nahi chahiye; fail par exit code 1).
/// Live server test conformance harness mein hai
/// (sdk/dart/conformance_check.py) — yahan sirf client-side
/// validation, filter encoding aur error mapping hai.
import 'dart:convert';
import 'dart:io';

import 'package:gharbase/gharbase.dart';

int _passed = 0;
int _failed = 0;

void check(String name, bool condition) {
  if (condition) {
    _passed++;
    print('ok - $name');
  } else {
    _failed++;
    print('FAIL - $name');
  }
}

void checkThrows(String name, void Function() body) {
  try {
    body();
    check(name, false);
  } on ValidationError {
    check(name, true);
  }
}

Future<void> checkThrowsAsync(
    String name, Future<Object?> Function() body) async {
  try {
    await body();
    check(name, false);
  } on ValidationError {
    check(name, true);
  }
}

Future<void> main() async {
  // Filter encoding: column:op:<JSON value>, type bacha rahe.
  check('filter int', const GharFilter('balance', 'gte', 100).encode() ==
      'balance:gte:100');
  check('filter hindi text',
      const GharFilter('title', 'search_hi', 'किताब').encode() ==
          'title:search_hi:"किताब"');
  check('filter in list',
      const GharFilter('id', 'in', [1, 2]).encode() == 'id:in:[1,2]');
  checkThrows('filter bad op',
      () => const GharFilter('x', 'drop', 1).encode());

  // Base URL validation.
  checkThrows('bad base url', () => GharBaseClient('ftp://x'));
  checkThrows('empty base url', () => GharBaseClient(''));
  final gb = GharBaseClient('http://127.0.0.1:8765/');
  check('trailing slash kata', gb.baseUrl == 'http://127.0.0.1:8765');
  check('session null pehle', gb.sessionToken == null);

  // Client-side validation, server tak jane se pehle.
  await checkThrowsAsync(
      'bad table', () => gb.listRows('Grahak; DROP'));
  await checkThrowsAsync(
      'limit zyada', () => gb.listRows('grahak', limit: 101));
  await checkThrowsAsync('offset+cursor dono',
      () => gb.listRows('grahak', offset: 5, cursor: 'abc'));
  await checkThrowsAsync(
      'search_hi khali', () => gb.searchHi('kitabein', 'title', '  '));
  await checkThrowsAsync('upload bad ext',
      () => gb.uploadFile([1, 2, 3], 'shell.php'));
  await checkThrowsAsync(
      'webhook bad key', () => gb.updateWebhook(1, {'secret': 'x'}));
  await checkThrowsAsync('mfa dono tareeke',
      () => gb.login('a' '@b.in', 'lamba-raaz-151',
          mfaCode: '123456', mfaCodeProvider: (_) async => '123456'));
  await checkThrowsAsync(
      'mfa khali challenge', () => gb.completeMfaLogin(' ', '123456'));
  checkThrows('subscribe bad table', () => gb.subscribe('bad table'));
  gb.close();

  // Error mapping: Hindi pehle, type sahi.
  final auth = errorFromEnvelope(401, {
    'code': 'unauthenticated',
    'message_hi': 'पहले लॉगिन करो',
    'message_en': 'Login first',
  });
  check('auth error type', auth is AuthError);
  check('hindi message pehle', auth.message == 'पहले लॉगिन करो');
  check('english bacha hai', auth.messageEn == 'Login first');
  final rate = errorFromEnvelope(
      429, {'code': 'rate_limited', 'message_en': 'Slow down'},
      retryAfter: 30);
  check('rate limit type+retry',
      rate is RateLimitError && rate.retryAfter == 30);
  // Naam serverErr hai: neeche nakli HttpServer bhi `server` hai
  // (ek hi scope mein do `server` Dart mein compile nahi hota).
  final serverErr = errorFromEnvelope(500, null);
  check('server error type', serverErr is ServerError);
  // Type GharBaseError rakha hai taaki neeche `is AuthError`
  // check asal ho (MfaRequiredError type par analyzer use
  // unnecessary_type_check warning deta hai).
  final GharBaseError mfa = MfaRequiredError('code dalo',
      challengeToken: 'ch-1', expiresAt: 123);
  check('mfa error auth hai', mfa is AuthError && mfa.status == 200);

  // Audit4 H1: redirect follow nahi hota, typed ProtocolError.
  var attackerHits = 0;
  final attacker = await HttpServer.bind('127.0.0.1', 0);
  attacker.listen((req) async {
    attackerHits++;
    req.response.write('{"ok":true,"data":{}}');
    await req.response.close();
  });
  for (final code in [301, 302, 303, 307, 308]) {
    final origin = await HttpServer.bind('127.0.0.1', 0);
    origin.listen((req) async {
      await req.drain<void>();
      req.response.statusCode = code;
      req.response.headers.set('location',
          'http://127.0.0.1:${attacker.port}/steal');
      req.response.headers
          .add('set-cookie', 'gb_session=planted; Path=/');
      await req.response.close();
    });
    final redir = GharBaseClient('http://127.0.0.1:${origin.port}',
        sessionToken: 'sess-' 'raaz', apiKey: 'key-' 'raaz');
    try {
      await redir.login('a@example.com', 'raaz-' 'password');
      check('redirect $code refused', false);
    } on ProtocolError catch (e) {
      check('redirect $code refused',
          e.code == 'redirect_refused' && e.status == code);
    }
    check('redirect $code planted cookie nahi',
        redir.sessionToken != 'planted');
    redir.close();
    await origin.close(force: true);
  }
  check('attacker ko kuch nahi mila', attackerHits == 0);
  await attacker.close(force: true);

  // Audit4 M3: base URL sakht hai, userinfo error mein nahi aata.
  var badIndex = 0;
  for (final bad in [
    'http://user:' + 'FAKEPW' + '@127.0.0.1:8765',
    'http://127.0.0.1:8765/path',
    'http://127.0.0.1:8765/?x=1',
    'http://127.0.0.1:8765/#frag',
    'http://example.com:8765',
    'https://user@example.com',
    'javascript:alert(1)',
    '//127.0.0.1:8765',
    // Audit22 M3: typed IDN/deviation hosts refuse; xn-- below.
    'https://\u212a.example.com',
    'https://fa\u00df.example.com',
    'https://m\u00fcnchen.de',
    // Audit28 M2: Cherokee/Adlam/Old Hungarian, format
    // char, leading combining, RTL+digit, unicode-digit
    // hosts refuse (all non-ASCII typed hosts do here).
    'https://\u13a0\u00fc.example.com',
    'https://\u{1e900}\u00fc.example.com',
    'https://\u{10c80}\u00fc.example.com',
    'https://a\u0600\u00fc.example.com',
    'https://\u0301\u00fc.example.com',
    'https://\u05d01.example.com',
    'https://\u0661a.example.com',
    'https://x.\u0967\u0968\u0969',
    // Audit24 L6 parity vectors.
    'https://bad_host.example.com',
    'https://@example.com',
    'https://example.com:0',
    // Audit25 L7 parity vectors.
    'https://example.123',
    // Audit26 L3: hex TLD + alternative roots.
    'https://example.0x7f', 'https://x.gnu',
    'https://x.root',
    // Audit27 L2: next alt roots + numeric final labels.
    'https://x.tor', 'https://x.ipfs', 'https://x.dao',
    'https://x.0b111', 'https://x.0o177', 'https://x.1e3',
    'https://x.+123', 'https://x.0x', 'https://x.00x7f',
    // Audit28 L2: next suffixes, sslip/nip, resolver
    // hosts, LDH punctuation.
    'https://x.mesh', 'https://x.ygg', 'https://x.chaos',
    'https://x.earn', 'https://x.pod', 'https://x.node',
    'https://x.namespace', 'https://x.cluster', 'https://x.svc.cluster',
    'https://x.zookeeper', 'https://x.rabbitmq', 'https://x.kafka',
    'https://x.redis', 'https://x.postgres', 'https://x.mysql',
    'https://x.mongo', 'https://x.elasticsearch', 'https://127.0.0.1.sslip.io',
    'https://169.254.169.254.sslip.io', 'https://127-0-0-1.sslip.io', 'https://127-0-0-1.nip.io',
    'https://10-0-0-1.sslip.io', 'https://192-168-1-1.sslip.io', 'https://traefik.me',
    'https://local.gd', 'https://routerlogin.net', 'https://tplinkwifi.net',
    'https://x.a!b', 'https://x.a$b', 'https://x.a|b',
    'https://x.+', 'https://x.1,000',
    // Audit29 L2: next suffixes/DDNS/metadata/wildcard spellings.
    'https://x.base', 'https://x.lokinet', 'https://x.mastodon', 'https://x.deployment',
    'https://x.memcached', 'https://x.synology', 'https://x.duckdns.org',
    'https://x.ngrok-free.app', 'https://x.trycloudflare.com', 'https://metadata.goog',
    'https://0177.0.0.1.sslip.io', 'https://2130706433.sslip.io', 'https://0x7f000001.sslip.io',
    'https://127.1.sslip.io', 'https://127.0.0.1.xip.io',
    // Audit30 L2: next suffixes/DDNS/metadata/embedded suffix-label.
    'https://x.anon', 'https://x.nextcloud', 'https://x.supabase',
    'https://x.fritzbox', 'https://x.intra', 'https://x.vpn',
    'https://x.github', 'https://x.azurewebsites', 'https://x.ddnsfree.com',
    'https://x.pinggy.link', 'https://x.cfargotunnel.com', 'https://metadata.server',
    'https://metadata.google.com', 'https://instance-data', 'https://127.0.0.1.app.sslip.io',
    'https://127-0-0-1-app.sslip.io', 'https://2130706433.app.sslip.io', 'https://0x7f000001.app.sslip.io',
    // Audit31 L2/L6: service/DDNS/metadata + Hanifi Rohingya.
    'https://x.wpad', 'https://x.kerberos', 'https://x.homeassistant', 'https://x.signal',
    'https://x.fidonet', 'https://x.systat2', 'https://x.cloudflareaccess.com', 'https://x.ts.net',
    'https://x.dyndns-home.com', 'https://x.servehttp.com', 'https://metadata.azure.com',
    'https://imds.azure.com', 'https://instance-metadata', 'https://\u{10d00}\u00fc.example.com',
    // Audit32 L2/L6: service/DDNS/metadata + next IDNA blocks.
    'https://x.lpd', 'https://x.printer', 'https://x.postgresql', 'https://x.hikvision',
    'https://x.homebridge', 'https://x.kulp', 'https://x.ddnss.de', 'https://x.hopto.org',
    'https://x.tplinkdns.com', 'https://x.synology.me', 'https://x.ngrok.dev',
    'https://x.sslip.io', 'https://x.netbird.cloud', 'https://x.tailscale.net',
    'https://metadata.google', 'https://metadata.aliyun.com', 'https://metadata.openstack.org',
    'https://ec2-metadata', 'https://metadata.ecs.internal', 'https://\u{11b60}\u00fc.example.com',
    'https://\u{16120}\u00fc.example.com', 'https://\u{10960}\u00fc.example.com',
    'https://\u{16ea0}\u00fc.example.com', 'https://\u{18d20}\u00fc.example.com',
    // Audit33 L2/L6: service/DDNS/metadata + IDNA tails.
    'https://x.snmptrap', 'https://x.mibox', 'https://x.i2p', 'https://x.crabdance.com',
    'https://x.plex.direct', 'https://127.0.0.1.plex.direct', 'https://metadata.oracle.com',
    'https://metadata.aws', 'https://\u{620}\u00fc.example.com',
    'https://\u{16d70}\u00fc.example.com',
    // Audit34 L2: service/DDNS/tunnel/metadata/localho.st tails.
    'https://x.wemo', 'https://x.fortinet', 'https://x.podman',
    'https://x.devtunnels.ms', 'https://x.dyndns-free.com', 'https://metadata.contabo.com',
    'https://metadata.gcp.cloud', 'https://instance-data.cloud', 'https://127.0.0.1.localho.st',
    'https://x.localho.st',
    // Audit35 L2: service/DDNS/tunnel/metadata/inlets tails.
    'https://x.homey', 'https://x.wireguard', 'https://x.freemyip.com', 'https://metadata.gcp.network', 'https://metadata.digitalocean.cloud', 'https://127.0.0.1.inlets.dev',
    'https://x.sengled', 'https://x.bosch', 'https://x.local', 'https://x.fritz.box', 'https://x.no-ip.us', 'https://metadata.heroku.com', 'https://127.0.0.1.feste-ip.net',
    'https://x.sharp', 'https://x.intel', 'https://sharp', 'https://x.no-ip.io', 'https://x.ngrok.xyz', 'https://metadata.heroku.io', 'https://token.io', 'https://127.0.0.1.ddns.io',
    'https://example.com..',
    r'https://example.com\evil.example',
  ]) {
    checkThrows('bad base url ${badIndex++}', () => GharBaseClient(bad));
  }
  try {
    GharBaseClient('http://user:' + 'FAKEPW' + '@127.0.0.1:8765');
    check('userinfo error mein pw nahi', false);
  } on ValidationError catch (e) {
    check('userinfo error mein pw nahi', !e.message.contains('FAKEPW'));
  }
  for (final good in [
    'http://localhost:8765',
    'http://127.0.0.2:8765',
    'http://[::1]:8765',
    'https://example.com',
    'https://xn--mnchen-3ya.de',
  ]) {
    final c = GharBaseClient(good);
    check('good base url $good', c.baseUrl == good);
    c.close();
  }
  // Audit4 M1/M2: API key clear/set, bura token refuse.
  final keyClient =
      GharBaseClient('http://127.0.0.1:8765', apiKey: 'fake' + '-key');
  check('api key set hai', keyClient.apiKey == 'fake' + '-key');
  keyClient.clearApiKey();
  check('api key clear', keyClient.apiKey == null);
  keyClient.setApiKey('fake-' + 'key-2');
  check('api key phir set', keyClient.apiKey == 'fake' + '-key-2');
  checkThrows('api key whitespace', () => keyClient.setApiKey('a b'));
  keyClient.close();
  checkThrows(
      'session token injection',
      () => GharBaseClient('http://127.0.0.1:8765',
          sessionToken: 'tok; evil=1'));

  // Audit4 M1/M2/M5: nakli local server par asal vyavhaar.
  final seen = <String, Map<String, String?>>{};
  var mode = 'ok';
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((request) async {
    final path = request.uri.path;
    seen[path] = {
      'cookie': request.headers.value('cookie'),
      'auth': request.headers.value('authorization'),
    };
    await request.drain<void>();
    void sendJson(int status, Object body, [List<String>? cookies]) {
      request.response.statusCode = status;
      request.response.headers.contentType = ContentType.json;
      if (cookies != null) {
        for (final c in cookies) {
          request.response.headers.add('set-cookie', c);
        }
      }
      request.response.write(jsonEncode(body));
      request.response.close();
    }

    if (path == '/api/v1/auth/login' && mode == 'mfa') {
      sendJson(200, {
        'ok': true,
        'data': {'mfa_required': true, 'challenge_token': 'chal-1'}
      });
    } else if (path == '/api/v1/auth/login') {
      sendJson(200, {
        'ok': true,
        'data': {
          'user': {'email': 'ram@example.com'},
          'csrf_token': 'csrf-1'
        }
      }, [
        'evil=1; Path=/',
        '__Host-gb_session=host-tok; Secure; Path=/',
        'gb_session=good-tok; Path=/; Max-Age=3600',
      ]);
    } else if (path == '/api/v1/health' && mode == 'path-cookie') {
      sendJson(200, {
        'ok': true,
        'data': {'status': 'ok'}
      }, [
        'gb_session=admin-tok; Path=/admin'
      ]);
    } else if (path == '/api/v1/health' && mode == 'slow') {
      try {
        request.response.headers.contentType = ContentType.json;
        request.response.write('{"ok":true');
        await request.response.flush();
        await Future<void>.delayed(const Duration(seconds: 2));
        request.response.write(',"data":{}}');
        await request.response.close();
      } on Object {
        // Client timeout par chala gaya; kuch nahi karna.
      }
    } else if (path == '/api/v1/health') {
      sendJson(200, {
        'ok': true,
        'data': {'status': 'ok'}
      });
    } else if (path == '/api/v1/auth/logout') {
      sendJson(500, {
        'ok': false,
        'error': {'code': 'internal', 'message_en': 'boom'}
      });
    } else if (path == '/api/v1/tables/grahak/rows') {
      sendJson(200, {
        'ok': true,
        'data': {
          'rows': <Object?>[],
          'limit': 50,
          'offset': 0,
          'total': 0,
          'next_cursor': null
        }
      });
    } else {
      sendJson(404, {
        'ok': false,
        'error': {'code': 'not_found', 'message_en': 'no'}
      });
    }
  });
  final base = 'http://127.0.0.1:${server.port}';
  final live = GharBaseClient(base, apiKey: 'fake' + '-key');
  await live.login('ram@example.com', 'fake-password');
  check('login session canonical', live.sessionToken == 'good' + '-tok');
  await live.listRows('grahak');
  check('cookie sirf canonical',
      seen['/api/v1/tables/grahak/rows']?['cookie'] == 'gb_session=good-tok');
  check('api key table route par',
      seen['/api/v1/tables/grahak/rows']?['auth'] == 'Bearer fake-key');
  mode = 'path-cookie';
  await live.health();
  await live.listRows('grahak');
  check('Path=/admin cookie /api par nahi',
      seen['/api/v1/tables/grahak/rows']?['cookie'] == null);
  mode = 'ok';
  await live.login('ram@example.com', 'fake-password');
  var logoutThrew = false;
  try {
    await live.logout();
  } on ServerError {
    logoutThrew = true;
  }
  check('logout server error par bhi saaf',
      logoutThrew && live.apiKey == null && live.sessionToken == null);
  await live.listRows('grahak');
  check('logout ke baad auth/cookie nahi',
      seen['/api/v1/tables/grahak/rows']?['auth'] == null &&
          seen['/api/v1/tables/grahak/rows']?['cookie'] == null);
  live.close();

  mode = 'mfa';
  final mfaClient = GharBaseClient(base, apiKey: 'fake' + '-key');
  var mfaThrew = false;
  try {
    await mfaClient.login('ram@example.com', 'fake-password');
  } on MfaRequiredError {
    mfaThrew = true;
  }
  check('mfa-pending par api key band',
      mfaThrew && mfaClient.apiKey == null);
  await mfaClient.listRows('grahak');
  check('mfa-pending auth nahi jata',
      seen['/api/v1/tables/grahak/rows']?['auth'] == null);
  mfaClient.close();

  mode = 'slow';
  final slowClient =
      GharBaseClient(base, timeout: const Duration(milliseconds: 300));
  final watch = Stopwatch()..start();
  var slowThrew = false;
  try {
    await slowClient.health();
  } on NetworkError {
    slowThrew = true;
  }
  check('timeout body ko bhi bandhta hai',
      slowThrew && watch.elapsedMilliseconds < 1500);
  slowClient.close();
  await server.close(force: true);

  // Audit4 L1: filter column grammar injection band.
  checkThrows('filter bad column colon',
      () => const GharFilter('a:b', 'eq', 1).encode());
  checkThrows('filter bad column injection',
      () => GharFilter('hidden_col:search_hi:"x",name', 'eq', 1)
          .encode());
  checkThrows('filter bad column uppercase',
      () => const GharFilter('Balance', 'eq', 1).encode());
  checkThrows('filter bad column empty',
      () => const GharFilter('', 'eq', 1).encode());
  checkThrows('filter nan value',
      () => GharFilter('balance', 'eq', double.nan).encode());
  await checkThrowsAsync('search_hi bad column',
      () => gb.searchHi('kitabein', 'a:b', 'kitab'));

  // Audit4 L12: MFA code sirf string/int.
  await checkThrowsAsync(
      'mfa bool code', () => gb.completeMfaLogin('chal', true));
  await checkThrowsAsync(
      'mfa double code', () => gb.completeMfaLogin('chal', 1.5));
  await checkThrowsAsync('mfa list code',
      () => gb.completeMfaLogin('chal', [1, 2, 3]));
  await checkThrowsAsync(
      'mfa negative int code', () => gb.completeMfaLogin('chal', -1));

  // Audit4 L3: challenge toString mein nahi.
  check('mfa toString redacted',
      !mfa.toString().contains('ch-1') &&
          mfa.toString().contains('[redacted]'));

  // Audit4 L5: fail setup stale session/user saaf kare.
  final stale = GharBaseClient('http://127.0.0.1:9',
      sessionToken: 'stale-token');
  stale.user = {'email': 'purana@example.com'};
  var setupThrew = false;
  try {
    await stale.setup('naya@example.com', 'lamba-raaz-151', 'tok');
  } on GharBaseError {
    setupThrew = true;
  }
  check('setup fail stale saaf',
      setupThrew && stale.sessionToken == null && stale.user == null);
  stale.close(force: true);

  // Audit4 L7/L8/L10 + L2 scope: local fake server.
  final seenAuth = <String, String?>{};
  final server2 = await HttpServer.bind('127.0.0.1', 0);
  server2.listen((request) async {
    seenAuth[request.uri.path] =
        request.headers.value(HttpHeaders.authorizationHeader);
    final path = request.uri.path;
    if (path.endsWith('/rows')) {
      request.response.headers.contentType = ContentType.json;
      request.response.write(jsonEncode({
        'ok': true,
        'data': {
          'rows': [
            {'id': 1}
          ],
          'limit': 100,
          'offset': 0,
          'total': 99,
          'next_cursor': 'SAME',
        },
      }));
    } else if (path.endsWith('/export.csv')) {
      request.response.headers.set('content-disposition',
          'attachment; filename="../../x.csv"');
      request.response.write('id\n1\n');
    } else if (path.endsWith('/events')) {
      request.response.statusCode = 302;
      request.response.headers
          .set(HttpHeaders.locationHeader, 'http://127.0.0.1/elsewhere');
      request.response.write('data: {"table":"x"}\n\n');
    } else {
      request.response.headers.contentType = ContentType.json;
      request.response
          .write(jsonEncode({'ok': true, 'data': {'tables': []}}));
    }
    await request.response.close();
  });
  final local = GharBaseClient('http://127.0.0.1:${server2.port}',
      apiKey: 'test' '-key');
  var cursorThrew = false;
  try {
    await local.iterRows('grahak').toList();
  } on ProtocolError {
    cursorThrew = true;
  }
  check('iterRows dohraaya cursor error', cursorThrew);
  final exported = await local.exportCsv('grahak');
  check('export filename basename', exported['filename'] == 'x.csv');
  var sseThrew = false;
  try {
    await local.subscribe('grahak').first;
  } on ProtocolError {
    sseThrew = true;
  }
  check('subscribe 302 protocol error', sseThrew);
  await local.listTables();
  check('api key table route par',
      seenAuth['/api/v1/tables'] == 'Bearer test-key');
  check('api key events par nahi',
      seenAuth['/api/v1/events'] == null);
  local.close(force: true);
  await server2.close(force: true);

  print('$_passed passed, $_failed failed');
  if (_failed > 0) exitCode = 1;
}
