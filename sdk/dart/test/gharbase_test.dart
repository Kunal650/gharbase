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
  final mfa = MfaRequiredError('code dalo',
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
  ]) {
    final c = GharBaseClient(good);
    check('good base url $good', c.baseUrl == good);
    c.close();
  }
  // Audit4 M1/M2: API key clear/set, bura token refuse.
  final keyClient =
      GharBaseClient('http://127.0.0.1:8765', apiKey: 'fake' + '-key');
  check('api key set hai', keyClient.apiKey == 'fake-key');
  keyClient.clearApiKey();
  check('api key clear', keyClient.apiKey == null);
  keyClient.setApiKey('fake-key-2');
  check('api key phir set', keyClient.apiKey == 'fake-key-2');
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
  check('login session canonical', live.sessionToken == 'good-tok');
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

  print('$_passed passed, $_failed failed');
  if (_failed > 0) exitCode = 1;
}
