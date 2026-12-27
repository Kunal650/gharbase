/// Zero-dependency tests: `dart run test/gharbase_test.dart`
/// (package:test nahi chahiye; fail par exit code 1).
/// Live server test conformance harness mein hai
/// (sdk/dart/conformance_check.py) — yahan sirf client-side
/// validation, filter encoding aur error mapping hai.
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
  final server = errorFromEnvelope(500, null);
  check('server error type', server is ServerError);
  final mfa = MfaRequiredError('code dalo',
      challengeToken: 'ch-1', expiresAt: 123);
  check('mfa error auth hai', mfa is AuthError && mfa.status == 200);

  print('$_passed passed, $_failed failed');
  if (_failed > 0) exitCode = 1;
}
