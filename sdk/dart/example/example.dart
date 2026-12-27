/// GharBase Dart SDK example — nakli data, apne local server par chalao:
///   python3 -m gharbase serve --data ./data   (repo root se)
///   dart run example/example.dart http://127.0.0.1:8765
import 'dart:convert';

import 'package:gharbase/gharbase.dart';

Future<void> main(List<String> args) async {
  final base = args.isEmpty ? 'http://127.0.0.1:8765' : args[0];
  final gb = GharBaseClient(base);
  try {
    print('health: ${await gb.health()}');
    // Login: MFA account ho to code provider se manga jayega.
    final user = await gb.login(
      'ram@example.com',
      'mera-lamba-password',
      mfaCodeProvider: (challenge) async {
        print('MFA chahiye: ${challenge['message_hi']}');
        return null; // asal app yahan user se code legi
      },
    );
    print('Namaste, ${user['email']}');

    final page = await gb.listRows('grahak',
        filters: [const GharFilter('balance', 'gte', 100)],
        sort: '-balance',
        limit: 20);
    print('grahak rows: ${(page['rows'] as List).length}/${page['total']}');

    // Hindi samajhkar khoj: kitab se पुस्तक bhi milegi.
    final khoj = await gb.searchHi('kitabein', 'title', 'kitab');
    print('search_hi total: ${khoj['total']}');

    final record = await gb.uploadFile(
        utf8.encode('namaste duniya\n'), 'note.txt');
    print('uploaded: ${record['id']}');
    final bytes = await gb.downloadFile(record['id'] as Object);
    print('downloaded ${bytes.length} bytes');

    final sub = gb.subscribe('grahak').listen((event) {
      print('realtime: ${event.event} ${event.data}');
    });
    await Future<void>.delayed(const Duration(seconds: 2));
    await sub.cancel();
    await gb.logout();
  } on MfaRequiredError catch (e) {
    print('MFA code chahiye, challenge ${e.expiresAt} tak valid hai.');
  } on GharBaseError catch (e) {
    print('Gadbad: $e');
  } finally {
    gb.close();
  }
}
