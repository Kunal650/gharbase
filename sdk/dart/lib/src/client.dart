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
    if (!_filterOps.contains(op)) {
      throw ValidationError(
          'Unknown filter operator $op; allowed: $_filterOps');
    }
    return '$column:$op:${jsonEncode(value)}';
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
class GharBaseClient {
  GharBaseClient(
    String baseUrl, {
    this.timeout = const Duration(seconds: 15),
    String? sessionToken,
    this.sessionCookie = 'gb_session',
    this.apiKey,
    this.language = 'hi',
    HttpClient? httpClient,
  })  : baseUrl = baseUrl.replaceAll(RegExp(r'/+$'), ''),
        _http = httpClient ?? HttpClient() {
    final parsed = Uri.tryParse(this.baseUrl);
    if (parsed == null ||
        (parsed.scheme != 'http' && parsed.scheme != 'https') ||
        parsed.host.isEmpty) {
      throw ValidationError(
          'baseUrl must be http(s)://host[:port], got $baseUrl');
    }
    if (sessionToken != null) {
      _cookies[sessionCookie] = sessionToken;
    }
  }

  final String baseUrl;
  final Duration timeout;
  final String sessionCookie;
  final String? apiKey;
  final String language;
  final HttpClient _http;
  final Map<String, String> _cookies = {};
  String? _csrfToken;

  /// Login ke baad ka user (server se jaisa aaya), warna null.
  Map<String, Object?>? user;

  /// Current session token (resume ke liye), logout par null.
  /// Password jaisa rakho.
  String? get sessionToken =>
      _cookies[sessionCookie] ?? _cookies['__Host-$sessionCookie'];

  /// HTTP client band karo. Kaam khatm par zaroor bulao.
  void close({bool force = false}) => _http.close(force: force);

  @override
  String toString() => 'GharBaseClient($baseUrl)';

  // -- plumbing --------------------------------------------------------

  void _applyHeaders(HttpClientRequest request, String path,
      {Map<String, String>? extra}) {
    request.headers.set(HttpHeaders.acceptHeader, 'application/json');
    request.headers.set(HttpHeaders.acceptLanguageHeader, language);
    request.headers.set(HttpHeaders.userAgentHeader,
        'GharBase-Dart-SDK/$gharbaseDartSdkVersion');
    if (_cookies.isNotEmpty) {
      request.headers.set(HttpHeaders.cookieHeader,
          _cookies.entries.map((e) => '${e.key}=${e.value}').join('; '));
    }
    // API key sirf table routes par (server contract, Task 33).
    if (apiKey != null && path.startsWith('/api/v1/tables')) {
      request.headers
          .set(HttpHeaders.authorizationHeader, 'Bearer $apiKey');
    }
    if (_csrfToken != null) {
      request.headers.set('X-CSRF-Token', _csrfToken!);
    }
    extra?.forEach(request.headers.set);
  }

  void _storeCookies(HttpHeaders headers) {
    final raw = headers[HttpHeaders.setCookieHeader];
    if (raw == null) return;
    for (final line in raw) {
      final first = line.split(';').first;
      final eq = first.indexOf('=');
      if (eq <= 0) continue;
      final name = first.substring(0, eq).trim();
      final value = first.substring(eq + 1).trim();
      final expired = value.isEmpty ||
          line.toLowerCase().replaceAll(' ', '').contains('max-age=0');
      if (expired) {
        _cookies.remove(name);
      } else {
        _cookies[name] = value;
      }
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
    if (_csrfToken != null || _cookies.isEmpty) return;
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

  Future<HttpClientResponse> _send(
    String method,
    String path, {
    Map<String, Object?>? query,
    List<int>? bodyBytes,
    String? contentType,
    Map<String, String>? extraHeaders,
    Duration? requestTimeout,
  }) async {
    try {
      final request = await _http
          .openUrl(method, _uri(path, query))
          .timeout(requestTimeout ?? timeout);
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
          await request.close().timeout(requestTimeout ?? timeout);
      _storeCookies(response.headers);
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
    final response = await _send(
      method,
      path,
      query: query,
      bodyBytes:
          body == null ? null : utf8.encode(jsonEncode(body)),
      contentType:
          body == null ? null : 'application/json; charset=utf-8',
    );
    final status = response.statusCode;
    final raw = await response.fold<BytesBuilder>(
        BytesBuilder(), (b, chunk) => b..add(chunk));
    final bytes = raw.takeBytes();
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
    final text = code is int
        ? code.toString().padLeft(6, '0')
        : code.toString().trim();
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

  /// Logout server par bhi, local cookie/CSRF bhi saaf (hamesha).
  Future<void> logout() async {
    try {
      await _requestJson('POST', '/api/v1/auth/logout', body: {});
    } finally {
      _clearAuthState();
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
  }) async {
    _checkTable(name);
    final body = <String, Object?>{
      if (readRule != null) 'read_rule': readRule,
      if (writeRule != null) 'write_rule': writeRule,
      if (ownerOnly != null) 'owner_only': ownerOnly,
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
  Stream<Map<String, Object?>> iterRows(
    String table, {
    int pageSize = 100,
    List<GharFilter>? filters,
    String? sort,
  }) async* {
    var offset = 0;
    String? cursor;
    while (true) {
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
    final response = await _send('GET', path);
    final status = response.statusCode;
    final builder = await response.fold<BytesBuilder>(
        BytesBuilder(), (b, chunk) => b..add(chunk));
    final bytes = builder.takeBytes();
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
      'filename': match?.group(1) ?? '$table.csv',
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
  }) async {
    return _asMap(await _requestJson('POST', '/api/v1/webhooks', body: {
      'name': name,
      'url': url,
      if (events != null) 'events': events,
      if (tables != null) 'tables': tables,
      if (fields != null) 'fields': fields,
    }));
  }

  Future<Map<String, Object?>> getWebhook(Object webhookId) async =>
      _asMap(await _requestJson(
          'GET', '/api/v1/webhooks/${_checkId(webhookId, 'webhook id')}'));

  /// name/url/events/tables/fields/enabled badlo (admin). Galat key
  /// client par hi ruk jati hai.
  Future<Map<String, Object?>> updateWebhook(
      Object webhookId, Map<String, Object?> changes) async {
    const allowed = {'name', 'url', 'events', 'tables', 'fields', 'enabled'};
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

  Future<Map<String, Object?>> deleteWebhook(Object webhookId) async =>
      _asMap(await _requestJson('DELETE',
          '/api/v1/webhooks/${_checkId(webhookId, 'webhook id')}'));

  /// Naya signing secret, ek baar dikhta hai; purana turant band.
  Future<Map<String, Object?>> rotateWebhookSecret(Object webhookId) async =>
      _asMap(await _requestJson(
          'POST',
          '/api/v1/webhooks/${_checkId(webhookId, 'webhook id')}/rotate-secret',
          body: {}));

  /// Test delivery queue karo aur ek bounded koshish abhi karo.
  Future<Map<String, Object?>> testWebhook(Object webhookId) async =>
      _asMap(await _requestJson(
          'POST',
          '/api/v1/webhooks/${_checkId(webhookId, 'webhook id')}/test',
          body: {}));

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
    final response = await _send(
      'POST',
      '/api/v1/files',
      query: {'filename': safeName},
      bodyBytes: bytes,
      contentType: 'application/octet-stream',
    );
    final status = response.statusCode;
    final builder = await response.fold<BytesBuilder>(
        BytesBuilder(), (b, chunk) => b..add(chunk));
    final raw = builder.takeBytes();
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
      {String? filename}) async {
    final file = File(path);
    final bytes = await file.readAsBytes();
    return uploadFile(bytes, filename ?? file.uri.pathSegments.last);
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
    final response =
        await _send('GET', '/api/v1/files/${_checkId(fileId, 'file id')}');
    final status = response.statusCode;
    final builder = await response.fold<BytesBuilder>(
        BytesBuilder(), (b, chunk) => b..add(chunk));
    final bytes = builder.takeBytes();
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
        _storeCookies(response!.headers);
        if (response!.statusCode >= 400) {
          final builder = await response!.fold<BytesBuilder>(
              BytesBuilder(), (b, chunk) => b..add(chunk));
          throw _errorFromRaw(
              response!.statusCode, builder.takeBytes(), response!.headers);
        }
        if (cancelled) {
          await response!.detachSocket().then((s) => s.destroy());
          return;
        }
        sub = response!
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .listen(
          (line) {
            final event = parser.addLine(line);
            if (event != null && !controller.isClosed) {
              controller.add(event);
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

  GharBaseEvent? addLine(String line) {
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
      return out;
    }
    if (line.startsWith(':')) return null; // heartbeat comment
    final colon = line.indexOf(':');
    final field = colon < 0 ? line : line.substring(0, colon);
    var value = colon < 0 ? '' : line.substring(colon + 1);
    if (value.startsWith(' ')) value = value.substring(1);
    switch (field) {
      case 'data':
        _dataLines.add(value);
      case 'event':
        _eventName = value.isEmpty ? 'message' : value;
      case 'id':
        if (!value.contains('\u0000')) _eventId = value;
      case 'retry':
        _retryMs = int.tryParse(value);
    }
    return null;
  }
}
