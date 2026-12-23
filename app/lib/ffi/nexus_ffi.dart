import 'dart:convert';
import 'dart:ffi';
import 'package:ffi/ffi.dart';

class IdentityInfo {
  final String fingerprintHex;
  final String publicKeyHex;
  final bool created;
  IdentityInfo({
    required this.fingerprintHex,
    required this.publicKeyHex,
    required this.created,
  });
}

class MyCard {
  final String fingerprintHex;
  final String publicKeyHex;
  final String endpointId;
  final String curveIdentityHex;
  final String oneTimeKeyHex;
  final String bundleSignatureHex;
  final String rawJson;
  MyCard({
    required this.fingerprintHex,
    required this.publicKeyHex,
    required this.endpointId,
    required this.curveIdentityHex,
    required this.oneTimeKeyHex,
    required this.bundleSignatureHex,
    required this.rawJson,
  });
}

class ContactItem {
  final String fingerprint;
  final String name;
  final String endpointId;
  ContactItem({
    required this.fingerprint,
    required this.name,
    required this.endpointId,
  });
}

class ChatMessage {
  final String id;
  final String direction;
  final String body;
  final int createdMs;
  ChatMessage({
    required this.id,
    required this.direction,
    required this.body,
    required this.createdMs,
  });
}

class NexusFfi {
  static final DynamicLibrary _lib = DynamicLibrary.open('libnexus_core.so');

  static final _ensureIdentity = _lib.lookupFunction<
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>),
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>('nexus_ensure_identity');

  static final _getMyCard = _lib.lookupFunction<
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>),
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>('nexus_get_my_card');

  static final _addContact = _lib.lookupFunction<
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>),
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>)>(
    'nexus_add_contact',
  );

  static final _listContacts = _lib.lookupFunction<
      Pointer<Utf8> Function(Pointer<Utf8>),
      Pointer<Utf8> Function(Pointer<Utf8>)>('nexus_list_contacts');

  static final _listMessages = _lib.lookupFunction<
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>),
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>('nexus_list_messages');

  static final _sendText = _lib.lookupFunction<
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>),
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>)>(
    'nexus_send_text',
  );

  static final _receiveOnce = _lib.lookupFunction<
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Uint64),
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, int)>('nexus_receive_once');

  static final _freeString = _lib.lookupFunction<
      Void Function(Pointer<Utf8>), void Function(Pointer<Utf8>)>('nexus_free_string');

  static Map<String, dynamic> _decode(Pointer<Utf8> ptr) {
    final json = ptr.toDartString();
    _freeString(ptr);
    final map = jsonDecode(json) as Map<String, dynamic>;
    if (map['ok'] != true) {
      throw Exception(map['error']?.toString() ?? 'unknown error');
    }
    return map;
  }

  static IdentityInfo ensureIdentity(String dir, String password) {
    final pa = dir.toNativeUtf8();
    final pb = password.toNativeUtf8();
    try {
      final ptr = _ensureIdentity(pa, pb);
      final map = _decode(ptr);
      return IdentityInfo(
        fingerprintHex: map['fingerprint_hex'] as String,
        publicKeyHex: map['public_key_hex'] as String,
        created: map['created'] as bool,
      );
    } finally {
      malloc.free(pa);
      malloc.free(pb);
    }
  }

  static MyCard getMyCard(String dir, String password) {
    final pa = dir.toNativeUtf8();
    final pb = password.toNativeUtf8();
    try {
      final ptr = _getMyCard(pa, pb);
      final map = _decode(ptr);
      return MyCard(
        fingerprintHex: map['fingerprint_hex'] as String,
        publicKeyHex: map['public_key_hex'] as String,
        endpointId: map['endpoint_id'] as String,
        curveIdentityHex: map['curve_identity_hex'] as String,
        oneTimeKeyHex: map['one_time_key_hex'] as String,
        bundleSignatureHex: map['bundle_signature_hex'] as String,
        rawJson: jsonEncode(map),
      );
    } finally {
      malloc.free(pa);
      malloc.free(pb);
    }
  }

  static void addContact(String dir, String password, String cardJson, String name) {
    final pa = dir.toNativeUtf8();
    final pb = password.toNativeUtf8();
    final pc = cardJson.toNativeUtf8();
    final pn = name.toNativeUtf8();
    try {
      final ptr = _addContact(pa, pb, pc, pn);
      _decode(ptr);
    } finally {
      malloc.free(pa);
      malloc.free(pb);
      malloc.free(pc);
      malloc.free(pn);
    }
  }

  static List<ContactItem> listContacts(String dir) {
    final pa = dir.toNativeUtf8();
    try {
      final ptr = _listContacts(pa);
      final map = _decode(ptr);
      final list = (map['contacts'] as List).cast<Map<String, dynamic>>();
      return list
          .map((e) => ContactItem(
                fingerprint: e['fingerprint'] as String,
                name: e['name'] as String,
                endpointId: e['endpoint_id'] as String,
              ))
          .toList();
    } finally {
      malloc.free(pa);
    }
  }

  static List<ChatMessage> listMessages(String dir, String peerFp) {
    final pa = dir.toNativeUtf8();
    final pb = peerFp.toNativeUtf8();
    try {
      final ptr = _listMessages(pa, pb);
      final map = _decode(ptr);
      final list = (map['messages'] as List).cast<Map<String, dynamic>>();
      return list
          .map((e) => ChatMessage(
                id: e['id'] as String,
                direction: e['direction'] as String,
                body: e['body'] as String,
                createdMs: e['created_ms'] as int,
              ))
          .toList();
    } finally {
      malloc.free(pa);
      malloc.free(pb);
    }
  }

  static bool sendText(String dir, String password, String peerFp, String text) {
    final pa = dir.toNativeUtf8();
    final pb = password.toNativeUtf8();
    final pc = peerFp.toNativeUtf8();
    final pd = text.toNativeUtf8();
    try {
      final ptr = _sendText(pa, pb, pc, pd);
      _decode(ptr);
      return true;
    } finally {
      malloc.free(pa);
      malloc.free(pb);
      malloc.free(pc);
      malloc.free(pd);
    }
  }

  static Map<String, dynamic> receiveOnce(String dir, String password, int timeoutSecs) {
    final pa = dir.toNativeUtf8();
    final pb = password.toNativeUtf8();
    try {
      final ptr = _receiveOnce(pa, pb, timeoutSecs);
      final json = ptr.toDartString();
      _freeString(ptr);
      return jsonDecode(json) as Map<String, dynamic>;
    } finally {
      malloc.free(pa);
      malloc.free(pb);
    }
  }
}
