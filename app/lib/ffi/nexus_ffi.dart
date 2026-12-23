import 'dart:convert';
import 'dart:ffi';
import 'package:ffi/ffi.dart';

class IdentityInfo {
  final String fingerprintHex;
  final String publicKeyHex;
  final bool created;
  IdentityInfo({required this.fingerprintHex, required this.publicKeyHex, required this.created});
}

class NexusFfi {
  static final DynamicLibrary _lib = DynamicLibrary.open('libnexus_core.so');

  static final _ensureIdentity = _lib.lookupFunction<
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>),
      Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>('nexus_ensure_identity');

  static final _freeString = _lib.lookupFunction<
      Void Function(Pointer<Utf8>), void Function(Pointer<Utf8>)>('nexus_free_string');

  static IdentityInfo ensureIdentity(String dir, String password) {
    final dirPtr = dir.toNativeUtf8();
    final pwPtr = password.toNativeUtf8();
    try {
      final resultPtr = _ensureIdentity(dirPtr, pwPtr);
      final json = resultPtr.toDartString();
      _freeString(resultPtr);

      final map = jsonDecode(json) as Map<String, dynamic>;
      if (map['ok'] != true) {
        throw Exception(map['error'] ?? 'unknown error');
      }
      return IdentityInfo(
        fingerprintHex: map['fingerprint_hex'] as String,
        publicKeyHex: map['public_key_hex'] as String,
        created: map['created'] as bool,
      );
    } finally {
      malloc.free(dirPtr);
      malloc.free(pwPtr);
    }
  }
}
