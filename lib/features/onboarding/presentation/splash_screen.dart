// Flutter 3.47+ deprecates package:flutter/material.dart.
// ignore_for_file: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:nexus/src/rust/api/nexus.dart';
import '../../../core/theme/nexus_colors.dart';

class SplashScreen extends StatefulWidget {
  const SplashScreen({super.key});

  @override
  State<SplashScreen> createState() => _SplashScreenState();
}

class _SplashScreenState extends State<SplashScreen> {
  String? _ffiResult;
  String? _ffiError;

  void _testFfi() {
    try {
      final result = greet(name: 'NEXUS');
      setState(() {
        _ffiResult = result;
        _ffiError = null;
      });
    } catch (e) {
      setState(() {
        _ffiResult = null;
        _ffiError = e.toString();
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: NexusColors.background,
      body: Center(
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 24),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              const Text(
                'NEXUS',
                style: TextStyle(
                  fontSize: 48,
                  fontWeight: FontWeight.bold,
                  color: NexusColors.primary,
                  letterSpacing: 4,
                ),
              ),
              const SizedBox(height: 16),
              const Text(
                'Private. Connected. Yours.',
                style: TextStyle(
                  fontSize: 16,
                  color: NexusColors.textSecondary,
                  letterSpacing: 1.5,
                ),
              ),
              const SizedBox(height: 48),
              ElevatedButton(
                onPressed: _testFfi,
                child: const Text('Test Rust FFI'),
              ),
              if (_ffiResult != null) ...[
                const SizedBox(height: 24),
                Text(
                  _ffiResult!,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    color: NexusColors.success,
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
              if (_ffiError != null) ...[
                const SizedBox(height: 24),
                Text(
                  'FFI Error: $_ffiError',
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    color: NexusColors.error,
                    fontSize: 12,
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
