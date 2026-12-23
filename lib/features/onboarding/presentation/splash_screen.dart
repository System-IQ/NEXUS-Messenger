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

  void _testFfi() {
    setState(() {
      _ffiResult = greet(name: 'NEXUS');
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: NexusColors.background,
      body: Center(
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
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 24),
                child: Text(
                  _ffiResult!,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    color: NexusColors.success,
                    fontSize: 14,
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
