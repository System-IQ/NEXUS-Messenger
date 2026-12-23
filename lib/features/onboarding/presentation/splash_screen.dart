// Flutter 3.47+ deprecates package:flutter/material.dart.
// Migration to package:material_ui deferred until stable.
// ignore_for_file: deprecated_member_use
import 'package:flutter/material.dart';
import '../../../core/theme/nexus_colors.dart';

class SplashScreen extends StatelessWidget {
  const SplashScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return const Scaffold(
      backgroundColor: NexusColors.background,
      body: Center(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Text(
              'NEXUS',
              style: TextStyle(
                fontSize: 48,
                fontWeight: FontWeight.bold,
                color: NexusColors.primary,
                letterSpacing: 4,
              ),
            ),
            SizedBox(height: 16),
            Text(
              'Private. Connected. Yours.',
              style: TextStyle(
                fontSize: 16,
                color: NexusColors.textSecondary,
                letterSpacing: 1.5,
              ),
            ),
            SizedBox(height: 48),
            CircularProgressIndicator(
              color: NexusColors.primary,
            ),
          ],
        ),
      ),
    );
  }
}
