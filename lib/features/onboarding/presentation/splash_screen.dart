import 'package:flutter/material.dart';
import '../../../core/theme/nexus_colors.dart';

class SplashScreen extends StatelessWidget {
  const SplashScreen({super.key});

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
            const CircularProgressIndicator(
              color: NexusColors.primary,
            ),
          ],
        ),
      ),
    );
  }
}
