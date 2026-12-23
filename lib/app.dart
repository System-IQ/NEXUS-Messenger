// Flutter 3.47+ deprecates package:flutter/material.dart.
// Migration to package:material_ui deferred until stable.
// ignore_for_file: deprecated_member_use
import 'package:flutter/material.dart';
import 'core/theme/nexus_theme.dart';
import 'features/onboarding/presentation/splash_screen.dart';

class NexusApp extends StatelessWidget {
  const NexusApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'NEXUS',
      debugShowCheckedModeBanner: false,
      theme: NexusTheme.light(),
      darkTheme: NexusTheme.dark(),
      themeMode: ThemeMode.dark,
      home: const SplashScreen(),
    );
  }
}
