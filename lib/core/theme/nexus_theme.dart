// Flutter 3.47+ deprecates package:flutter/material.dart.
// Migration to package:material_ui deferred until stable.
// ignore_for_file: deprecated_member_use
import 'package:flutter/material.dart';
import 'nexus_colors.dart';

class NexusTheme {
  NexusTheme._();

  static ThemeData dark() {
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      scaffoldBackgroundColor: NexusColors.background,
      colorScheme: const ColorScheme.dark(
        primary: NexusColors.primary,
        surface: NexusColors.surface,
        error: NexusColors.error,
        onPrimary: NexusColors.text,
        onSurface: NexusColors.text,
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: NexusColors.background,
        foregroundColor: NexusColors.text,
        elevation: 0,
      ),
      textTheme: const TextTheme(
        bodyLarge: TextStyle(color: NexusColors.text),
        bodyMedium: TextStyle(color: NexusColors.text),
        bodySmall: TextStyle(color: NexusColors.textSecondary),
      ),
    );
  }

  static ThemeData light() {
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      colorScheme: const ColorScheme.light(
        primary: NexusColors.primary,
        error: NexusColors.error,
      ),
    );
  }
}
