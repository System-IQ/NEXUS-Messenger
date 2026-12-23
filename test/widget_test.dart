import 'package:flutter_test/flutter_test.dart';
import 'package:nexus/app.dart';

void main() {
  testWidgets('NexusApp shows splash screen', (WidgetTester tester) async {
    await tester.pumpWidget(const NexusApp());
    expect(find.text('NEXUS'), findsOneWidget);
    expect(find.text('Private. Connected. Yours.'), findsOneWidget);
  });
}
