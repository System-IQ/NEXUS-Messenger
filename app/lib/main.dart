import 'dart:async';
import 'dart:isolate';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'ffi/nexus_ffi.dart';


// Top-level static functions for Isolate.run (no closure context captured)
IdentityInfo _isolateEnsureIdentity(String dir, String pw) =>
    NexusFfi.ensureIdentity(dir, pw);
MyCard _isolateGetMyCard(String dir, String pw) =>
    NexusFfi.getMyCard(dir, pw);
void _isolateAddContact(String dir, String pw, String card, String name) =>
    NexusFfi.addContact(dir, pw, card, name);
List<ContactItem> _isolateListContacts(String dir) =>
    NexusFfi.listContacts(dir);
List<ChatMessage> _isolateListMessages(String dir, String fp) =>
    NexusFfi.listMessages(dir, fp);
bool _isolateSendText(String dir, String pw, String fp, String text) =>
    NexusFfi.sendText(dir, pw, fp, text);
Map<String, dynamic> _isolateReceiveOnce(String dir, String pw, int secs) =>
    NexusFfi.receiveOnce(dir, pw, secs);


// Top-level static functions for Isolate.run (no closure context captured)
IdentityInfo _isolateEnsureIdentity(String dir, String pw) =>
    NexusFfi.ensureIdentity(dir, pw);
MyCard _isolateGetMyCard(String dir, String pw) =>
    NexusFfi.getMyCard(dir, pw);
void _isolateAddContact(String dir, String pw, String card, String name) =>
    NexusFfi.addContact(dir, pw, card, name);
List<ContactItem> _isolateListContacts(String dir) =>
    NexusFfi.listContacts(dir);
List<ChatMessage> _isolateListMessages(String dir, String fp) =>
    NexusFfi.listMessages(dir, fp);
bool _isolateSendText(String dir, String pw, String fp, String text) =>
    NexusFfi.sendText(dir, pw, fp, text);
Map<String, dynamic> _isolateReceiveOnce(String dir, String pw, int secs) =>
    NexusFfi.receiveOnce(dir, pw, secs);


Future<IdentityInfo> _runEnsureIdentityIsolate(String dirPath, String pw) =>
    Isolate.run(() => _isolateEnsureIdentity(dirPath, pw));
Future<MyCard> _runGetMyCardIsolate(String dir, String pw) =>
    _runGetMyCardIsolate(dir, pw);
Future<List<ContactItem>> _runListContactsIsolate(String dir) =>
    _runListContactsIsolate(dir);
Future<void> _runAddContactIsolate(String dir, String pw, String card, String name) =>
    Isolate.run(() => _isolateAddContact(dir, pw, card, name));
Future<List<ChatMessage>> _runListMessagesIsolate(String dir, String fp) =>
    _runListMessagesIsolate(dir, fp);
Future<bool> _runSendTextIsolate(String dir, String pw, String fp, String text) =>
    _runSendTextIsolate(dir, pw, fp, text);
Future<Map<String, dynamic>> _runReceiveOnceIsolate(String dir, String pw, int secs) =>
    Isolate.run(() => _isolateReceiveOnce(dir, pw, secs));

class AppSession {


  static String dir = '';
  static String password = '';
}

String _shortError(String s) {
  final lines = s.split('\n').take(3).join('\n');
  return lines.length > 300 ? '${lines.substring(0, 300)}…' : lines;
}

void main() {
  ErrorWidget.builder = (FlutterErrorDetails details) {
    return Container(
      color: Colors.black,
      padding: const EdgeInsets.all(16),
      child: Center(
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.error_outline, color: Colors.redAccent, size: 48),
              const SizedBox(height: 12),
              const Text('خطأ في العرض',
                style: TextStyle(color: Colors.redAccent, fontSize: 16, fontWeight: FontWeight.bold)),
              const SizedBox(height: 8),
              Text(
                _shortError(details.exceptionAsString()),
                style: const TextStyle(color: Colors.white70, fontSize: 11, fontFamily: 'monospace'),
                textAlign: TextAlign.center,
              ),
            ],
          ),
        ),
      ),
    );
  };
  runApp(const NexusApp());
}

class NexusApp extends StatelessWidget {
  const NexusApp({super.key});
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'NEXUS Mini',
      debugShowCheckedModeBanner: false,
      theme: ThemeData.dark(useMaterial3: true),
      home: const SplashScreen(),
    );
  }
}

class SplashScreen extends StatefulWidget {
  const SplashScreen({super.key});
  @override
  State<SplashScreen> createState() => _SplashScreenState();
}

class _SplashScreenState extends State<SplashScreen> {
  @override
  void initState() {
    super.initState();
    Timer(const Duration(milliseconds: 900), () {
      if (!mounted) return;
      Navigator.of(context).pushReplacement(
        MaterialPageRoute(builder: (_) => const OnboardingScreen()),
      );
    });
  }
  @override
  Widget build(BuildContext context) {
    return const Scaffold(
      backgroundColor: Colors.black,
      body: Center(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(Icons.lock, size: 72, color: Colors.white),
            SizedBox(height: 24),
            Text('NEXUS', style: TextStyle(
              fontSize: 36, fontWeight: FontWeight.bold,
              letterSpacing: 8, color: Colors.white)),
            SizedBox(height: 8),
            Text('Mini • 1:1 E2EE', style: TextStyle(
              fontSize: 12, color: Colors.grey, letterSpacing: 2)),
          ],
        ),
      ),
    );
  }
}

class OnboardingScreen extends StatefulWidget {
  const OnboardingScreen({super.key});
  @override
  State<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends State<OnboardingScreen> {
  final _pw = TextEditingController();
  bool _busy = false;
  String? _err;

  Future<void> _submit() async {
    setState(() { _busy = true; _err = null; });
    try {
      final dirPath = (await getApplicationDocumentsDirectory()).path;
      final pw = _pw.text;
      final info = await _runEnsureIdentityIsolate(dirPath, pw);
      AppSession.dir = dirPath;
      AppSession.password = pw;
      if (!mounted) return;
      Navigator.of(context).pushReplacement(
        MaterialPageRoute(builder: (_) => IdentityScreen(info: info)),
      );
    } catch (e) {
      setState(() {
        _err = _shortError(e.toString().replaceFirst('Exception: ', ''));
        _busy = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.black,
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(32),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Icon(Icons.fingerprint, size: 96, color: Colors.white),
              const SizedBox(height: 24),
              const Text('هويتك الرقمية',
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 28, fontWeight: FontWeight.bold, color: Colors.white)),
              const SizedBox(height: 12),
              Text('كلمة مرور 12+ حرفًا.\nتُشفَّر بها هويتك على القرص\n(Argon2id + XChaCha20).',
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 13, color: Colors.grey[400], height: 1.5)),
              const SizedBox(height: 32),
              TextField(
                controller: _pw,
                obscureText: true,
                enabled: !_busy,
                decoration: InputDecoration(
                  labelText: 'كلمة المرور (12 حرفًا على الأقل)',
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                ),
              ),
              if (_err != null) ...[
                const SizedBox(height: 12),
                Text(_err!, textAlign: TextAlign.center,
                    style: const TextStyle(color: Colors.redAccent, fontSize: 12), maxLines: 6, overflow: TextOverflow.ellipsis),
              ],
              const SizedBox(height: 24),
              FilledButton(
                style: FilledButton.styleFrom(
                  backgroundColor: Colors.white,
                  foregroundColor: Colors.black,
                  padding: const EdgeInsets.symmetric(vertical: 16),
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                ),
                onPressed: _busy ? null : _submit,
                child: _busy
                    ? const SizedBox(width: 20, height: 20,
                        child: CircularProgressIndicator(strokeWidth: 2))
                    : const Text('متابعة', style: TextStyle(fontWeight: FontWeight.bold)),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class IdentityScreen extends StatefulWidget {
  final IdentityInfo info;
  const IdentityScreen({super.key, required this.info});
  @override
  State<IdentityScreen> createState() => _IdentityScreenState();
}

class _IdentityScreenState extends State<IdentityScreen> {
  MyCard? _card;
  String? _cardErr;

  @override
  void initState() {
    super.initState();
    _loadCard();
  }

  Future<void> _loadCard() async {
    try {
      final dir = AppSession.dir;
      final pw = AppSession.password;
      final card = await _runGetMyCardIsolate(dir, pw);
      if (mounted) setState(() => _card = card);
    } catch (e) {
      if (mounted) setState(() => _cardErr = e.toString());
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.black,
      appBar: AppBar(
        backgroundColor: Colors.black,
        title: const Text('هويتك'),
      ),
      body: ListView(
        padding: const EdgeInsets.all(20),
        children: [
          const Icon(Icons.verified_user, size: 64, color: Colors.greenAccent),
          const SizedBox(height: 8),
          Text(widget.info.created ? 'تم إنشاء هويتك' : 'تم تحميل هويتك',
            textAlign: TextAlign.center,
            style: const TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
          const SizedBox(height: 20),
          const Text('البصمة (SHA-256):', style: TextStyle(color: Colors.grey, fontSize: 12)),
          const SizedBox(height: 4),
          SelectableText(widget.info.fingerprintHex,
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
          const SizedBox(height: 20),
          if (_cardErr != null)
            Text(_shortError(_cardErr!), style: const TextStyle(color: Colors.redAccent, fontSize: 12), maxLines: 6, overflow: TextOverflow.ellipsis),
          if (_card == null && _cardErr == null)
            const Center(child: Padding(
              padding: EdgeInsets.all(20),
              child: CircularProgressIndicator(),
            )),
          if (_card != null) ...[
            const Text('Node ID (Iroh):', style: TextStyle(color: Colors.grey, fontSize: 12)),
            const SizedBox(height: 4),
            SelectableText(_card!.endpointId,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 11, color: Colors.white70)),
            const SizedBox(height: 20),
            FilledButton.icon(
              style: FilledButton.styleFrom(
                backgroundColor: Colors.white,
                foregroundColor: Colors.black,
                padding: const EdgeInsets.symmetric(vertical: 14),
              ),
              onPressed: () {
                Clipboard.setData(ClipboardData(text: _card!.rawJson));
                ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(content: Text('تم نسخ بطاقتك — أرسلها لصديقك')),
                );
              },
              icon: const Icon(Icons.copy),
              label: const Text('نسخ بطاقة الاتصال (JSON)'),
            ),
          ],
          const SizedBox(height: 12),
          OutlinedButton.icon(
            style: OutlinedButton.styleFrom(
              padding: const EdgeInsets.symmetric(vertical: 14),
            ),
            onPressed: () async {
              await Navigator.of(context).push(
                MaterialPageRoute(builder: (_) => const ContactsScreen()),
              );
              _loadCard();
            },
            icon: const Icon(Icons.contacts),
            label: const Text('جهات الاتصال والمحادثات'),
          ),
        ],
      ),
    );
  }
}

class ContactsScreen extends StatefulWidget {
  const ContactsScreen({super.key});
  @override
  State<ContactsScreen> createState() => _ContactsScreenState();
}

class _ContactsScreenState extends State<ContactsScreen> {
  List<ContactItem> _contacts = [];
  String? _err;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _reload();
  }

  Future<void> _reload() async {
    try {
      final dir = AppSession.dir;
      final list = await _runListContactsIsolate(dir);
      if (!mounted) return;
      setState(() {
        _contacts = list;
        _err = null;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _err = e.toString();
        _loading = false;
      });
    }
  }

  Future<void> _addDialog() async {
    final nameC = TextEditingController();
    final cardC = TextEditingController();
    bool busy = false;
    String? err;
    await showDialog(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setSt) => AlertDialog(
          title: const Text('إضافة جهة اتصال'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                TextField(
                  controller: nameC,
                  decoration: const InputDecoration(labelText: 'الاسم'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: cardC,
                  maxLines: 5,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 11),
                  decoration: const InputDecoration(
                    labelText: 'ألصق بطاقة الاتصال (JSON)',
                    border: OutlineInputBorder(),
                  ),
                ),
                if (err != null) ...[
                  const SizedBox(height: 8),
                  Text(err!, style: const TextStyle(color: Colors.redAccent, fontSize: 12)),
                ],
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: busy ? null : () => Navigator.pop(ctx),
              child: const Text('إلغاء'),
            ),
            FilledButton(
              onPressed: busy
                  ? null
                  : () async {
                      setSt(() { busy = true; err = null; });
                      try {
                        final dir = AppSession.dir;
                        final pw = AppSession.password;
                        final cardJson = cardC.text.trim();
                        final name = nameC.text.trim().isEmpty ? 'صديق' : nameC.text.trim();
                        await Isolate.run(
                          () => _isolateAddContact(dir, pw, cardJson, name),
                        );
                        if (ctx.mounted) Navigator.pop(ctx);
                        _reload();
                      } catch (e) {
                        setSt(() {
                          busy = false;
                          err = e.toString().replaceFirst('Exception: ', '');
                        });
                      }
                    },
              child: busy
                  ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Text('إضافة'),
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.black,
      appBar: AppBar(
        backgroundColor: Colors.black,
        title: const Text('جهات الاتصال'),
      ),
      floatingActionButton: FloatingActionButton(
        onPressed: _addDialog,
        child: const Icon(Icons.add),
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : _err != null
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(20),
                    child: Text(_err!, style: const TextStyle(color: Colors.redAccent)),
                  ),
                )
              : _contacts.isEmpty
                  ? const Center(
                      child: Padding(
                        padding: EdgeInsets.all(40),
                        child: Column(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: [
                            Icon(Icons.contacts, size: 64, color: Colors.grey),
                            SizedBox(height: 16),
                            Text(
                              'لا توجد جهات اتصال\n\nأضف بطاقة صديقك بالضغط على +\nأدناه',
                              textAlign: TextAlign.center,
                              style: TextStyle(color: Colors.grey),
                            ),
                          ],
                        ),
                      ),
                    )
                  : ListView.builder(
                      itemCount: _contacts.length,
                      itemBuilder: (_, i) {
                        final c = _contacts[i];
                        return ListTile(
                          leading: const Icon(Icons.person, color: Colors.white),
                          title: Text(c.name),
                          subtitle: Text(
                            c.fingerprint.substring(0, 20) + '…',
                            style: const TextStyle(fontFamily: 'monospace', fontSize: 11),
                          ),
                          onTap: () => Navigator.of(context).push(
                            MaterialPageRoute(
                              builder: (_) => ChatScreen(contact: c),
                            ),
                          ),
                        );
                      },
                    ),
    );
  }
}

class ChatScreen extends StatefulWidget {
  final ContactItem contact;
  const ChatScreen({super.key, required this.contact});
  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final _msgC = TextEditingController();
  List<ChatMessage> _msgs = [];
  bool _sending = false;
  bool _receiving = false;

  @override
  void initState() {
    super.initState();
    _reload();
  }

  Future<void> _reload() async {
    try {
      final dir = AppSession.dir;
      final fp = widget.contact.fingerprint;
      final m = await _runListMessagesIsolate(dir, fp);
      if (mounted) setState(() => _msgs = m);
    } catch (_) {}
  }

  Future<void> _send() async {
    final text = _msgC.text.trim();
    if (text.isEmpty || _sending) return;
    setState(() => _sending = true);
    try {
      final dir = AppSession.dir;
      final pw = AppSession.password;
      final fp = widget.contact.fingerprint;
      await _runSendTextIsolate(dir, pw, fp, text);
      _msgC.clear();
      await _reload();
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('تم التسليم ✓✓'), duration: Duration(seconds: 2)),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(e.toString().replaceFirst('Exception: ', ''))),
        );
      }
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _receive() async {
    if (_receiving) return;
    setState(() => _receiving = true);
    try {
      final dir = AppSession.dir;
      final pw = AppSession.password;
      final res = await _runReceiveOnceIsolate(dir, pw, 20);
      if (res['ok'] == true && res['received'] == true) {
        await _reload();
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('وصلت رسالة جديدة ✓')),
          );
        }
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(e.toString().replaceFirst('Exception: ', ''))),
        );
      }
    } finally {
      if (mounted) setState(() => _receiving = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.black,
      appBar: AppBar(
        backgroundColor: Colors.black,
        title: Text(widget.contact.name),
        actions: [
          IconButton(
            onPressed: _receiving ? null : _receive,
            icon: _receiving
                ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                : const Icon(Icons.download),
            tooltip: 'استقبال (20 ثانية)',
          ),
        ],
      ),
      body: Column(
        children: [
          Expanded(
            child: _msgs.isEmpty
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.all(40),
                      child: Text(
                        'لا رسائل بعد.\n\nاضغط 📥 في الأعلى للاستقبال\nأو اكتب رسالة أدناه.',
                        textAlign: TextAlign.center,
                        style: TextStyle(color: Colors.grey[600]),
                      ),
                    ),
                  )
                : ListView.builder(
                    padding: const EdgeInsets.all(12),
                    itemCount: _msgs.length,
                    itemBuilder: (_, i) {
                      final m = _msgs[i];
                      final out = m.direction == 'out';
                      return Align(
                        alignment: out ? Alignment.centerLeft : Alignment.centerRight,
                        child: Container(
                          margin: const EdgeInsets.symmetric(vertical: 4),
                          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                          decoration: BoxDecoration(
                            color: out ? Colors.white : Colors.grey[850],
                            borderRadius: BorderRadius.circular(12),
                          ),
                          child: Text(
                            m.body,
                            style: TextStyle(color: out ? Colors.black : Colors.white),
                          ),
                        ),
                      );
                    },
                  ),
          ),
          Container(
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: Colors.grey[900],
              border: Border(top: BorderSide(color: Colors.grey[800]!)),
            ),
            child: Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _msgC,
                    enabled: !_sending,
                    decoration: InputDecoration(
                      hintText: 'اكتب رسالة…',
                      border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                IconButton(
                  onPressed: _sending ? null : _send,
                  icon: _sending
                      ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2))
                      : const Icon(Icons.send, color: Colors.white),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
