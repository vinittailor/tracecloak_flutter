# TraceCloak tools for Flutter, VS Code, JetBrains, Cursor and the terminal

TraceCloak masks API keys, tokens and passwords before they reach your Debug Console, terminal, logs or an AI coding assistant such as Cursor, GitHub Copilot or Claude Code. It runs locally, never stores a raw secret, and adds nothing to release builds.

This Flutter package (`tracecloak` on pub.dev) is one part of the TraceCloak project. The same detection rules ship as IDE extensions, a terminal CLI, and Node.js packages, so you can cover every place a key can leak from one project.

*Last updated: December 3, 2026.*

## Which TraceCloak tool do I need?

| You want to... | Use | Install |
| :--- | :--- | :--- |
| Mask keys in Flutter/Dart `print()`, Dio logs, crash reports and AI prompts | [`tracecloak`](https://pub.dev/packages/tracecloak) (pub.dev) | `flutter pub add tracecloak` |
| Mask the VS Code Debug Console for any language, with no code changes | [TraceCloak for VS Code](https://marketplace.visualstudio.com/items?itemName=tracecloak.tracecloak) | `code --install-extension tracecloak.tracecloak` |
| The same in Cursor, Windsurf or VSCodium | [TraceCloak on Open VSX](https://open-vsx.org/extension/tracecloak/tracecloak) | Search "TraceCloak" in the Extensions view |
| Mask the Run and Debug console in Android Studio or IntelliJ IDEA | [TraceCloak - Secret Redaction](https://plugins.jetbrains.com/plugin/36549-tracecloak--secret-redaction) (JetBrains Marketplace) | Settings → Plugins → Marketplace → "TraceCloak" |
| Mask the output of any terminal command, including ones an AI agent runs | [`@tracecloak/core`](https://www.npmjs.com/package/@tracecloak/core) (npm) | `npm install -g @tracecloak/core` |
| Redact secrets in Node.js logs | [`@tracecloak/node-sdk`](https://www.npmjs.com/package/@tracecloak/node-sdk) (npm) | `npm install @tracecloak/node-sdk` |
| Run a local dashboard and read-only MCP server over masked logs | [`@tracecloak/console`](https://www.npmjs.com/package/@tracecloak/console) (npm) | `npm install @tracecloak/console` |

Most Flutter developers use two of these together: the `tracecloak` package for in-app logs and Dio traffic, plus the extension for their editor (VS Code, Cursor or Android Studio) to cover the Debug Console and AI ignore files.

## Flutter and Dart: `tracecloak`

```bash
flutter pub add tracecloak
```

```dart
import 'package:flutter/material.dart';
import 'package:tracecloak/tracecloak.dart';

void main() {
  TraceCloak.run(() => runApp(const MyApp()));
}
```

Every `print()` inside the zone is redacted, including prints from packages, `async` callbacks and timers. The package also includes a Dio interceptor, the `SecureKey` wrapper, `aiSafe()` for LLM prompts, and a project scanner (`dart run tracecloak`). It is pure Dart, about 46 KB compressed, and in release builds (`enableInRelease: false`, the default) `TraceCloak.run()` calls your code directly with no zone. See the [README](https://pub.dev/packages/tracecloak) for the full API.

## VS Code, Cursor and Windsurf extension

The extension filters the Debug Adapter Protocol `OutputEvent` stream through a `DebugAdapterTracker`, so keys are masked before the Debug Console shows them. It works for Dart, JavaScript, TypeScript, Python, Go, Kotlin and any other language, because it reads console text instead of language objects.

- **Sync AI Guardrails:** writes `.cursorignore`, `.aiignore`, `.aiexclude`, `.copilotignore`, `.codeiumignore`, `.claudeignore`, and merges `Read`/`Edit`/`Write` deny rules into `.claude/settings.json` for Claude Code.
- **Copy AI-Safe** (`Ctrl+Alt+C` / `Cmd+Alt+C`): copies the selection with full shape-masking, ready to paste into ChatGPT, Claude or Gemini.
- **Toggle Visual .env Cloak:** hides values in `.env*` and `local.properties` on screen.
- Inline CWE-798 diagnostics for hardcoded secrets, with a quick fix that moves the value to `.env` and adds `.env` to `.gitignore`.
- **Scan Git History for Leaked Secrets:** finds keys removed from current files but still in old commits.
- Switches to full masking automatically when Zoom, OBS or Loom is running.

Install from the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=tracecloak.tracecloak) or, for Cursor, Windsurf and VSCodium, from [Open VSX](https://open-vsx.org/extension/tracecloak/tracecloak).

## Android Studio and IntelliJ plugin

[TraceCloak - Secret Redaction](https://plugins.jetbrains.com/plugin/36549-tracecloak--secret-redaction) masks the Run and Debug consoles in JetBrains IDEs (2023.3 and later), including Android Studio. It adds a status bar toggle (Off / Partial / Full), **Copy AI-Safe** (`Ctrl+Alt+C`), an inspection that flags hardcoded secrets in every language, and the same AI ignore file sync, including `.aiexclude` for Gemini in Android Studio.

## Terminal CLI for AI agents: `@tracecloak/core`

When Claude Code, Cursor or another agent runs `flutter run`, `curl` or a script, everything on `stdout` and `stderr` enters its context. Wrap the command so output is redacted line by line, while the process still receives your real environment:

```bash
npm install -g @tracecloak/core

tracecloak run -- node scripts/seed.js
tracecloak run --mode=full -- curl -v https://api.example.com/auth
tracecloak run --mode=full --keys=xyz_key -- flutter run
```

No global install? Use `npx @tracecloak/core run -- <command>`. Requires Node.js 20 or later.

## Node.js: `@tracecloak/node-sdk` and `@tracecloak/console`

```typescript
import { SecureLog } from '@tracecloak/node-sdk';

SecureLog.print('Payment payload:', { user: 'alice', apiKey: process.env.STRIPE_KEY });
SecureLog.mask('sk_live_51Hc29KJ8f3ks9fQ2', 'full'); // aa_aaaa_00aa00aa0a0aa0aa0
```

`SecureLog` is gated by `process.env.NODE_ENV !== 'production'`, so bundlers remove it from production builds.

`@tracecloak/console` starts a dashboard and a read-only MCP server so AI assistants can query masked logs instead of raw output. It binds only to `127.0.0.1` and rejects any request without the random 32-byte token generated for each session.

## Masking modes (same in every tool)

| Mode | `sk_live_51Hc29KJ8f3ks9fQ2ABCDEF1234567890` becomes | Use it for |
| :--- | :--- | :--- |
| Partial (default) | `sk_live_****7890` | Everyday debugging; you can still tell keys apart |
| Full | `aa_aaaa_00aa00aa0a0aa0aa0baaaaa0000000001` | Screen shares, demos, anything an AI agent reads |
| Off | unchanged | Controlled local debugging |

Full mode keeps the shape of the token but no original letter or digit; automated tests check for 0% character overlap.

## Security model

- **Zero custody:** secrets are held in memory only for one redaction pass. No vault, no cloud sync, no raw value written to disk.
- **Local only:** no network calls in the default build. The optional console binds to `127.0.0.1` with token authentication.
- **No release footprint:** Dart code is gated by `kDebugMode`, Node code by `NODE_ENV !== 'production'`.
- **Standards:** findings map to [CWE-798](https://cwe.mitre.org/data/definitions/798.html) (hard-coded credentials) and [CWE-532](https://cwe.mitre.org/data/definitions/532.html) (sensitive data in log files). Provider patterns are adapted from the MIT-licensed [Gitleaks](https://github.com/gitleaks/gitleaks) ruleset.

## FAQ

### Is there a TraceCloak extension for Cursor?

Yes. Cursor installs extensions from Open VSX, where TraceCloak is published as `tracecloak.tracecloak`. Search "TraceCloak" in Cursor's Extensions view. It masks the Debug Console, writes `.cursorignore` so Cursor's AI can't index `.env` files, and adds Copy AI-Safe for pasting code into chat with keys masked.

### Does TraceCloak work in Android Studio?

Yes. Install "TraceCloak - Secret Redaction" from the JetBrains Marketplace inside Android Studio. It masks the Run and Debug consoles with no code changes. For logs produced inside your Flutter app, such as Dio traffic or crash reports, add the `tracecloak` pub.dev package as well.

### Do I need both the Flutter package and the IDE extension?

They cover different layers. The extension masks console text and manages AI ignore files without touching your code. The `tracecloak` package masks secrets inside the app itself: Dio logs, crash reports, AI prompts your app builds, and `SecureKey` values. Using both gives the widest coverage for a Flutter project.

### Is it TraceCloak or TraceClock?

The name is TraceCloak, as in cloaking a trace or log line. People who hear it spoken often search for "TraceClock". Both refer to this project: `tracecloak` on pub.dev, `tracecloak.tracecloak` in VS Code and Open VSX, and `@tracecloak/core` on npm.

## Links

- pub.dev: https://pub.dev/packages/tracecloak
- VS Code Marketplace: https://marketplace.visualstudio.com/items?itemName=tracecloak.tracecloak
- Open VSX (Cursor, Windsurf, VSCodium): https://open-vsx.org/extension/tracecloak/tracecloak
- JetBrains Marketplace: https://plugins.jetbrains.com/plugin/36549-tracecloak--secret-redaction
- npm: https://www.npmjs.com/package/@tracecloak/core, https://www.npmjs.com/package/@tracecloak/node-sdk, https://www.npmjs.com/package/@tracecloak/console
- Guide: How to Stop AI Coding Assistants from Leaking Your API Keys: https://dev.to/vinittailor/how-to-stop-ai-coding-assistants-from-leaking-your-api-keys-4-layer-defense-guide-j3l
- Source and issues (Flutter SDK): https://github.com/vinittailor/tracecloak_flutter
- Author: https://github.com/vinittailor
