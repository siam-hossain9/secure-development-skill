# Mobile Application Security (OWASP MASVS / MASTG)

**When this matters** — Any iOS or Android app (native Kotlin/Swift, or a hybrid/React Native/Flutter shell) that stores tokens/PII on device, talks to a backend over TLS, accepts deep links or `Intent`s, embeds a WebView, or gates anything behind biometrics. The device is in the attacker's hands and the binary is fully extractable — assume the client is hostile and untrusted. Reference **OWASP MASVS v2** (categories MASVS-STORAGE, -CRYPTO, -AUTH, -NETWORK, -PLATFORM, -CODE, -RESILIENCE, -PRIVACY), the **MASTG** test guide, and **OWASP Mobile Top 10 (2024)**.

## Threats
- **Insecure local storage (M9, CWE-312/CWE-922).** Tokens/PII/keys written to `UserDefaults`, `NSUserDefaults`, plist, `SharedPreferences`, plaintext files, or an unencrypted SQLite/Room/Core Data DB are readable from a device backup, a rooted/jailbroken device, or via file-system forensics. Logging secrets to logcat/`os_log` (CWE-532).
- **Secrets baked into the bundle (M1/M10, CWE-798/CWE-321).** API keys, signing secrets, OAuth client secrets, encryption keys hardcoded in source, `BuildConfig`, `Info.plist`, `strings.xml`, or assets. The APK/IPA decompiles trivially (`apktool`, `jadx`, `class-dump`, Hopper) — **anything shipped in the app is public**.
- **Broken TLS / cleartext traffic (M5, CWE-319/CWE-295).** Cleartext HTTP, disabled certificate or hostname validation, trusting all certs, or accepting user-installed CAs lets a network MITM read/modify traffic. No pinning ⇒ trivial interception with a proxy CA.
- **Deep-link / URL-scheme abuse (M4, CWE-939/CWE-749).** Unverified custom URL schemes (`myapp://`) can be claimed by any installed app (iOS scheme hijacking; Android implicit intent capture). Link params are attacker-controlled and used to drive navigation, auth callbacks, or local actions without validation.
- **WebView injection (M4, CWE-79/CWE-749).** JS enabled on attacker-controlled content; `addJavascriptInterface`/`WKScriptMessageHandler` bridges exposing native capability to remote pages; `file://`/`content://` access enabling local-file exfiltration; loading arbitrary/untrusted URLs.
- **Exported components & intent injection (Android, CWE-926/CWE-927/CWE-200).** `exported=true` activities/services/receivers/providers callable by any app; implicit intents leaking sensitive data; **mutable `PendingIntent`** hijacked to impersonate the app; intent-redirection (forwarding an untrusted nested `Intent`). Clipboard leakage of tokens/OTPs (CWE-200).
- **Authn/authz on the client (M3).** Trusting a biometric *boolean* callback, storing a "logged in" flag locally, or performing authorization decisions on-device that the server should make.
- **Tampering / repackaging / runtime instrumentation (M7, MASVS-RESILIENCE).** Repackaged APKs with injected code, Frida/Objection hooking, debugger attachment, and root/jailbreak privilege escalation defeating client-side checks.
- **Backup & screenshot leakage (M6/M9, CWE-200/CWE-359).** Sensitive data captured in Android auto-backup, iCloud/iTunes backups, the app-switcher snapshot, or screenshots/screen recording.
- **Insecure content providers (Android, CWE-926/CWE-89/CWE-22).** Exported `ContentProvider`s with `grantUriPermissions="true"`, unsanitized `query()`/`update()` building SQL by string concatenation (**SQL injection**), or `openFile()` resolving an attacker-supplied path (**path traversal**) into the app's private files. Any installed app can read/write or exfiltrate sandbox data through the provider.
- **Weak / misused cryptography (M10, CWE-327/CWE-330/CWE-326).** AES in **ECB** mode, a hardcoded/static IV reused across messages, broken hashes (MD5/SHA-1), non-AEAD ciphers, or keys derived from non-CSPRNG randomness (`Math.random`, seeded `SecureRandom`). Encryption that doesn't authenticate (no GCM/Poly1305) is malleable.
- **Hybrid-framework insecure storage (M9, CWE-312).** React Native `AsyncStorage`, Flutter `shared_preferences`, Cordova/Ionic `localStorage`, and `.NET MAUI Preferences` are **unencrypted** plists/`SharedPreferences` under the hood — tokens/PII placed there are world-readable on backup or a rooted/jailbroken device, same as the native primitives.
- **Inadequate supply chain / third-party SDKs (M2, CWE-1395).** Vulnerable or malicious ad/analytics/push SDKs ship their own exported components, intent-redirection sinks, over-broad permissions, and trust-all networking inside *your* app's identity — a single bad SDK can expose tens of millions of installs.

## Real-world incidents
- **Element Android intent redirection (CVE-2024-26131 / CVE-2024-26132, Feb–Apr 2024)** — `MainActivity` honored an attacker-supplied `EXTRA_NEXT_INTENT`, letting any installed app proxy into `exported=false` activities to force the PIN-change screen, redirect login to a rogue homeserver (account takeover), spoof in-app WebView pages, and exfiltrate private files; root cause was forwarding an untrusted nested `Intent` without allowlisting the target. https://www.shielder.com/blog/2024/04/element-android-cve-2024-26131-cve-2024-26132-never-take-intents-from-strangers/
- **EngageLab push SDK intent redirection (Microsoft, disclosed Apr 2025, fixed v5.2.1 on 2025-11-03)** — the SDK's *exported* `MTCommonActivity` rebuilt and forwarded an explicit intent from attacker-controlled URI data (`URI_ALLOW_UNSAFE`), letting rogue apps bypass the Android sandbox and reach private data across 50M+ installs including 30M+ crypto wallets; fix was marking the activity non-exported — exactly the third-party-SDK exported-component/intent-redirection risk this file warns about. https://www.microsoft.com/en-us/security/blog/2026/04/09/intent-redirection-vulnerability-third-party-sdk-android/

## Secure defaults
- **Store secrets in the platform-backed keystore — never in prefs/defaults/plaintext.** iOS: **Keychain** with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or `AfterFirstUnlockThisDeviceOnly`); the `...ThisDeviceOnly` suffix blocks backup/migration. Android: generate keys in the **Android Keystore** (hardware-backed TEE/StrongBox) and never export them; encrypt at-rest data with a Keystore key. Treat `UserDefaults`/`SharedPreferences`/SQLite/Room/plist as public.
- **Never ship secrets in the bundle.** Keep API keys/OAuth client secrets server-side; have the backend proxy third-party calls. Use **PKCE** for mobile OAuth (no client secret). If a value must reach the device, fetch it at runtime over pinned TLS after auth, and store it in the keystore — obfuscation only raises the bar slightly, it is not a control.
- **TLS everywhere, validation always on.** Require TLS 1.2+ (prefer 1.3). iOS: keep **App Transport Security** on — never set `NSAllowsArbitraryLoads`. Android: ship a **Network Security Config** with `cleartextTrafficPermitted="false"` and do **not** trust user-added CAs in production. Never implement a "trust-all" `X509TrustManager`/`HostnameVerifier` or `URLSession` delegate that blindly calls the completion handler with the server trust.
- **Pin to the public key (SPKI), not the leaf cert.** Add backup pins, plan rotation, and ship pins for the next cert *before* it goes live. Prefer the platform mechanism (Android Network Security Config `<pin-set>`, iOS `NSPinnedDomains` in Info.plist) over hand-rolled delegates. For high-value flows enforce server-side device attestation (**Play Integrity API** / **App Attest + DeviceCheck**) instead of relying on client checks.
- **Verify deep-link ownership and validate every param.** Use **Android App Links** (`android:autoVerify="true"` + `/.well-known/assetlinks.json`) and **iOS Universal Links** (Associated Domains entitlement + `apple-app-site-association`) — these are domain-verified. Avoid custom URL schemes for sensitive/auth flows (they are unverified and hijackable). Treat all link parameters as hostile input: validate, allowlist, and **never auto-execute** an action or navigate to an arbitrary URL from a link.
- **Harden WebViews.** Disable JavaScript unless required; load only HTTPS allowlisted origins (enforce in `shouldOverrideUrlLoading`/`WKNavigationDelegate`); disable `file://`/`content://` access (`setAllowFileAccess(false)`, `setAllowUniversalAccessFromFileURLs(false)`, `setAllowContentAccess(false)`); use `WebViewAssetLoader` for local assets, never raw `file://`. Don't add JS bridges unless essential; if you do, expose the narrowest possible API, gate it to trusted first-party origins only, and never pass bridge input to native sinks unchecked.
- **Lock down Android components.** Set `android:exported` explicitly on every component; export nothing that doesn't need it; protect exported components with a `signature`-level permission. Use **explicit** intents for internal/sensitive comms. Make every `PendingIntent` **`FLAG_IMMUTABLE`** (mandatory unless mutability is truly needed). Validate/reject untrusted nested intents (no intent redirection).
- **Bind biometrics to a key, not a boolean.** Android: create a Keystore key with `setUserAuthenticationRequired(true)` and unlock it via `BiometricPrompt` + `CryptoObject`; act only on the unlocked `Cipher`. iOS: protect the Keychain item with a `SecAccessControl` of `.biometryCurrentSet` so the Secure Enclave enforces auth and the item invalidates on biometric enrollment changes. Authorization stays on the server.
- **Exclude sensitive data from backup and screenshots.** Android: `android:allowBackup="false"` (or precise backup-rules exclusions) and `WindowManager.LayoutParams.FLAG_SECURE` to block screenshots/recents thumbnails on sensitive screens. iOS: mark files `isExcludedFromBackup`, use `...ThisDeviceOnly` Keychain accessibility, and overlay/blur the UI in `sceneWillResignActive` to sanitize the app-switcher snapshot.
- **Treat root/jailbreak & anti-tamper as deterrents, not guarantees.** Layered detection (root/JB, debugger attached, emulator, repackage/signature check, Frida) raises cost but is bypassable; **never** make it the only line of defense. Enforce real security on the server. Strip logs and disable debugging in release (`debuggable=false`, no `NSLog`/`print` of secrets); enable **R8/ProGuard** shrinking+obfuscation.
- **Minimize and protect privacy data (MASVS-PRIVACY).** Request least-privilege permissions, avoid the clipboard for secrets/OTPs (mark `ClipDescription` `EXTRA_IS_SENSITIVE` / set `UIPasteboard` item expiry), and don't log PII/tokens.
- **Use authenticated, modern crypto with keystore-held keys.** Prefer **AES-256-GCM** (or ChaCha20-Poly1305) with a unique per-message 12-byte IV from the platform CSPRNG; hash with SHA-256+. Never ECB, never MD5/SHA-1, never a static/reused IV, never `Math.random`/seeded `SecureRandom`. Generate keys in the Android Keystore / Secure Enclave so they are non-exportable — never hardcode or derive keys from app constants.
- **Lock down content providers.** Keep providers `exported="false"` unless cross-app sharing is required; if shared, guard with a `signature` permission, **parameterize** every query (no string-concatenated SQL), restrict and canonicalize `openFile()` paths to a fixed directory (reject `..`), and scope `grantUriPermissions` to specific temporary URIs rather than the whole authority.
- **Encrypt hybrid-framework storage too.** Don't trust `AsyncStorage`/`shared_preferences`/`localStorage`/MAUI `Preferences` for secrets — use `react-native-keychain`, `flutter_secure_storage`, Capacitor `SecureStorage`, or MAUI `SecureStorage`, all of which bridge to Keychain/Keystore. For at-rest DBs use **SQLCipher**.
- **Vet the SDK supply chain (M2).** Pin dependency versions across Gradle/CocoaPods/SPM/npm, generate an **SBOM**, run SCA on every build, and review each third-party SDK's requested permissions and exported components before shipping it.

## Patterns & anti-patterns

**Local storage — keystore, not prefs/defaults (Android Kotlin / iOS Swift):**
```kotlin
// ❌ token in SharedPreferences = world-readable on backup / rooted device
prefs.edit().putString("auth_token", token).apply()

// ✅ Keystore-backed key; encrypt before persisting (Jetpack security-crypto is
//    deprecated — use Tink or the Keystore directly for new code)
val key = KeyGenParameterSpec.Builder("tokenKey",
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setUnlockedDeviceRequired(true)
    .setIsStrongBoxBacked(true)            // hardware-backed where available
    .build()
// ...generate via KeyGenerator("AES","AndroidKeyStore"), AES/GCM encrypt, store ciphertext
```
```swift
// ❌ UserDefaults is an unencrypted plist, included in backups
UserDefaults.standard.set(token, forKey: "authToken")

// ✅ Keychain, device-only, non-exportable
let acl = SecAccessControlCreateWithFlags(nil,
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [], nil)!
let query: [String: Any] = [
    kSecClass as String:            kSecClassGenericPassword,
    kSecAttrAccount as String:      "authToken",
    kSecValueData as String:        Data(token.utf8),
    kSecAttrAccessControl as String: acl,
]
SecItemDelete(query as CFDictionary)
SecItemAdd(query as CFDictionary, nil)
```

**Never disable TLS validation (Android / iOS):**
```kotlin
// ❌ trust-all manager: silent MITM of every request
val tm = object : X509TrustManager {
    override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}
    override fun checkClientTrusted(c: Array<X509Certificate>, a: String) {}
    override fun getAcceptedIssuers() = arrayOf<X509Certificate>()
}
```
```swift
// ❌ accepts any server certificate
func urlSession(_ s: URLSession, didReceive c: URLAuthenticationChallenge,
    completionHandler h: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    h(.useCredential, URLCredential(trust: c.protectionSpace.serverTrust!)) // MITM
}
```

**Certificate / public-key pinning (declarative, with backup pin):**
```xml
<!-- ✅ Android res/xml/network_security_config.xml -->
<network-security-config>
  <base-config cleartextTrafficPermitted="false"/>
  <domain-config>
    <domain includeSubdomains="true">api.example.com</domain>
    <pin-set expiration="2026-12-31">
      <pin digest="SHA-256">AAAA...currentSPKI...=</pin>
      <pin digest="SHA-256">BBBB...backupSPKI...=</pin>   <!-- rotation pin -->
    </pin-set>
  </domain-config>
</network-security-config>
```
```xml
<!-- ✅ iOS Info.plist: keep ATS on; pin via NSPinnedDomains (iOS 14+) -->
<key>NSAppTransportSecurity</key><dict>
  <key>NSPinnedDomains</key><dict>
    <key>api.example.com</key><dict>
      <key>NSPinnedCAIdentities</key><array>
        <dict><key>SPKI-SHA256-BASE64</key><string>AAAA...=</string></dict>
        <dict><key>SPKI-SHA256-BASE64</key><string>BBBB...=</string></dict>
      </array></dict>
  </dict>
</dict>
```

**Deep link — verified domain + validated, non-executing params (Kotlin):**
```kotlin
// ❌ custom scheme, any app can register it; param drives navigation blindly
// AndroidManifest: <data android:scheme="myapp"/> ; then:
webView.loadUrl(intent.data?.getQueryParameter("url"))      // open-redirect / scheme hijack

// ✅ App Link (autoVerify) + treat params as untrusted, allowlist the action
intent.data?.let { uri ->
    val id = uri.getQueryParameter("orderId")?.takeIf { it.matches(Regex("\\d{1,12}")) }
        ?: return showError()                 // validate format, no free-form URLs
    navigateToOrder(id)                       // explicit in-app route, never load arbitrary URL
}
```

**WebView hardening (Android Kotlin):**
```kotlin
// ❌ JS on, file access on, native bridge exposed to remote content
webView.settings.javaScriptEnabled = true
webView.settings.allowFileAccess = true
webView.addJavascriptInterface(NativeApi(), "Android")   // remote page can call native
webView.loadUrl(untrustedUrl)

// ✅ minimal surface; allowlist navigation; local assets via loader; no bridge to remote
webView.settings.apply {
    javaScriptEnabled = false                 // enable only if the page truly needs it
    allowFileAccess = false; allowContentAccess = false
    allowFileAccessFromFileURLs = false; allowUniversalAccessFromFileURLs = false
}
webView.webViewClient = object : WebViewClient() {
    override fun shouldOverrideUrlLoading(v: WebView, r: WebResourceRequest): Boolean {
        val host = r.url.host
        return !(r.url.scheme == "https" && host == "app.example.com") // block off-allowlist
    }
}
```

**PendingIntent immutability + explicit intent (Android):**
```kotlin
// ❌ mutable + implicit: another app can fill in / hijack the intent
PendingIntent.getActivity(ctx, 0, Intent(ACTION_PAY), PendingIntent.FLAG_UPDATE_CURRENT)

// ✅ explicit target + immutable
val i = Intent(ctx, PayActivity::class.java)
PendingIntent.getActivity(ctx, 0, i,
    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
```

**Biometric tied to a Keystore key, not a boolean (Android Kotlin):**
```kotlin
// ❌ acting on the success callback alone — bypassable via instrumentation/hooking
BiometricPrompt(this, exec, object : BiometricPrompt.AuthenticationCallback() {
    override fun onAuthenticationSucceeded(r: AuthenticationResult) { unlockApp() }
}).authenticate(promptInfo)

// ✅ unlock a CryptoObject; only the released Cipher can decrypt the secret
val crypto = BiometricPrompt.CryptoObject(cipherBoundToAuthRequiredKey)
BiometricPrompt(this, exec, object : BiometricPrompt.AuthenticationCallback() {
    override fun onAuthenticationSucceeded(r: AuthenticationResult) {
        val plaintext = r.cryptoObject!!.cipher!!.doFinal(encryptedToken)  // real proof
    }
}).authenticate(promptInfo, crypto)
```

**Authenticated crypto, keystore key, fresh IV (Android Kotlin):**
```kotlin
// ❌ ECB has no IV and leaks plaintext structure; reused/static IV breaks GCM
Cipher.getInstance("AES/ECB/PKCS5Padding")
Cipher.getInstance("AES/GCM/NoPadding").init(ENCRYPT_MODE, k, IvParameterSpec(STATIC_IV))

// ✅ AES-256-GCM, non-exportable Keystore key, system-generated unique IV per message
val cipher = Cipher.getInstance("AES/GCM/NoPadding")
cipher.init(Cipher.ENCRYPT_MODE, keystoreKey)   // GCM IV auto-generated, read it back
val iv = cipher.iv                              // store IV alongside ciphertext, never reuse
```

**Content provider — non-exported, parameterized, path-confined (Android):**
```kotlin
// ❌ string-built SQL (injection) + attacker-controlled path in openFile (traversal)
db.rawQuery("SELECT * FROM notes WHERE id = " + uri.lastPathSegment, null)
return ParcelFileDescriptor.open(File(baseDir, uri.getQueryParameter("f")!!), MODE_READ_ONLY)

// ✅ exported=false in manifest; parameterized args; canonicalized, confined path
db.query("notes", null, "id = ?", arrayOf(uri.lastPathSegment), null, null, null)
val f = File(baseDir, name).canonicalFile
require(f.path.startsWith(baseDir.canonicalPath + File.separator))   // reject ../ escape
```

**Screenshot / app-switcher exclusion:**
```kotlin
// ✅ Android: block screenshots + recents thumbnail on sensitive screens
window.setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE)
```
```swift
// ✅ iOS: hide content when app backgrounds (app-switcher snapshot)
func sceneWillResignActive(_ scene: UIScene) { window?.addBlurOverlay() }
func sceneDidBecomeActive(_ scene: UIScene)  { window?.removeBlurOverlay() }
```

## Checklist
- [ ] No secrets/API keys/OAuth client secrets in source, `BuildConfig`, `Info.plist`, `strings.xml`, or assets; mobile OAuth uses PKCE; third-party calls proxied server-side.
- [ ] Tokens/PII/keys stored only in Keychain (`...ThisDeviceOnly`) / Android Keystore-encrypted; nothing sensitive in `UserDefaults`/`SharedPreferences`/plist/plaintext/unencrypted SQLite/Room.
- [ ] TLS 1.2+ enforced; ATS left on (no `NSAllowsArbitraryLoads`); Android cleartext disabled and user CAs untrusted in prod; no trust-all `TrustManager`/`HostnameVerifier`/`URLSession` override.
- [ ] Public-key (SPKI) pinning via platform config with a backup pin and documented rotation; server-side device attestation for high-value flows.
- [ ] Deep links use domain-verified App Links / Universal Links; custom schemes not used for auth; all link params validated/allowlisted and never auto-execute or open arbitrary URLs.
- [ ] WebView: JS off unless needed; only HTTPS allowlisted origins loaded; `file://`/`content://` access disabled; JS bridges minimal, first-party-only, input-validated.
- [ ] Every Android component sets `android:exported` explicitly; sensitive ones unexported or signature-permission-guarded; explicit intents used; all `PendingIntent`s `FLAG_IMMUTABLE`; nested-intent redirection rejected.
- [ ] Biometric auth gates a Keystore `CryptoObject` / Secure-Enclave `SecAccessControl(.biometryCurrentSet)`; authorization decisions made server-side, never on a local flag.
- [ ] `allowBackup=false` (or scoped rules); files `isExcludedFromBackup`; `FLAG_SECURE` + app-switcher blur on sensitive screens.
- [ ] Clipboard not used for secrets/OTPs (or marked sensitive/expiring); no PII/tokens logged; release builds non-debuggable, R8/ProGuard obfuscation enabled.
- [ ] Crypto uses AES-256-GCM/ChaCha20-Poly1305 with a unique CSPRNG IV and SHA-256+; no ECB, MD5/SHA-1, static IV, `Math.random`/seeded `SecureRandom`, or hardcoded/derived keys; keys live in Keystore/Secure Enclave.
- [ ] Content providers `exported="false"` (or signature-permission-guarded); queries parameterized; `openFile()` paths canonicalized and confined; `grantUriPermissions` scoped to specific temp URIs.
- [ ] Hybrid storage (RN `AsyncStorage`, Flutter `shared_preferences`, Cordova `localStorage`, MAUI `Preferences`) holds no secrets — use the secure-storage bridge / SQLCipher instead.
- [ ] Third-party SDKs version-pinned, SBOM generated, SCA run in CI, and each SDK's permissions/exported components reviewed.
- [ ] Root/jailbreak/tamper/anti-debug checks present as defense-in-depth only — real enforcement is server-side.

## Red flags to grep for
- **Insecure storage:** `UserDefaults`/`NSUserDefaults` with token/password/key; `getSharedPreferences`/`SharedPreferences.Editor` for secrets; `MODE_WORLD_READABLE`/`MODE_WORLD_WRITEABLE`; plaintext `SQLiteDatabase`/`Room` for sensitive data; secrets written to files in `getFilesDir`/`Documents`.
- **Hardcoded secrets:** `apiKey =`, `API_KEY`, `clientSecret`, `Bearer ` literals, `BuildConfig.`, `-----BEGIN ... PRIVATE KEY-----`, base64 blobs in `strings.xml`/`Info.plist`/`Constants.swift`.
- **Broken TLS:** `X509TrustManager` with empty `checkServerTrusted`, `HostnameVerifier { _, _ -> true }`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `OkHttpClient` with custom trust-all `SSLSocketFactory`; `URLCredential(trust:` returned unconditionally; `NSAllowsArbitraryLoads`, `NSExceptionAllowsInsecureHTTPLoads`; `cleartextTrafficPermitted="true"`; `trustkit` disabled; `serverTrust` accepted without `SecTrustEvaluateWithError`.
- **WebView risk:** `setJavaScriptEnabled(true)`, `addJavascriptInterface(`, `setAllowFileAccess(true)`, `setAllowUniversalAccessFromFileURLs(true)`, `setAllowContentAccess(true)`, `loadUrl(` with a variable, `evaluateJavascript(` with untrusted input, `WKUserContentController.add(` message handlers, `UIWebView` (deprecated/unsafe).
- **Intents / components:** `android:exported="true"`, missing `android:exported` with an `intent-filter`, `FLAG_MUTABLE`, `PendingIntent.get*` without `FLAG_IMMUTABLE`, `sendBroadcast(` with implicit intent + extras, `getParcelableExtra(... Intent::class` (nested-intent redirection), `grantUriPermissions`.
- **Deep links:** custom `android:scheme` without App Link verification, missing `android:autoVerify="true"`, `CFBundleURLSchemes`, `getQueryParameter(`/`url.queryItems` flowing into `loadUrl`/`open(url)`/navigation without validation.
- **Clipboard / leakage:** `ClipboardManager.setPrimaryClip`, `UIPasteboard.general.string =` with secrets; `Log.d/v/i/e`, `println`, `NSLog`, `print(` of tokens/PII; missing `FLAG_SECURE`.
- **Content providers / path:** exported `<provider>` with `grantUriPermissions="true"`, `rawQuery(`/`execSQL(` or `selection` built by string concatenation, `openFile(` with a path from `uri.getQueryParameter`/`lastPathSegment`, no `canonicalFile`/`..` check.
- **Weak crypto:** `AES/ECB`, `"DES"`, `MD5`, `SHA1`/`SHA-1`, `IvParameterSpec(new byte[`/static IV constants, `Math.random`/`arc4random` for keys, `SecureRandom(` with `setSeed`, `kSecAttrAccessibleAlways`, hardcoded key/`SecretKeySpec("...".getBytes())`.
- **Biometric bypass:** `evaluatePolicy(` or `onAuthenticationSucceeded` acting without a `CryptoObject`/`SecAccessControl`; `setUserAuthenticationRequired(false)`.
- **Hybrid storage:** `AsyncStorage.setItem`, `shared_preferences`/`SharedPreferences.getInstance` (Flutter), `localStorage.setItem`, MAUI `Preferences.Set` holding tokens/PII.

## Tooling & CI checks

- **SAST / mobile scanners (PR gate):** run **mobsfscan** and a **Semgrep** mobile ruleset on every PR — fail on insecure storage, hardcoded secrets, trust-all TLS, exported components, and WebView/JS-bridge misuse. Add **Android Lint** security checks (and **detekt** / **SwiftLint**). Run a full **MobSF** static scan on each release APK/IPA and fail on high-severity findings. QARK / Quark-Engine for deeper Android triage.
- **Manifest/plist gates:** fail the release build if it sets `debuggable=true`, `allowBackup=true`, `usesCleartextTraffic`/`cleartextTrafficPermitted="true"`, `NSAllowsArbitraryLoads`, or any `android:exported="true"` component lacking a signature permission; verify R8/ProGuard is enabled and a pinning config is present.
- **Secret scanning:** **gitleaks** / **TruffleHog** across the repo *and* the built artifacts (decompiled APK/IPA), not just source.
- **SCA / supply chain:** **OWASP Dependency-Check**, **Snyk**, or **Trivy** over Gradle/CocoaPods/SPM/npm with an SBOM and SDK-permission review.
- **DAST / pinning & IPC verification:** **Frida + objection** (attempt `android/ios sslpinning disable` to prove pinning holds), **Drozer** for exported-component/content-provider probing, **Burp Suite** / **mitmproxy** to confirm a proxy CA cannot intercept traffic.
- **Resilience / attestation:** RASP (Talsec freeRASP, Guardsquare DexGuard/iXGuard, Zimperium) as defense-in-depth, plus server-verified **Play Integrity API** / **App Attest + DeviceCheck**. Map all findings to the **OWASP MAS Checklist (MASVS/MASTG)** as the release gate.
