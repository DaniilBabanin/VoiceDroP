# VoiceDrop

Async, walkie-talkie-style voice messaging for Android. No accounts, no plaintext on the server, E2E encrypted with a Signal-style Double Ratchet (X25519 bootstrap → per-message symmetric ratchet → ChaCha20-Poly1305) so each message has its own key and a stolen handset can't decrypt history. Private keys stay in AndroidKeyStore.

Messages deliver over LAN (mDNS), STUN, Cloudflare Worker relay, or outbox queue. The worker handles signaling and relays encrypted blobs only; it never sees plaintext audio or decryption keys, and relayed blobs are deleted on recipient pickup.

---

## 1. Deploy the Cloudflare Worker

```bash
npm install -g wrangler && wrangler login
cd cloudflare-worker && npm install && wrangler deploy
```

Wrangler prints the worker URL. Verify the real signaling route — any web server, not just this one, can answer 404 at the bare root, so that alone doesn't prove it:

```bash
curl -I "<url>/signal/$(openssl rand -hex 64)"
```

This generates 128 random hex characters (never a real fingerprint) and should return HTTP 426 — every deployed Worker answers that way for a plain request to `/signal/<128 hex>` with no WebSocket upgrade. In-app Settings → Test Connection runs the same check against your configured URL.

---

## 2. Install

Download `app-release.apk` from [Releases](../../releases). Enable "Install from unknown sources," then `adb install app-release.apk`.

---

## 3. First-time setup (both phones)

Open VoiceDrop → menu → Settings. Set a display name, paste the signaling URL as `wss://<worker-subdomain>.workers.dev/signal`, tap Test Connection, then Save.

**Disable battery optimization for VoiceDrop.** Android Settings → Apps → VoiceDrop → Battery → Unrestricted (path varies by OEM). Without this, Android will eventually kill the background listener and incoming messages won't arrive until you reopen the app. VoiceDrop avoids Firebase/Google push to keep the app fully open source and account-free, so message delivery relies on a long-lived WebSocket held by a foreground service — which the OS only keeps alive if battery optimization is off.

---

## 4. Pair contacts

Pairing only adds the contact on a phone once *that* phone has scanned or imported the other person's card and tapped "Match" — so both cards have to change hands, one in each direction.

**QR (same room):** Phone A: tap + → My QR. Phone B: tap + → Scan → point at Phone A's QR. Phone B now sees a verify screen with a 6-emoji code and a QR code of its *own* card; Phone A scans that to add Phone B back. Compare the emoji code out loud, then tap "Match" on both screens.

**File (remote):** Phone A: tap + → My QR → Share Contact Card, send the `.voicedrop` file to Phone B. Phone B does the same back to Phone A (open it, or + → Import File, then share its own card). Verify the emoji code out-of-band, then tap "Match" on both.

The emoji verification matters. Skip it and the pairing is MITM-able.

**Reset / re-pair.** If a device gets restored from backup, swapped, or you suspect compromise, open the contact and pick "Reset secure session" or "Re-pair." Both keep your message history with that contact — neither one deletes it. "Reset secure session" clears the ratchet keys and asks the peer to do the same, converging without a new QR scan. "Re-pair" additionally wipes the contact's stored session/verification state, so both phones need a fresh QR or file exchange (as in section 4) before messages can flow again; it does not happen automatically.

---

## 5. Send a voice message

Pull down Quick Settings (drag the VoiceDrop tile in if it's missing). Tap the tile, pick a contact, speak. Tile turns red. Tap again to stop and send. A recording still going at 20 minutes is stopped and sent automatically. If the recipient is unreachable, delivery keeps retrying for up to 30 days before the message is marked failed; a failed message keeps its audio and can be retried manually from message history for up to 60 days after it was sent. Incoming messages arrive as notifications → Play.

Message history: tap a contact. Long-press a message to share it or to delete it. Deleting removes your copy at once and asks the other phone to delete its copy; the other copy may remain, and copies shared elsewhere are unaffected ([PRIVACY.md](PRIVACY.md), section 6). Delete contact: swipe left. Auto-delete timer (None / 1 h / 24 h / 7 d): overflow menu inside message history.

---

## 6. Troubleshooting

| Symptom | Fix |
|---------|-----|
| Tile missing | Edit Quick Settings → drag VoiceDrop in |
| "Connection failed" | URL must use `wss://` not `https://` |
| Pairing fails | Both devices need internet; retry once |
| Message stuck | Both phones must use the same signaling URL |
| No notifications | Grant POST_NOTIFICATIONS (Android 13+) |

---

## Architecture

Delivery: LAN mDNS, STUN hole-punch, Cloudflare Worker store-and-forward relay, outbox queue when offline. The worker sees ciphertext blobs and routing fingerprints — never plaintext audio, decryption keys, or display names; relayed blobs are deleted on recipient pickup.

Crypto: X25519 bootstrap → Double Ratchet (HKDF-SHA256 root + chain keys, fresh DH ratchet on every receive) → ChaCha20-Poly1305 AEAD. Each message gets a unique key; compromise of the current state does not reveal past messages (forward secrecy) and a fresh DH from the peer recovers confidentiality going forward (post-compromise security). Wrapped ratchet state is bound to its `(table, row)` location via HMAC, and AndroidKeyStore holds the wrap key.

Storage: Room DB, plus the decoded voice audio as plain Opus files under `filesDir/messages/`. Those files carry no extra app-level encryption of their own — the Double Ratchet only protects audio in transit; at rest it relies on Android's file-based encryption, like the rest of the app's private storage (see [PRIVACY.md](PRIVACY.md) §2 and §5). A message fanned out to several contacts shares one file on disk; it's removed once no remaining message row still references it.

---

## Building and releasing

GitHub Actions is the only build path; there is no supported local build. Push a `v1.MAJOR.MINOR.BUILD` tag to trigger `release.yml`:

```bash
# Pre-release (default for day-to-day work)
git tag v1.2.0.12-pre.1 && git push origin v1.2.0.12-pre.1

# Stable (explicit only — no -pre.N suffix)
git tag v1.2.0.12 && git push origin v1.2.0.12
```

Tag suffix `-pre.N` flips the GitHub release to pre-release; bare tags are stable. The 4-component `versionName` in `app/build.gradle.kts` must match the tag exactly; `versionCode` must increment with every push.

The signing keystore (`app/release.keystore`, PKCS12) is committed on purpose — this is a public keystore, not a private one, so anyone can fork this repository and sign their own build with it, or with a different key entirely. CI signs with hard-coded passwords. The release workflow asserts the signed APK's X.509 certificate SHA-256 matches the value pinned in [`tools/release/expected-signing-cert.sha256`](tools/release/expected-signing-cert.sha256) and refuses to publish on mismatch, so an accidental key change still fails the release. Released APKs also include their `classes*.dex` SHA-256 in the release body as a rebuild witness — the build is not yet verified reproducible (two independent builds from the same source are not currently compared), so a from-source rebuild is not guaranteed to produce the same bytes even without tampering. Build-integrity scope and deferred follow-ups (dependency-hash pinning, full reproducible-build) are tracked in [`tools/release/DR19-FOLLOWUPS.md`](tools/release/DR19-FOLLOWUPS.md).

> ⚠️ **The APK signature is NOT an anti-tamper guarantee.** Because the keystore is public, anyone can re-sign a modified APK with the identical certificate, and Android will install it over the real app with no warning (including via Obtainium/`adb` updates). A valid signature — even one matching the cert-SHA pin above — does **not** prove who built the file: it only shows that *a* build was signed with the expected, publicly-known key, since anyone holding that same keystore can produce one. It is not, and is not meant to be, a trust anchor. What actually identifies the build this repository published is the SHA-256 of the APK and AAB in the release notes: before sideloading an update obtained anywhere other than this repository's GitHub Releases, save that block as a file (e.g. `app-release.sha256`) next to the downloaded `app-release.apk`/`app-release.aab`, then run:
>
> ```bash
> sha256sum --ignore-missing -c app-release.sha256
> ```
>
> A mismatch means the file you downloaded is not the one this repository published — do not install it. You can also build and sign the app yourself from source; note that the build is not yet verified reproducible, so your own build is not guaranteed to match these published hashes byte-for-byte even when untampered.

---

## Legal

- [PRIVACY.md](PRIVACY.md) — what data the app stores, what metadata third parties (Cloudflare, Google STUN) see, and the limits of deletion. Linked from in-app Settings.
- [SECURITY.md](SECURITY.md) — threat model and vulnerability reporting.

VoiceDrop uses strong cryptography (X25519, HKDF-SHA256, ChaCha20-Poly1305). Users are responsible for compliance with any import, export, or use restrictions that apply in their own jurisdiction.
