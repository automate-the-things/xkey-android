# Google Play pre-release: owner checklist

> **Status: REFERENCE** · Scope: the owner's steps for a Google Play testing track · Last verified: 2026-12-27
> The manual steps to put xKey on a Google Play testing track. They need the
> publisher's Play Console account; the release workflow uploads nothing to
> Play.

Everything the repository can prepare is in this folder:

| Draft | File |
|---|---|
| Store listing text, category and contact details | [store-listing.md](store-listing.md) |
| Graphics: 512×512 icon, 1024×500 feature graphic, phone screenshots | [graphics/](graphics/) |
| Data-safety form answers | [data-safety.md](data-safety.md) |
| Privacy policy | [privacy-policy.md](privacy-policy.md) |
| versionCode mapping and target API | [versioning.md](versioning.md) |

## Checklist

The steps start from an existing Play Console account.

- [ ] **Accept the Play developer distribution agreement** and any other
  agreements the console asks for.
- [ ] **Create the app in the Play Console** under package
  `com.automatethethings.xkey`. The package name cannot change after the first
  upload.
- [ ] **Enrol in Play App Signing with the default: Google makes and holds the
  app signing key.** The key the release workflow signs with is the upload key.
  Do not choose "Change key" and do not upload the release key to Google: that
  key also signs the APK on GitHub and stays with the owner alone. Settle this
  before the first tester installs. After a later change every tester has to
  uninstall, and uninstalling deletes the phone's keys.
- [ ] **Hand the app signing certificates to the desktop project.** Once the app
  exists, the console shows them under App signing. Every SHA-256 listed there
  goes into the desktop's `signing_digests` beside the digest of the GitHub APK
  ([go-xkey issue 70](https://github.com/automate-the-things/go-xkey/issues/70)).
- [ ] **Generate the upload key, or approve one generated for you, and store
  it as repository secrets.** The release workflow reads four secrets:

  | Secret | Value |
  |---|---|
  | `XKEY_KEYSTORE_BASE64` | the keystore file, base64-encoded |
  | `XKEY_KEYSTORE_PASSWORD` | the keystore password |
  | `XKEY_KEY_ALIAS` | the alias of the key in the keystore |
  | `XKEY_KEY_PASSWORD` | the key's password |

  First check whether the four secrets are already set, or whether an APK
  signed with a release key was ever handed out. If so, keep that key: it can
  also be the upload key. Compare its certificate SHA-256 with
  `signer-cert-sha256.txt` of a release, or with
  `apksigner verify --print-certs <apk>`. Make a new key only when no release
  key is in use. After the first GitHub release the key must not change:
  phones with the old APK could not update, and uninstalling deletes their
  keys.

  A keystore can be made with the JDK's `keytool` (RSA 4096, valid 30 years
  or more). Make the key in a private directory outside any source checkout,
  and pass it to the secret without printing it:

  ```sh
  umask 077
  mkdir -p "$HOME/xkey-upload-key"
  keytool -genkeypair -storetype PKCS12 -keystore "$HOME/xkey-upload-key/upload.p12" \
    -alias upload -keyalg RSA -keysize 4096 -validity 11000 -dname "CN=<developer name>"
  base64 -w0 "$HOME/xkey-upload-key/upload.p12" | gh secret set XKEY_KEYSTORE_BASE64 --repo <owner>/<repo>
  ```

  Set `XKEY_KEYSTORE_PASSWORD`, `XKEY_KEY_ALIAS` (`upload`) and
  `XKEY_KEY_PASSWORD` with `gh secret set <name> --repo <owner>/<repo>`, which
  asks for the value. A PKCS12 keystore has one password, so both password
  secrets hold the same value. Enter the passwords when asked, never on the
  command line. Move the directory to offline storage afterwards.

  Keep an offline copy of the keystore and its passwords. If the upload key is
  lost, Play can reset it on request, but it takes days.

  **The APK on GitHub is signed with this same key.** The workflow signs
  both the APK and the `.aab` with the key in these secrets. A phone that
  installed the APK from a GitHub release cannot update it from Play (and the
  other way round): Play installs carry Google's app signing key, not the
  upload key. Testers should use one source.
- [ ] **Enter the privacy policy's address in the console** (App content →
  Privacy policy): <https://automatethethings.com/privacy/xkey-android/>. Its text is in
  [privacy-policy.md](privacy-policy.md); check that the published page has the
  same text, with the placeholders filled in.
- [ ] **Review and submit the store listing, graphics, content rating
  questionnaire and data-safety form.** The drafts are in this folder; the
  content rating questionnaire is answered in the console (xKey has no
  user-generated content shared with others, no ads, no purchases and no
  location sharing). The data-safety answers hold from the first release that
  carries [#860](https://github.com/automate-the-things/xkey-android/issues/860):
  upload no earlier bundle.
- [ ] **Choose the testing track (internal or closed) and its testers, upload
  the first `.aab` and roll out.** The `.aab` is attached to each GitHub
  pre-release. Internal testing reaches up to 100 testers named by email,
  without review delays; closed testing reaches named groups and is reviewed.
  Before the first upload, check the target API requirement again
  ([versioning.md](versioning.md#target-api-level)).

## Checking a bundle before upload

The release run validates the bundle and records its signer. To check a
downloaded `.aab` yourself (`bundletool` from
<https://github.com/google/bundletool/releases>, `jarsigner` from the JDK):

```sh
java -jar bundletool-all.jar validate --bundle=xkey-android-<tag>.aab
jarsigner -verify -verbose -certs xkey-android-<tag>.aab | grep -m1 'X.509'
keytool -printcert -jarfile xkey-android-<tag>.aab   # SHA-256 of the upload certificate
```

The SHA-256 must match the upload certificate the Play Console shows under
Setup → App signing.
