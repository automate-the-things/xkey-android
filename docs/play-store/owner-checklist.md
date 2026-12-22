# Google Play pre-release: owner checklist

> **Status: REFERENCE** · Last verified: 2026-12-22
> The steps only the owner can take to put xKey on a Google Play testing
> track. No agent creates an account, accepts an agreement, generates or holds
> the upload key, or uploads anything to Play.

Everything the repository can prepare is in this folder:

| Draft | File |
|---|---|
| Store listing text, category and contact details | [store-listing.md](store-listing.md) |
| Graphics: 512×512 icon, 1024×500 feature graphic, phone screenshots | [graphics/](graphics/) |
| Data-safety form answers | [data-safety.md](data-safety.md) |
| Privacy policy | [privacy-policy.md](privacy-policy.md) |
| versionCode mapping and target API | [versioning.md](versioning.md) |

## Checklist

- [ ] **Create the Google Play developer account.** This costs money (a
  one-time registration fee), so it is a spend decision. Choose an
  organisation account if the app is published by the company: Play shows the
  developer name on the listing, and an organisation account needs the
  company's D-U-N-S number.
- [ ] **Accept the Play developer distribution agreement** and any other
  agreements the console asks for.
- [ ] **Create the app in the Play Console** under package
  `com.automatethethings.xkey`. The package name cannot change after the first
  upload.
- [ ] **Enrol in Play App Signing.** Google holds the app signing key; the key
  the release workflow signs with is the upload key.
- [ ] **Generate the upload key, or approve one generated for you, and store
  it as repository secrets.** The release workflow reads four secrets:

  | Secret | Value |
  |---|---|
  | `XKEY_KEYSTORE_BASE64` | the keystore file, base64-encoded |
  | `XKEY_KEYSTORE_PASSWORD` | the keystore password |
  | `XKEY_KEY_ALIAS` | the alias of the key in the keystore |
  | `XKEY_KEY_PASSWORD` | the key's password |

  A keystore can be made with the JDK's `keytool` (RSA 4096, valid 30 years
  or more):

  ```sh
  keytool -genkeypair -storetype PKCS12 -keystore upload.p12 -alias upload \
    -keyalg RSA -keysize 4096 -validity 11000 -dname "CN=<developer name>"
  base64 -w0 upload.p12   # the value of XKEY_KEYSTORE_BASE64
  ```

  Keep an offline copy of the keystore and its passwords. If the upload key is
  lost, Play can reset it on request, but it takes days.

  **Decide which key signs the GitHub pre-release APK.** The workflow signs
  both the APK and the `.aab` with the key in these secrets. A phone that
  installed the APK from a GitHub release cannot update it from Play (and the
  other way round): Play installs carry Google's app signing key, not the
  upload key. Testers should use one source.
- [ ] **Publish the privacy policy at a public URL** and enter that URL in the
  console (App content → Privacy policy). [privacy-policy.md](privacy-policy.md)
  is the draft; fill in its placeholders first.
- [ ] **Review and submit the store listing, graphics, content rating
  questionnaire and data-safety form.** The drafts are in this folder; the
  content rating questionnaire is answered in the console (xKey has no
  user-generated content shared with others, no ads, no purchases and no
  location sharing).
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
