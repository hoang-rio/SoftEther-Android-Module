# Third-Party Notices (SoftEtherClient)

This module is part of VPN Gate Connector. See the repository-level notice: [../THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Components

| Component | Version / reference | License | Source / notice |
|---|---|---|---|
| SoftEther-Android-Module original code | this module | Apache-2.0 | [LICENSE](LICENSE) |
| SoftEtherVPN_Stable | v4.44-9807-rtm (reference) | Apache-2.0 | [SoftEtherVPN_Stable/LICENSE](SoftEtherVPN_Stable/LICENSE) |
| OpenSSL | 3.6.5 (`OPENSSL_VERSION_TEXT "OpenSSL 3.6.5 29 Sep 2026"`) | Apache-2.0 | [src/main/cpp/openssl/LICENSE.txt](src/main/cpp/openssl/LICENSE.txt), https://github.com/openssl/openssl (tag `openssl-3.6.5`) |
| Bouncy Castle `bcprov-jdk15on` | 1.70 | Bouncy Castle Licence (MIT-style) | https://www.bouncycastle.org/licence.html |

## OpenSSL binaries

Prebuilt static libraries (`libssl.a`, `libcrypto.a`) for Android ABIs are bundled and linked by `src/main/cpp/CMakeLists.txt` (canonical location: `src/main/jniLibs/${ANDROID_ABI}/`). Apache-2.0 license text is provided at `src/main/cpp/openssl/LICENSE.txt`. OpenSSL 3.6.5 upstream does not ship a `NOTICE.txt` file.
