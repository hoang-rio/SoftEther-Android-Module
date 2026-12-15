# Third-Party Notices (SoftEtherClient)

This module is part of VPN Gate Connector. See the repository-level notice: [../THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Components

| Component | Version / reference | License | Source / notice |
|---|---|---|---|
| SoftEther-Android-Module original code | this module | Apache-2.0 | [LICENSE](LICENSE) |
| SoftEtherVPN_Stable | v4.44-9807-rtm (reference) | Apache-2.0 | [SoftEtherVPN_Stable/LICENSE](SoftEtherVPN_Stable/LICENSE) |
| OpenSSL | 3.6.5 (`OPENSSL_VERSION_TEXT "OpenSSL 3.6.5 29 Sep 2026"`) | Apache-2.0 | [src/main/cpp/openssl/LICENSE.txt](src/main/cpp/openssl/LICENSE.txt), https://github.com/openssl/openssl (tag `openssl-3.6.5`) |
| Bouncy Castle `bcprov-jdk18on` | 1.87 | Bouncy Castle Licence (MIT-style) | https://www.bouncycastle.org/licence.html |

## OpenSSL binaries (provenance)

- **Version:** OpenSSL 3.6.5 (`OPENSSL_VERSION_TEXT "OpenSSL 3.6.5 29 Sep 2026"`), upstream tag `openssl-3.6.5` (`https://github.com/openssl/openssl`), submodule `src/main/cpp/openssl`.
- **Binaries:** `libssl.a`, `libcrypto.a` (static) for ABIs `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`.
- **Canonical location (used by CMake):** `src/main/jniLibs/${ANDROID_ABI}/` (see `src/main/cpp/CMakeLists.txt`).
- **Build script:** `src/main/cpp/build-openssl-android.sh` (requires `ANDROID_NDK_ROOT`; `ANDROID_API` default `23`).
- **Configure/build (per script):** `./Configure $OPENSSL_TARGET -D__ANDROID_API__=$ANDROID_API -fPIC -static no-shared no-stdio no-tests [no-asm for arm64-v8a,x86] --prefix=... --openssldir=...` then `make build_libs` + `make install_sw`; outputs copied to `src/main/jniLibs/<abi>/`.
- **License:** Apache-2.0, see `src/main/cpp/openssl/LICENSE.txt`. OpenSSL 3.6.5 upstream does not ship a `NOTICE.txt` file.

Local build artifacts under `src/main/cpp/openssl-build/` and object files inside the openssl source tree are non-canonical build outputs (not tracked).
