# SoftEther-Android-Module

SoftEther-Android-Module for [vpngate-connector](https://github.com/hoang-rio/vpngate-connector)

# Protocol Support

| Transport | Status |
|-----------|--------|
| TCP (SoftEther over HTTPS/TLS) | ✅ Supported |
| UDP (SoftEther RUDP) | ✅ V1 + V2 Working |

**TCP** connects via the SoftEther HTTPS/TLS channel on the server's SE-VPN TCP port.

**UDP (RUDP)** V1 (RC4 + SHA1 key derivation) and V2 (ChaCha20-Poly1305 AEAD, 128-byte key, 12-byte IV + 16-byte Poly1305 MAC) are implemented and working. The client advertises `udp_acceleration_max_version=2` and falls back to V1 when the server only supports V1.

# Authentication Methods

| Method | `AuthMethod` enum | Status | Notes |
|--------|-------------------|--------|-------|
| Anonymous | `AuthMethod.ANONYMOUS` | ✅ Supported | No credentials required; server hub must allow anonymous login |
| Hashed Password | `AuthMethod.PASSWORD` | ✅ Supported | `CLIENT_AUTHTYPE_PASSWORD` — password hashed as `SHA1(SHA1(pw + UPPER(user)) + server_random)` |
| Plain Password (RADIUS) | `AuthMethod.PLAIN_PASSWORD` | ✅ Supported | `CLIENT_AUTHTYPE_PLAIN_PASSWORD` — plaintext password forwarded by server to a RADIUS backend |
| Auto-detect | `AuthMethod.AUTO` | ✅ Supported | Selects `PASSWORD` when password is non-empty, `ANONYMOUS` otherwise |
| Certificate | — | 🚧 Not supported | `CLIENT_AUTHTYPE_CERT` — requires client certificate and private key handling |
| Windows NT / AD | — | 🚧 Not supported | `CLIENT_AUTHTYPE_SECURE` — Windows-specific secure device auth |

**Usage in `ConnectionConfig`:**
```kotlin
// Free VPNGate server (auto-detect)
ConnectionConfig(username = "vpn", password = "vpn", authMethod = AuthMethod.AUTO, ...)

// Paid server with RADIUS
ConnectionConfig(username = "user", password = "secret", authMethod = AuthMethod.PLAIN_PASSWORD, ...)

// Anonymous hub
ConnectionConfig(username = "", password = "", authMethod = AuthMethod.ANONYMOUS, ...)
```

# Source Version

This module implements the SoftEther VPN protocol based on the reference source:

**Repository:** https://github.com/SoftEtherVPN/SoftEtherVPN_Stable

**Version:** [v4.44-9807-rtm](https://github.com/SoftEtherVPN/SoftEtherVPN_Stable/releases/tag/v4.44-9807-rtm)

Key reference files used:
- `src/Cedar/Protocol.c` — SoftEther protocol handshake, auth PACK fields (`ClientUploadAuth`)
- `src/Cedar/Connection.c` — Data channel send/receive format
- `src/Mayaqua/Network.c` — HTTP transport, PACK serialization, keepalive

# OpenSSL binaries (provenance)

Prebuilt `libssl.a` / `libcrypto.a` are committed under `src/main/jniLibs/<abi>/` (the canonical location used by `src/main/cpp/CMakeLists.txt`).

- **OpenSSL version:** 3.6.5 (tag `openssl-3.6.5`, submodule `src/main/cpp/openssl`)
- **Build script:** [`src/main/cpp/build-openssl-android.sh`](src/main/cpp/build-openssl-android.sh)
- **ABIs:** `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`
- **NDK API level:** `ANDROID_API` (default `23`)
- **Configure options (per script):** `-D__ANDROID_API__=$ANDROID_API -fPIC -static no-shared no-stdio no-tests` (+ `no-asm` for `arm64-v8a` and `x86`); then `make build_libs` and `make install_sw`, copied to `src/main/jniLibs/<abi>/`

Example rebuild (requires Android NDK):

```bash
export ANDROID_NDK_ROOT=/path/to/android-ndk
git submodule update --init --recursive
./src/main/cpp/build-openssl-android.sh          # all ABIs
# or: ./src/main/cpp/build-openssl-android.sh arm64-v8a
```

# LICENSE

The original code in this module is distributed under **GPLv3** (see [LICENSE](LICENSE) and [LICENSE.GPLv3.txt](LICENSE.GPLv3.txt)).

This module is a protocol-compatible SoftEther VPN client implementation for Android. It was written for this project and references SoftEtherVPN_Stable only as an external protocol/behavior reference (not bundled as a submodule).

Third-party components remain under their own licenses:
* [**SoftEtherVPN**](https://github.com/SoftEtherVPN/SoftEtherVPN_Stable) (external reference only) — Apache License 2.0 (https://github.com/SoftEtherVPN/SoftEtherVPN_Stable/blob/master/LICENSE)
* [**OpenSSL**](https://github.com/openssl/openssl) 3.6.5 — Apache License 2.0. See [src/main/cpp/openssl/LICENSE.txt](src/main/cpp/openssl/LICENSE.txt) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (binary provenance / redistribution notes).

For bundled component details (including prebuilt OpenSSL binaries), see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
