# Test data

## real

Each `release` file under `real/` is copied byte for byte from a runtime image a public repository redistributes. The file is part of that vendor's OpenJDK binary build, which is licensed under the GNU General Public License version 2 with the Classpath Exception, so it can be copied here with this notice. The JDK build wrote it, as `make/ReleaseFile.gmk` and jlink's `ReleaseInfoPlugin.java` in [openjdk/jdk](https://github.com/openjdk/jdk) describe.

| Directory | Vendor build | Copied from |
| --- | --- | --- |
| `zulu-17-macos` | Azul Zulu 17.40+19, a jlinked macOS JRE (no `JAVA_RUNTIME_VERSION`) | [igearfs/jnlp-launcher-project `osx-jre/release`](https://github.com/igearfs/jnlp-launcher-project/blob/e594206dc909d250ea454e536aa794d533953a37/osx-jre/release) |
| `temurin-17-windows` | Eclipse Temurin 17.0.13+11 Windows JRE, with Adoptium's added keys and mixed CR LF and LF line ends | [zcs19871221/local-development-console `release/jre17/release`](https://github.com/zcs19871221/local-development-console/blob/17702e7339993f98d0157cf4a97109a8ac214a54/release/jre17/release) |
| `corretto-17-linux` | Amazon Corretto 17.0.4.9.1 Linux JDK | [EricHughesABC/simpleNMR `jre/amazon-corretto-17.0.4.9.1-linux-x64/release`](https://github.com/EricHughesABC/simpleNMR/blob/685b819a54fb49ccba63290cd1b493a00ae33ebd/jre/amazon-corretto-17.0.4.9.1-linux-x64/release) |
| `jbr-17-windows` | JetBrains Runtime 17.0.11 as Android Studio bundles it, keys unsorted | [lovewlever/EagsenWindowsTool `Tools/jbr/release`](https://github.com/lovewlever/EagsenWindowsTool/blob/697e23c2419f6b9b15df4d65a59a01600c2a2e2c/Tools/jbr/release) |

## synthetic

The files under `synthetic/` are written for these tests, not copied. Oracle's JDK 8 builds are not under a license that allows copying, so no real JDK 8 file is included.

- `openjdk-21-macos/release` follows the keys `make/ReleaseFile.gmk` writes and jlink adds, sorted as jlink writes them, with the configure defaults: `IMPLEMENTOR="N/A"` and no `IMPLEMENTOR_VERSION`.
- `openjdk-21-macos/Info.plist` is `make/data/bundle/JDK-Info.plist.template` with its placeholders filled as `make/MacBundles.gmk` fills them with the configure defaults.
- `openjdk-8-linux/release` follows the keys `jdk/make/Images.gmk` in [openjdk/jdk8u](https://github.com/openjdk/jdk8u) writes.
