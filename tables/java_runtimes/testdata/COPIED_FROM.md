# Test data

## real

Each `release` file under `real/` is copied byte for byte from a runtime image that a public repository on GitHub redistributes. The JDK build of the named vendor wrote the file, as `make/ReleaseFile.gmk` and jlink's `ReleaseInfoPlugin.java` in [openjdk/jdk](https://github.com/openjdk/jdk) describe. The vendor distributes that build under the GNU General Public License version 2 with the Classpath Exception (GPL-2.0-only WITH Classpath-exception-2.0), and the runtime image in each repository contains the vendor's `legal/` notices. The license GitHub detects for the repository the file was copied from applies to that repository's own content, not to the runtime image. This repository is licensed under the Apache License 2.0 and does not include the GPL version 2 text. Each file was compared byte for byte with the file at the commit and path below.

| Directory | Vendor build | Copied from (repository, commit, path) | Runtime image license | License GitHub detects for that repository | Size |
| --- | --- | --- | --- | --- | --- |
| `zulu-17-macos` | Azul Zulu 17.40+19, a jlinked macOS JRE (no `JAVA_RUNTIME_VERSION`) | [igearfs/jnlp-launcher-project at `e594206dc909d250ea454e536aa794d533953a37`, `osx-jre/release`](https://github.com/igearfs/jnlp-launcher-project/blob/e594206dc909d250ea454e536aa794d533953a37/osx-jre/release) | GPL-2.0-only WITH Classpath-exception-2.0 | GPL-3.0 | 1149 bytes |
| `temurin-17-windows` | Eclipse Temurin 17.0.13+11 Windows JRE, with Adoptium's added keys and mixed CR LF and LF line ends | [zcs19871221/local-development-console at `17702e7339993f98d0157cf4a97109a8ac214a54`, `release/jre17/release`](https://github.com/zcs19871221/local-development-console/blob/17702e7339993f98d0157cf4a97109a8ac214a54/release/jre17/release) | GPL-2.0-only WITH Classpath-exception-2.0 | none | 1667 bytes |
| `corretto-17-linux` | Amazon Corretto 17.0.4.9.1 Linux JDK | [EricHughesABC/simpleNMR at `685b819a54fb49ccba63290cd1b493a00ae33ebd`, `jre/amazon-corretto-17.0.4.9.1-linux-x64/release`](https://github.com/EricHughesABC/simpleNMR/blob/685b819a54fb49ccba63290cd1b493a00ae33ebd/jre/amazon-corretto-17.0.4.9.1-linux-x64/release) | GPL-2.0-only WITH Classpath-exception-2.0 | MIT | 1251 bytes |
| `jbr-17-windows` | JetBrains Runtime 17.0.11 as Android Studio bundles it, keys unsorted | [lovewlever/EagsenWindowsTool at `697e23c2419f6b9b15df4d65a59a01600c2a2e2c`, `Tools/jbr/release`](https://github.com/lovewlever/EagsenWindowsTool/blob/697e23c2419f6b9b15df4d65a59a01600c2a2e2c/Tools/jbr/release) | GPL-2.0-only WITH Classpath-exception-2.0 | GPL-3.0 | 1096 bytes |

## synthetic

The files under `synthetic/` are written for these tests. Oracle's JDK 8 builds are not under a license that allows copying, so no real JDK 8 file is included.

- `openjdk-21-macos/release` (215 bytes) is written with the keys `make/ReleaseFile.gmk` writes and jlink adds, sorted as jlink writes them, with the configure defaults: `IMPLEMENTOR="N/A"` and no `IMPLEMENTOR_VERSION`. No text is copied.
- `openjdk-21-macos/Info.plist` (1553 bytes) is derived from a copied file: [`make/data/bundle/JDK-Info.plist` in openjdk/jdk21u at `jdk-21.0.2+13`](https://github.com/openjdk/jdk21u/blob/jdk-21.0.2%2B13/make/data/bundle/JDK-Info.plist), with its `@@...@@` placeholders filled as `make/MacBundles.gmk` fills them with the configure defaults and its `NSMicrophoneUsageDescription` key and value removed. The file has no license header of its own, and the repository's `LICENSE` file, which GitHub detects as GPL-2.0, is GPL version 2 (openjdk/jdk21u). openjdk/jdk names the same file `make/data/bundle/JDK-Info.plist.template`.
- `openjdk-8-linux/release` (98 bytes) is written with the keys `jdk/make/Images.gmk` in [openjdk/jdk8u](https://github.com/openjdk/jdk8u) writes. No text is copied.
