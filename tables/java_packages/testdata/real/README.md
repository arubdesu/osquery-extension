# Real Gradle lock files

Each directory here contains unmodified lock files from a public GitHub repository, used as test data under that repository's license, and a COPIED_FROM.md that names the repository they were copied from, the commit, the paths, the license and its copyright line. Each directory is named after the Gradle version the repository's wrapper names at that commit. `LICENSE-Apache-2.0.txt` is the license both repositories use. The Gradle cache has no real fixture: its layout is directories whose names are the module's coordinates and the file's SHA-1, which the tests build.
