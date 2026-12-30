# Where url_crosscheck/cases.json was taken from

`cases.json` has two lists, which `url_allowlist_test.go` checks the URL allowlist against, so no check needs Python or Rust.

## `poetry`: Poetry's git URL patterns

- Source repository: <https://github.com/python-poetry/poetry-core>
- Tag: 2.5.0
- Path in repository: `src/poetry/core/vcs/git.py`
- What was taken: how `ParsedUrl.parse` reads each input, as `[input, matched, resource, port, user, url]`, where `url` is what `ParsedUrl.url` writes. The five `PATTERNS` were read from the file's syntax tree without running it, compiled with Python 3's `re`, and matched as `ParsedUrl.parse` matches them. The inputs are every input of the `rust_url` list and git URL forms made by combining schemes, user information, hosts, ports, paths, queries and fragments, and scp-like `user@host:path` forms.
- Retrieved: 2026-12-14
- License (SPDX): MIT
- Copyright line: Copyright (c) 2020 Sébastien Eustace

## `rust_url`: rust-url's URL test data

- Source repository: <https://github.com/servo/rust-url>, which uv 0.13.14 locks at `url` 2.5.8
- Tag: v2.5.8
- Paths in repository: `url/tests/urltestdata.json` and `url/tests/expected_failures.txt`
- What was taken: each test whose input has no base or starts with a scheme and `//`, less the ones `expected_failures.txt` lists as cases rust-url reads otherwise, as `[input, href, host, username, password]`, or `[input, null, null, null, null]` for an input the test expects to fail.
- Retrieved: 2026-12-14
- License (SPDX): BSD-3-Clause, as `urltestdata.json` is copied from web-platform-tests (<https://github.com/web-platform-tests/wpt>, `url/resources/urltestdata.json` at befe66343e5f21dc464c8c772c6d20695936714f)
- Copyright line: Copyright © web-platform-tests contributors

## Licenses

The `poetry` cases are used under the MIT License of poetry-core, as its `LICENSE` at the tag states it:

> Copyright (c) 2020 Sébastien Eustace
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

The `rust_url` cases are used under the 3-Clause BSD License of web-platform-tests, as its `LICENSE.md` states it:

> Copyright © web-platform-tests contributors
>
> Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
>
> 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
> 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
> 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
