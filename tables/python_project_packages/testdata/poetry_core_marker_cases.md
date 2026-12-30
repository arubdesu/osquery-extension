# Where poetry_core_marker_cases.json was taken from

- Source repository: <https://github.com/python-poetry/poetry-core>
- Tag: 2.5.0
- Paths in repository: `tests/version/test_markers.py`, `tests/constraints/version/test_parse_constraint.py` and `tests/constraints/generic/test_main.py`
- What was taken: the marker and constraint strings those tests pass to `parse_marker`, `parse_constraint`, `parse_marker_version_constraint` and the generic parsers, read from the files' syntax trees without running them, and whether each test expects the string read or refused
- Retrieved: 2026-12-12
- License (SPDX): MIT
- Copyright line: Copyright (c) 2020 Sébastien Eustace

## License

The cases are used under the MIT License of poetry-core, as its `LICENSE` at the tag states it:

> Copyright (c) 2020 Sébastien Eustace
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
