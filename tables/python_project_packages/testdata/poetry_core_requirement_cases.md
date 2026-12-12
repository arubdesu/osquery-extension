# Where poetry_core_requirement_cases.json was taken from

- Source repository: <https://github.com/python-poetry/poetry-core>
- Tag: 2.5.0
- Paths in repository: `tests/version/test_requirements.py`, `tests/packages/test_dependency.py` and `tests/packages/test_main.py`
- What was taken: the requirement strings those tests pass to `Requirement` and `Dependency.create_from_pep_508`, with f-strings filled in from their parameters, read from the files' syntax trees without running them, and the exception each test expects, or `ok` when it expects none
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
