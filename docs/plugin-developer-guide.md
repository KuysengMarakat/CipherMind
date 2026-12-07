# Plugin developer guide

This guide shows how to add a new encoding or cipher to CipherMind. You write
one small class, add it to one list, and write a test. The search engine, the
scoring and the status labels do not change.

The example below adds **ROT47**, a Caesar-style cipher that rotates every
visible ASCII character (codes 33 to 126) by 47 places. Applying it twice gives
the original text back.

## 1. What a plugin is

A plugin is a class that inherits from `Plugin` in
[plugins/base.py](../plugins/base.py). The search engine only uses these parts:

| Part | Type | What it is for |
|------|------|----------------|
| `name` | text | Shown in the result, for example `Hexadecimal -> Base64 -> ROT47`. |
| `cost` | whole number | How expensive the plugin is to run. Cheap plugins are tried first. Use `1` for a simple decoder. |
| `input_mode` | text | Which kind of input the plugin accepts (see section 3). The default is `"text"`. |
| `detect(state)` | returns 0.0 to 1.0 | "Is this input worth trying?" The plugin is skipped when the answer is below 0.5. |
| `apply(state)` | returns `bytes` | Does the decoding and returns the result. |
| `explain(params=None)` | returns text | One sentence that says what was done. |

`state` is always a `str`: the text the search is looking at right now. It can
be the original input or the output of an earlier step.

Two rules keep the search safe:

- `detect` must be fast and must never raise an error. Return `0.0` when the
  input does not fit.
- `apply` may raise an error (`ValueError`, `TypeError`) when the input cannot
  be decoded. The search catches it and moves on to the next plugin.

`detect` does not have to be sure. The value `0.5` means "worth a try"; the
scoring step decides afterwards whether the output is any good. Return a higher
value only when the input has a clear sign, as
[plugins/reverse_plugin.py](../plugins/reverse_plugin.py) does for text that
starts with `=`.

## 2. Write the plugin

Create `plugins/rot47_plugin.py`:

```python
from plugins.base import Plugin


def rot47(text):
    """Rotate every visible ASCII character by 47 places."""
    out = ""
    for ch in text:
        code = ord(ch)
        if 33 <= code <= 126:
            out += chr(33 + (code - 33 + 47) % 94)
        else:
            out += ch
    return out


class Rot47Plugin(Plugin):

    name = "ROT47"

    cost = 1

    # Worth trying when most of the text is visible ASCII.
    def detect(self, state):
        if not isinstance(state, str) or not state.strip():
            return 0.0
        visible = [ch for ch in state if 33 <= ord(ch) <= 126]
        if len(visible) < len(state.strip()) * 0.8:
            return 0.0
        return 0.5

    def apply(self, state):
        if not isinstance(state, str):
            raise TypeError("Input must be text")
        return rot47(state).encode("utf-8")

    def explain(self, params=None):
        return "Rotated every visible ASCII character by 47 places (ROT47)."
```

Larger ciphers keep their maths in a separate file under `classical/` and the
plugin only calls it. See [classical/atbash.py](../classical/atbash.py) and
[plugins/atbash_plugin.py](../plugins/atbash_plugin.py) for that pattern.

## 3. Choose the input mode

Before any plugin runs, the candidate generator
([candidates/candidate_generation.py](../candidates/candidate_generation.py))
decides what the input looks like. That decision selects which plugins are
allowed to run:

- If the input looks like one specific encoding (Base64, hex, binary, Morse and
  so on), only the plugin with the matching `input_mode` runs.
- Otherwise the input is treated as ordinary text, and every plugin with
  `input_mode = "text"` may run.

A cipher that works on ordinary text, like ROT47, keeps the default
`input_mode = "text"` and needs nothing more.

A new *encoding* with its own recognisable shape needs two extra steps: give
the plugin its own `input_mode` name, and teach the generator to recognise that
shape (add the name to `ENCODED_MODES` and a check in `detect_input_mode`).
[plugins/extra_encoding_plugins.py](../plugins/extra_encoding_plugins.py) shows
how the existing encodings do it.

## 4. Register the plugin

Open [plugins/registry.py](../plugins/registry.py), import the class, and add
it to the list inside `create_default_plugins()`:

```python
from plugins.rot47_plugin import Rot47Plugin
...
        # Classical ciphers
        AtbashPlugin(),
        ReversePlugin(),
        Rot47Plugin(),
```

**Put it in the list, not after the Caesar and Affine lines at the bottom.**
Plugins with the same cost are tried in the order of this list. The Caesar and
Affine entries add 336 plugins (25 shifts and 311 keys), and the search stops
after a fixed number of tries (100 by default). A plugin placed after them
would never get its turn.

## 5. Try it

```bash
python3 main.py --once
```

Paste `r%uL>J07:CDE0A=F8:?N`. The result should be:

```
#1  ROT47
Result  : CTF{my_first_plugin}
STATUS  : VERIFIED
```

Layers work without extra code. The Base64 form of the same text,
`ciV1TD5KMDc6Q0RFMEE9Rjg6P04=`, is solved as `Base64 -> ROT47`.

## 6. Write a test

Every plugin needs a test in `tests/`. Test the plugin alone, then test it
inside the search. Create `tests/test_rot47_plugin.py`:

```python
import unittest

from core.search import run_search
from plugins.rot47_plugin import Rot47Plugin, rot47


class Rot47PluginTests(unittest.TestCase):
    def test_apply(self):
        self.assertEqual(Rot47Plugin().apply("w6==@"), b"Hello")

    def test_twice_gives_the_original(self):
        self.assertEqual(rot47(rot47("CTF{my_first_plugin}")), "CTF{my_first_plugin}")

    def test_detect_rejects_empty_input(self):
        self.assertEqual(Rot47Plugin().detect("   "), 0.0)

    def test_search_finds_the_flag(self):
        report = run_search(rot47("CTF{my_first_plugin}"), flag_pattern=r"CTF\{[^}]+\}")
        best = report["results"][0]
        self.assertEqual(best.text, "CTF{my_first_plugin}")
        self.assertEqual(best.status, "VERIFIED")


if __name__ == "__main__":
    unittest.main()
```

Then run all the tests, because a new plugin can change the results of other
inputs:

```bash
python3 -m unittest discover -s tests
python3 benchmark/run_benchmark.py
```

The benchmark solve rate must not go down.

## 7. Optional: nicer output

These two steps are not needed for the search to work.

- **Web page wording.** Add the plugin name to `SIMPLE_STEPS` in
  [backend/simple_api.py](../backend/simple_api.py) with a short title and a
  plain sentence. Without it the page shows the plugin name and "Applied this
  step."
- **Solve script.** `--save-script` needs a line of Python for every step. Add
  one in `step_code()` in
  [reporting/solve_script.py](../reporting/solve_script.py). Without it,
  saving a script for a result that uses the new plugin stops with "No
  solve-script template for step".

## 8. Plugins that find a key

Caesar and Affine have no key search of their own: the registry creates one
plugin per key (`create_caesar_plugins()`), and each one stores its key as an
attribute (`shift`, or `a` and `b`). The search copies those attributes into
the result, so the report can show the key.

Attack plugins such as Vigenère find the key inside `apply()` and store what
they found in `self.best_candidate` as a dictionary with a `"key"` (text) or
`"key_hex"` entry. Follow the same convention and the key appears in the
result without any change to the search. Give an attack plugin a higher `cost`
than a simple decoder, so that cheap decoders run first.

## Checklist

- [ ] Class inherits from `Plugin` and sets `name` and `cost`.
- [ ] `detect` returns 0.0 to 1.0, is fast, and never raises an error.
- [ ] `apply` returns `bytes`.
- [ ] Plugin is in the list in `create_default_plugins()`, before the Caesar
      and Affine lines.
- [ ] A test covers the plugin alone and inside `run_search`.
- [ ] All unit tests pass and the benchmark solve rate did not drop.
