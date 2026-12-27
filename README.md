# skills

Reusable agent skills.

- [`arxan-bytelevel-deobf`](arxan-bytelevel-deobf/SKILL.md) — byte-level deobfuscation of
  Arxan-protected x64 functions in IDA Pro (batch IDAPython): both-branch explorer, abstract
  interpreter, opaque-predicate/twin-jcc patching, tag-based dataflow scan. Data-driven by a
  JSON config; see `arxan-bytelevel-deobf/examples/d4_clienttrickle.config.json`.
- [`diagnostic-froid`](diagnostic-froid/SKILL.md) — dépannage frigorifique en français
  à partir de `Froid.pdf`. Le skill pose des questions ciblées et cite les pages du manuel.
  La base SQLite est incluse. Python 3.10+ avec FTS5 suffit pour le diagnostic.
  Le PDF local est facultatif et sert aux liens et aux schémas.
