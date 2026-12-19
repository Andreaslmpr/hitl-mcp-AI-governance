"""Replay: re-run recorded conversations through the engine (empty for now).

Planned: read events exported as JSONL, feed them to an :class:`~hitl_engine.Engine`
in recorded order and compare the verdicts with the ones recorded live. The
engine reads no files: the caller opens the file and passes lines or a stream.
"""

__all__: list[str] = []
