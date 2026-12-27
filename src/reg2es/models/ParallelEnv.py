"""Ordered SYSTEM hive extraction for reg2json's stateless env plugin."""

from contextlib import closing
from functools import partial
from pathlib import Path

from .MultiprocessingUtils import SafeMultiprocessingMixin
from .Reg2es import Reg2es


# Amortize plugin discovery and IPC for small inputs. The parser holds full
# hives in memory, so submit large files alone and bound each result as well.
_MAX_HIVES = 16
_BATCH_BYTES = 8 * 1024 * 1024
_MAX_RECORDS = 1024


class SerialExportRequired(Exception):
    """Discard unpublished output and let the normal dataset runner handle it."""


def _batches(paths: list[Path], workers: int):
    limit = min(_MAX_HIVES, max(1, len(paths) // workers))
    batch = []
    total = 0
    for path in paths:
        try:
            size = path.stat().st_size
        except OSError:
            # Keep normal read diagnostics when a file disappears after scanning.
            size = _BATCH_BYTES
        if batch and (len(batch) == limit or total + size > _BATCH_BYTES):
            yield batch
            batch = []
            total = 0
        batch.append(path)
        total += size
    if batch:
        yield batch


def _read_env_batch(paths: list[Path], *, tags):
    # Use the regular parser, including transaction-log recovery and cleanup.
    with Reg2es(
        paths, plugin_names=["env"], additional_tags=tags, chunk_size=_MAX_RECORDS + 1
    ) as runner:
        with closing(runner.gen_records()) as chunks:
            documents = next(chunks, [])
        if len(documents) > _MAX_RECORDS:
            raise SerialExportRequired("too many environment records in one batch")
        # A filename alone cannot establish type. The serial plugin processes
        # SYSTEM, SOFTWARE and NTUSER.DAT in that order, ahead of path order.
        if any(doc["reg2es"]["source"]["hive"] != "SYSTEM" for doc in documents) or any(
            error.get("hive", "SYSTEM") != "SYSTEM" for error in runner.errors
        ):
            raise SerialExportRequired("env results include non-SYSTEM hives")
        return documents, runner.errors


def env_chunks(runner: Reg2es, workers: int):
    """Keep path order and combine worker results into the usual output chunks."""
    paths = sorted(runner.input_paths, key=str)
    read = partial(_read_env_batch, tags=runner.additional_tags)
    chunk = []
    plugin_errors = []
    with SafeMultiprocessingMixin().process_results(
        read, _batches(paths, workers), max_workers=min(workers, len(paths))
    ) as results:
        for documents, errors in results:
            # Serial dataset construction reports hive errors before plugin errors.
            for error in errors:
                if "plugin" in error:
                    plugin_errors.append(error)
                else:
                    runner.errors.append(error)
            for document in documents:
                runner.successful_records += 1
                chunk.append(document)
                if len(chunk) == runner.chunk_size:
                    yield chunk
                    chunk = []
    runner.errors.extend(plugin_errors)
    if chunk:
        yield chunk
