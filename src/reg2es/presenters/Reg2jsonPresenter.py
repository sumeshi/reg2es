# coding: utf-8
from contextlib import closing, ExitStack
from itertools import chain
from pathlib import Path
import tempfile
from typing import Dict, Iterable, List, Optional, Sequence

from tqdm import tqdm

from .JsonOutput import (
    array_end,
    check_output_path,
    encode_record,
    output_suffix,
    publish_output,
)
from reg2es.models.ParallelEnv import env_chunks
from reg2es.models.Reg2es import (
    PartialExtractionError,
    Reg2es,
    discover_plugins,
    protected_transaction_paths,
    resolve_plugin_names,
    validate_chunk_size,
)


class Reg2jsonPresenter:
    def __init__(
        self,
        input_paths: Sequence[str | Path] | str | Path,
        output_path: str = "",
        is_quiet: bool = False,
        chunk_size: int = 500,
        plugin_names: Optional[List[str]] = None,
        additional_tags: Optional[List[str]] = None,
        split: bool = False,
        output_format: str = "json",
        protected_input_paths: Sequence[str | Path] = (),
        input_diagnostics: Sequence[dict] = (),
        workers: int = 1,
    ):
        validate_chunk_size(chunk_size)
        if workers > 1 and plugin_names != ["env"]:
            raise ValueError("Parallel export requires --plugin env alone.")
        self.workers = workers
        values = (
            [input_paths] if isinstance(input_paths, (str, Path)) else list(input_paths)
        )
        if not values:
            raise ValueError("At least one registry hive path is required.")
        suffix = output_suffix(output_format)
        self.output_format = output_format
        self.input_paths = [Path(path).resolve() for path in values]
        self._log_sources = set(self.input_paths)
        self._log_sources.update(Path(path).absolute() for path in values)
        self.protected_input_paths = set()
        for path in protected_input_paths:
            target = Path(path).resolve()
            self.protected_input_paths.add(target)
            if target in self._log_sources:
                self._log_sources.add(Path(path).absolute())
        self.input_diagnostics = list(input_diagnostics)
        self.output_path = (
            Path(output_path)
            if output_path
            else (
                Path.cwd() if split else Path.cwd() / f"{self.input_paths[0].name}{suffix}"
            )
        )
        self.is_quiet = is_quiet
        self.chunk_size = chunk_size
        self.plugin_names = plugin_names
        self.additional_tags = additional_tags
        self.split = split
        self.successful_records = 0
        self.failed_records = 0
        self.errors = []

    def reg2json(self) -> List[dict]:
        r = Reg2es(
            input_paths=self.input_paths,
            plugin_names=self.plugin_names,
            chunk_size=self.chunk_size,
            additional_tags=self.additional_tags,
        )
        try:
            generator = r.gen_records()
            buffer: List[dict] = list(
                chain.from_iterable(generator if self.is_quiet else tqdm(generator))
            )
            return buffer
        finally:
            self._capture_result(r)
            r.close()

    def export_json(self) -> List[Path]:
        candidates = (
            [
                self._plugin_path(name)
                for name, _ in resolve_plugin_names(
                    self.plugin_names, discover_plugins()
                )
            ]
            if self.split
            else [self.output_path]
        )
        self._check_output_paths(candidates)
        if self.split:
            self.output_path.mkdir(parents=True, exist_ok=True)
        staged: Dict[Path, Path] = {}
        try:
            if self.output_format != "json":
                self._export_jsonl(staged)
            else:
                self._export_json_array(staged)
            # Validate the entire set before publishing any file.
            self._check_output_paths(staged)
            if self.failed_records and self.successful_records == 0:
                raise PartialExtractionError(self.errors)
            for path, temporary in staged.items():
                publish_output(temporary, path)
            return list(staged)
        finally:
            for temporary in staged.values():
                temporary.unlink(missing_ok=True)

    def _group_by_plugin(self, chunk: Iterable[dict]) -> Dict[Path, List[dict]]:
        """Group only the current chunk, retaining per-plugin record order."""
        by_path: Dict[Path, List[dict]] = {}
        for record in chunk:
            name = record.get("reg2es", {}).get("plugin", {}).get("name")
            if isinstance(name, str) and name:
                path = self._plugin_path(name)
                by_path.setdefault(path, []).append(record)
        return by_path

    def _export_chunks(self, runner: Reg2es):
        if self.workers > 1 and len(self.input_paths) > 1:
            return env_chunks(runner, self.workers)
        return runner.gen_records()

    def _export_json_array(self, staged: Dict[Path, Path]) -> None:
        runner = Reg2es(
            input_paths=self.input_paths,
            plugin_names=self.plugin_names,
            chunk_size=self.chunk_size,
            additional_tags=self.additional_tags,
        )
        written = set()
        try:
            with closing(self._export_chunks(runner)) as chunks, ExitStack() as stack:
                progress = chunks if self.is_quiet else stack.enter_context(tqdm(chunks))
                if not self.split:
                    self._stage_path(self.output_path, staged)
                for chunk in progress:
                    if self.split:
                        by_path = self._group_by_plugin(chunk)
                    else:
                        by_path = {self.output_path: chunk}
                    for path, records in by_path.items():
                        temporary = staged.get(path)
                        if temporary is None:
                            temporary = self._stage_path(path, staged)
                        # One handle at a time; text mode preserves the existing
                        # platform newline translation, including Windows CRLF.
                        with temporary.open("a", encoding="utf-8") as output:
                            for record in records:
                                payload = encode_record(
                                    record, "json", path not in written
                                )
                                output.write(payload.decode("utf-8"))
                                written.add(path)
                for path, temporary in staged.items():
                    with temporary.open("a", encoding="utf-8") as output:
                        output.write(array_end(path in written).decode("utf-8"))
        finally:
            self._capture_result(runner)
            runner.close()

    def _export_jsonl(self, staged: Dict[Path, Path]) -> None:
        runner = Reg2es(
            input_paths=self.input_paths,
            plugin_names=self.plugin_names,
            chunk_size=self.chunk_size,
            additional_tags=self.additional_tags,
        )
        try:
            with closing(self._export_chunks(runner)) as chunks, ExitStack() as stack:
                progress = chunks if self.is_quiet else stack.enter_context(tqdm(chunks))
                if not self.split:
                    temporary = self._stage_path(self.output_path, staged)
                    output = stack.enter_context(temporary.open("wb"))
                    for chunk in progress:
                        for record in chunk:
                            output.write(encode_record(record, self.output_format))
                    return
                for chunk in progress:
                    for path, records in self._group_by_plugin(chunk).items():
                        temporary = self._stage_path(path, staged)
                        # Only one file handle is open, even for many plugins.
                        with temporary.open("ab") as output:
                            for record in records:
                                output.write(encode_record(record, self.output_format))
        finally:
            self._capture_result(runner)
            runner.close()

    def _capture_result(self, runner: Reg2es) -> None:
        self.successful_records = getattr(runner, "successful_records", 0)
        self.errors = [*self.input_diagnostics, *getattr(runner, "errors", [])]
        self.failed_records = len(self.errors)

    def _plugin_path(self, name: str) -> Path:
        if not name.isidentifier():
            raise ValueError("Invalid plugin output name")
        suffix = output_suffix(self.output_format)
        return self.output_path / f"{name}{suffix}"

    def _stage_path(self, path: Path, staged: Dict[Path, Path]) -> Path:
        self._check_output_path(path)
        if path not in staged:
            with tempfile.NamedTemporaryFile(
                dir=path.parent,
                prefix=f".{path.name}.", suffix=".tmp", delete=False
            ) as temporary:
                staged[path] = Path(temporary.name)
        return staged[path]

    def _check_output_paths(self, paths: Iterable[Path]) -> None:
        # Logs may appear during extraction. Refresh once per validation pass,
        # retaining the earlier snapshot for removed or redirected log links.
        self.protected_input_paths.update(
            protected_transaction_paths(self._log_sources)
        )
        for path in paths:
            self._check_output_path(path)

    def _check_output_path(self, path: Path) -> None:
        check_output_path(
            path,
            chain(self.input_paths, self.protected_input_paths),
            protect_directories=True,
        )
