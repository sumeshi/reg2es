# coding: utf-8
from pathlib import Path
from typing import List, Optional
import sys

from reg2es.views.BaseView import BaseView
from reg2es.presenters.Reg2jsonPresenter import Reg2jsonPresenter
from reg2es.models.MultiprocessingUtils import cli_workers
from reg2es.models.ParallelEnv import SerialExportRequired
from reg2es.models.Reg2es import PartialExtractionError, collect_registry_hives


def _many_small_system_hives(paths: List[Path]) -> bool:
    if len(paths) < 500:
        return False
    try:
        return all(
            path.name.upper() == "SYSTEM" and path.stat().st_size <= 1024 * 1024
            for path in paths
        )
    except OSError:
        # Leave reporting of input errors to the normal dataset reader.
        return False


class Reg2jsonView(BaseView):
    def __init__(self):
        super().__init__()
        self.define_options()
        self.args = self._parse_worker_args()

    def define_options(self):
        self.parser.description = (
            "Parallel export is available only for --plugin env alone. "
            "Use --no-multiprocess to disable automatic workers."
        )
        self._define_worker_option(
            "Maximum processes for SYSTEM hives with --plugin env alone. "
            "Use 1 for serial export."
        )
        self._define_json_options(
            "Output file path. With --split, this is the output directory. "
            "Defaults to <first_input>.json, or the current directory with --split."
        )
        self.parser.add_argument(
            "reg_files",
            nargs="*",
            type=str,
            help="Input Windows NT Registry hives or directories containing them.",
        )
        self.parser.add_argument(
            "--split",
            action="store_true",
            help="Write one JSON or JSONL file per plugin that produced results.",
        )

    def run(self):
        if self.list_plugins():
            return
        if not self.args.reg_files:
            self.parser.error("At least one registry hive or directory is required.")
        plugins: Optional[List[str]] = self.args.plugins
        if plugins != ["env"] and self.args.workers != 1 and (
            self.args.multiprocess or self.args.workers is not None
        ):
            self.parser.error("Parallel export requires --plugin env alone.")

        input_files, input_errors, notices, protected_inputs = collect_registry_hives(
            self.args.reg_files
        )
        self.report_input_issues([], notices)

        if not input_files:
            self.report_input_issues(input_errors)
            self.parser.exit(1, "No readable registry hives found.\n")

        self.log(f"Converting {len(input_files)} hive(s)...", self.args.quiet)

        auto = (
            self.args.workers is None
            and not self.args.multiprocess
            and plugins == ["env"]
            and _many_small_system_hives(input_files)
        )
        workers = cli_workers(self.args.workers, self.args.multiprocess, auto=auto)

        if self.args.split:
            output_file = self.args.output_file or Path.cwd()
        else:
            output_file = self.args.output_file or self.__default_output_path(
                self.args.reg_files,
                input_files,
                self.args.format,
            )

        presenter = Reg2jsonPresenter(
            input_paths=[str(p) for p in input_files],
            output_path=str(output_file),
            is_quiet=self.args.quiet,
            chunk_size=self.args.size,
            plugin_names=plugins,
            additional_tags=self.parse_tags(),
            split=self.args.split,
            output_format=self.args.format,
            protected_input_paths=protected_inputs,
            input_diagnostics=input_errors,
            workers=workers,
        )
        try:
            presenter.export_json()
        except SerialExportRequired as reason:
            # No files have been published. Re-run the complete ordered dataset.
            print(f"Warning: {reason}. Exporting serially.", file=sys.stderr)
            presenter.workers = 1
            presenter.export_json()
        self.report_extraction_errors(presenter.errors)
        if input_errors or presenter.failed_records:
            extraction_failures = max(
                0, presenter.failed_records - len(input_errors)
            )
            self.parser.exit(
                1,
                f"Partial extraction: {presenter.successful_records} "
                "records written; "
                f"{len(input_errors)} input failures; "
                f"{extraction_failures} extraction failures.\n",
            )

        self.log("Conversion completed successfully.", self.args.quiet)

    def __default_output_path(
        self, reg_files: List[str], input_files: List[Path], output_format: str = "json"
    ) -> Path:
        """Pick a safe default JSON path that never lands inside an input dir.

        Writing the export inside a scanned directory pollutes the inputs and
        gets re-ingested on the next run, so a single directory argument is
        named after that directory and written to the current directory.
        """
        suffix = ".json" if output_format == "json" else ".jsonl"
        if len(reg_files) == 1 and Path(reg_files[0]).is_dir():
            directory = Path(reg_files[0]).resolve()
            candidate = Path.cwd() / f"{directory.name}{suffix}"
            if candidate.resolve().parent == directory:
                return directory.parent / f"{directory.name}{suffix}"
            return candidate
        return Path.cwd() / f"{input_files[0].name}{suffix}"


def entry_point():
    try:
        BaseView.run_entry_point(Reg2jsonView)
    except Exception as exc:
        if isinstance(exc, PartialExtractionError):
            for diagnostic in exc.diagnostics:
                print(
                    f"Error: {diagnostic['source_file']}: {diagnostic['error']}",
                    file=sys.stderr,
                )
        print(f"reg2json: {exc}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    entry_point()
