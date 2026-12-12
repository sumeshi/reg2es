# coding: utf-8
from typing import List, Optional
import sys

from reg2es.views.BaseView import BaseView
from reg2es.presenters.Reg2esPresenter import Reg2esPresenter
from reg2es.models.Reg2es import collect_registry_hives


class Reg2esView(BaseView):
    def __init__(self):
        super().__init__()
        self.define_options()
        self.args = self.parser.parse_args()

    def define_options(self):
        self._define_elasticsearch_options("reg2es")
        self.parser.add_argument(
            "reg_files",
            nargs="*",
            type=str,
            help="Input Windows NT Registry hives or directories containing them.",
        )

    def run(self):
        if self.list_plugins():
            return
        if not self.args.reg_files:
            self.parser.error("At least one registry hive or directory is required.")

        input_files, input_errors, notices, _protected_inputs = collect_registry_hives(
            self.args.reg_files
        )
        self.report_input_issues(input_errors, notices)

        if not input_files:
            self.parser.exit(1, "No readable registry hives found.\n")

        self.log(
            f"Processing {len(input_files)} hive(s) as a single dataset.",
            self.args.quiet,
        )

        plugins: Optional[List[str]] = getattr(self.args, "plugins", None)

        presenter = Reg2esPresenter(
            input_paths=input_files,
            **self._elasticsearch_options(),
            is_quiet=self.args.quiet,
            chunk_size=self.args.size,
            plugin_names=plugins,
            additional_tags=self.parse_tags(),
            logger=self.log,
        )
        total_success, _ = presenter.bulk_import()
        self.report_extraction_errors(presenter.errors)
        if input_errors or presenter.failed_records:
            self.parser.exit(
                1,
                f"Partial extraction: {total_success} records indexed; "
                f"{len(input_errors)} input failures; "
                f"{presenter.failed_records} extraction failures.\n",
            )

        self.log("Import completed successfully.", self.args.quiet)


def entry_point():
    try:
        BaseView.run_entry_point(Reg2esView)
    except Exception as exc:
        print(f"reg2es: {exc}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    entry_point()
