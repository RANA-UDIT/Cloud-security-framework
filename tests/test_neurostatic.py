import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cli import main
from cloudsec.scoring import Finding
from synthesis_agent.agent import (
    SynthesisResult,
    _DEFAULT_OLLAMA_MODEL,
    _ollama_completion,
    _validate_ollama_url,
    _validate_terraform_candidate,
    synthesize_static_targets,
)


class NeurostaticAgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.source = self.root / "infra" / "main.tf"
        self.source.parent.mkdir()
        self.source.write_text(
            'resource "azurerm_storage_account" "sample" {}\n',
            encoding="utf-8",
        )
        self.output = self.root / "fixed"
        self.finding = Finding(
            severity="high",
            resource=f"{self.source}:1-1",
            issue="CKV_AZURE_2 — Public blob access",
            recommendation="Disable public blob access.",
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_synthesizes_to_separate_file_and_rechecks_with_checkov(self) -> None:
        original_text = self.source.read_text(encoding="utf-8")
        with patch(
            "synthesis_agent.agent._run_checkov",
            side_effect=[[self.finding], [], []],
        ) as checkov:
            with patch(
                "synthesis_agent.agent._ollama_completion",
                return_value=(
                    'resource "azurerm_storage_account" "sample" '
                    '{ allow_blob_public_access = false }\n',
                    "Disabled public blob access.",
                ),
            ) as ollama:
                results = synthesize_static_targets(
                    [str(self.source)],
                    str(self.output),
                )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].output_path, self.output / "main.tf")
        self.assertTrue(results[0].checkov_validation_passed)
        self.assertEqual(results[0].original_findings, [self.finding])
        self.assertEqual(checkov.call_count, 3)
        ollama.assert_called_once()
        self.assertEqual(self.source.read_text(encoding="utf-8"), original_text)
        self.assertIn("allow_blob_public_access = false", results[0].output_path.read_text())

    def test_copies_clean_input_without_invoking_model(self) -> None:
        with patch(
            "synthesis_agent.agent._run_checkov",
            side_effect=[[], []],
        ):
            with patch("synthesis_agent.agent._ollama_completion") as ollama:
                results = synthesize_static_targets([str(self.source)], str(self.output))

        self.assertEqual(results[0].output_path.read_text(), self.source.read_text())
        self.assertTrue(results[0].checkov_validation_passed)
        ollama.assert_not_called()

    def test_checkov_findings_are_rechecked_across_repair_rounds(self) -> None:
        second_finding = Finding(
            severity="medium",
            resource=f"{self.source}:1-1",
            issue="CKV_AZURE_3 — Enforce HTTPS",
            recommendation="Enable HTTPS-only traffic.",
        )
        with patch(
            "synthesis_agent.agent._run_checkov",
            side_effect=[
                [self.finding, second_finding],
                [second_finding],
                [],
                [],
            ],
        ) as checkov:
            with patch(
                "synthesis_agent.agent._ollama_completion",
                side_effect=[
                    (self.source.read_text(encoding="utf-8") + "# first proposal\n", "Round 1"),
                    (self.source.read_text(encoding="utf-8") + "# second proposal\n", "Round 2"),
                ],
            ) as ollama:
                results = synthesize_static_targets(
                    [str(self.source)],
                    str(self.output),
                    max_repair_rounds=3,
                )

        self.assertEqual(ollama.call_count, 2)
        self.assertEqual(checkov.call_count, 4)
        self.assertTrue(results[0].checkov_validation_passed)

    def test_existing_output_is_not_overwritten_without_flag(self) -> None:
        self.output.mkdir()
        (self.output / "main.tf").write_text("keep this\n", encoding="utf-8")
        with patch("synthesis_agent.agent._run_checkov") as checkov:
            with self.assertRaisesRegex(FileExistsError, "already exists"):
                synthesize_static_targets([str(self.source)], str(self.output))

        checkov.assert_not_called()
        self.assertEqual((self.output / "main.tf").read_text(), "keep this\n")

    def test_ollama_endpoint_must_be_loopback(self) -> None:
        with self.assertRaisesRegex(ValueError, "localhost"):
            _validate_ollama_url("https://example.com")

        self.assertEqual(
            _validate_ollama_url("http://127.0.0.1:11434/"),
            "http://127.0.0.1:11434",
        )

    def test_ollama_model_is_configured_in_agent(self) -> None:
        source_text = self.source.read_text(encoding="utf-8")
        ollama_response = io.BytesIO(
            json.dumps(
                {
                    "message": {
                        "content": json.dumps({"fixed_content": source_text})
                    }
                }
            ).encode("utf-8")
        )
        with patch(
            "synthesis_agent.agent.urlopen",
            return_value=ollama_response,
        ) as urlopen:
            _ollama_completion(
                self.source,
                source_text,
                [self.finding],
                "http://127.0.0.1:11434",
                1,
                64,
            )

        request = urlopen.call_args.args[0]
        request_body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(request_body["model"], _DEFAULT_OLLAMA_MODEL)

    def test_cli_does_not_expose_an_ollama_model_argument(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), self.assertRaises(SystemExit) as exit_info:
            main(["--help"])

        self.assertEqual(exit_info.exception.code, 0)
        self.assertNotIn("--llm-model", stdout.getvalue())

    def test_terraform_candidate_must_preserve_resource_address_and_syntax(self) -> None:
        source_text = (
            'resource "azurerm_storage_account" "sample" {\n'
            '  name = "stable-name"\n'
            '  account_replication_type = "LRS"\n'
            "}\n"
        )
        renamed = (
            'resource "azurerm_storage_account" "renamed" {\n'
            '  name = "stable-name"\n'
            '  account_replication_type = "LRS"\n'
            "}\n"
        )
        invalid_syntax = source_text.replace("\n}\n", "\n},\n")

        with self.assertRaisesRegex(RuntimeError, "resource addresses"):
            _validate_terraform_candidate(self.source, source_text, renamed)
        with self.assertRaisesRegex(RuntimeError, "syntax validation"):
            _validate_terraform_candidate(self.source, source_text, invalid_syntax)

    def test_invalid_model_candidate_is_not_written(self) -> None:
        self.source.write_text(
            'resource "azurerm_storage_account" "sample" {\n'
            '  name = "stable-name"\n'
            "}\n",
            encoding="utf-8",
        )
        renamed = (
            'resource "azurerm_storage_account" "changed" {\n'
            '  name = "stable-name"\n'
            "}\n"
        )
        with patch(
            "synthesis_agent.agent._run_checkov",
            return_value=[self.finding],
        ):
            with patch(
                "synthesis_agent.agent._ollama_completion",
                return_value=(renamed, "Renamed the resource."),
            ):
                with self.assertRaisesRegex(RuntimeError, "proposal was not written"):
                    synthesize_static_targets(
                        [str(self.source)],
                        str(self.output),
                    )

        self.assertFalse((self.output / "main.tf").exists())

    def test_cli_neurostatic_mode_invokes_synthesis(self) -> None:
        result = SynthesisResult(
            source_path=self.source,
            output_path=self.output / "main.tf",
            original_findings=[],
            validation_findings=[],
            summary="Checkov reported no failed checks.",
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("cli.synthesize_static_targets", return_value=[result]) as synthesis:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_code = main(
                    [
                        "--mode",
                        "static",
                        "--file",
                        str(self.source),
                        "--neurostatic",
                        "--synthesis-output",
                        str(self.output),
                    ]
                )

        self.assertEqual(exit_code, 0)
        synthesis.assert_called_once()
        self.assertIn(str(self.output / "main.tf"), stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
