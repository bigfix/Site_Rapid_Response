"""Check the NemesIIS Analysis. Set BIGFIX_QNA to also evaluate the version filter in qna."""

import os
from pathlib import Path
import re
import subprocess
import unittest
from xml.etree import ElementTree

CONTENT = (
    Path(__file__).resolve().parents[1]
    / "Fixlets/Windows/22 NemesIIS_CVE-2026-142748_System.Web.dll_Usage_-_Windows.bes"
)

# (version, expected vulnerable) at the fixed-build boundaries per .NET Framework line.
BOUNDARIES = [
    ("2.0.50727.9191", True),
    ("2.0.50727.9192", False),
    ("4.7.4151.0", True),
    ("4.7.4152.0", False),
    ("4.8.4812.0", True),
    ("4.8.4813.0", False),
    ("4.8.9365.0", True),
    ("4.8.9366.0", False),
    ("4.8.10010.0", True),
    ("4.8.10011.0", False),
    ("4.8.5000.0", False),  # between the 4.8 and 4.8.1 families
    ("10.0.1226.42308", False),  # third-party copy of System.Web.dll
]


class NemesiisAnalysisTest(unittest.TestCase):
    def test_content_contract(self):
        raw = CONTENT.read_bytes()
        raw.decode("utf-8")
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        self.assertEqual(raw.count(b"\r\n"), raw.count(b"\r"))
        self.assertEqual(raw.count(b"\r\n"), raw.count(b"\n"))
        analysis = ElementTree.fromstring(raw).find("Analysis")
        self.assertIsNotNone(analysis)
        properties = analysis.findall("Property")
        self.assertEqual(len(properties), 2)
        self.assertEqual(
            properties[0].attrib,
            {
                "Name": "All usage of system.web.dll or system.web.ni.dll",
                "ID": "1",
                "EvaluationPeriod": "PT1H",
            },
        )
        self.assertEqual(
            properties[1].attrib,
            {
                "Name": "Likely-vulnerable usage of system.web.dll or system.web.ni.dll",
                "ID": "2",
                "EvaluationPeriod": "PT1H",
            },
        )
        for prop in properties:
            self.assertIn(
                'select objects "* from CIM_ProcessExecutable" of wmi', prop.text
            )
        self.assertEqual(analysis.findtext("CVENames"), "CVE-2026-142748")
        self.assertIsNone(analysis.find("ActionScript"))

    @unittest.skipUnless(os.environ.get("BIGFIX_QNA"), "BIGFIX_QNA is not configured")
    def test_version_filter_boundaries(self):
        text = ElementTree.parse(CONTENT).findall("Analysis/Property")[1].text
        match = re.search(
            r"versions whose \((.*?)\)\s+of it, pathname of it", text, re.S
        )
        self.assertIsNotNone(match)
        condition = " ".join(match.group(1).split())
        versions = "; ".join(f'version "{v}"' for v, _ in BOUNDARIES)
        query = f'(it as string & "=" & ({condition}) as string) of ({versions})'
        answers = self.evaluate(query)
        expected = [
            f"{v}={'True' if vulnerable else 'False'}" for v, vulnerable in BOUNDARIES
        ]
        self.assertEqual(answers, expected)

    @staticmethod
    def evaluate(query):
        result = subprocess.run(
            [os.environ["BIGFIX_QNA"]],
            input=query + "\n",
            text=True,
            capture_output=True,
            check=True,
            timeout=60,
        )
        answers = [
            line.split("A: ", 1)[1].strip()
            for line in result.stdout.splitlines()
            if "A: " in line
        ]
        if not answers:
            raise AssertionError(result.stdout + result.stderr)
        return answers


if __name__ == "__main__":
    unittest.main()
