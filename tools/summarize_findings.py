#!/usr/bin/env python3

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional


CATEGORY_NORMALIZATION = {
	"COMPUTE ENGINE":       "COMPUTE",
	"LOGGING & MONITORING": "LOGGING",
	"SECRET MANAGER":       "SECRET",
	"CLOUD RUN":            "RUN",
	"CLOUD FUNCTIONS":      "FUNCTIONS",
	"ARTIFACT REGISTRY":    "ARTIFACT",
	"CLOUD STORAGE":        "STORAGE",
	"DATAFLOW & DATAPROC":  "DATAFLOW",
	"CLOUD SQL":            "SQL",
}


# Normalize category from allFindings row
def getCategoryFromRow(row: Dict[str, str]) -> str:
	rawCategory = (row.get("category", "") or "").strip().upper()
	if not rawCategory:
		rawCategory = (row.get("source_scanner", "") or "").strip().upper()
	if not rawCategory:
		return "UNKNOWN"
	return CATEGORY_NORMALIZATION.get(rawCategory, rawCategory)


# Load all rows from CSV as dictionaries
def loadCsvRows(csvFile: Path) -> List[Dict[str, str]]:
	with open(csvFile, "r", encoding="utf-8") as handle:
		reader = csv.DictReader(handle)
		return list(reader)


# Parse CSV files and aggregate summary
def buildSummary(findingsDir: str) -> Optional[Dict]:
	findingsPath = Path(findingsDir)
	allFindingsFile = findingsPath / "allFindings.csv"
	if not allFindingsFile.exists():
		print(f"Missing allFindings.csv in {findingsDir}/")
		return None

	csvFiles = [allFindingsFile]
	print(f"Processing {len(csvFiles)} CSV files...\n")

	severityCounts: Counter = Counter()
	categorySummary = defaultdict(lambda: {"count": 0, "severities": Counter()})
	testSummary = defaultdict(
		lambda: {"count": 0, "name": "", "severity": "", "category": ""}
	)
	totalFindings = 0

	for csvFile in csvFiles:
		try:
			rows = loadCsvRows(csvFile)
		except Exception as error:
			print(f"Error reading {csvFile}: {error}")
			continue

		for row in rows:
			category = getCategoryFromRow(row)
			severity = row.get("severity", "UNKNOWN") or "UNKNOWN"
			testId   = row.get("test_id", "")
			testName = row.get("test_name", "")

			totalFindings += 1
			severityCounts[severity] += 1
			categorySummary[category]["count"] += 1
			categorySummary[category]["severities"][severity] += 1

			if testId:
			    testSummary[testId]["count"] += 1
			    testSummary[testId]["name"] = testName
			    testSummary[testId]["severity"] = severity
			    testSummary[testId]["category"] = category

	return {
		"total":      totalFindings,
		"bySeverity": dict(severityCounts),
		"byCategory": {
			category: {
				"count":      data["count"],
				"severities": dict(data["severities"]),
			}
			for category, data in categorySummary.items()
		},
		"byTest": dict(testSummary),
	}


# Print summary in human-friendly format
def printSummary(summary: Dict) -> None:
	print("=" * 70)
	print("GCP SECURITY FINDINGS SUMMARY")
	print("=" * 70)

	total = summary["total"]
	bySeverity = summary["bySeverity"]
	byCategory = summary["byCategory"]
	byTest = summary["byTest"]

	print(f"\nTotal Findings: {total}")

	print("\n" + "-" * 40)
	print("BY SEVERITY:")
	print("-" * 40)
	severityOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
	for severity in severityOrder:
		if severity in bySeverity:
			count = bySeverity[severity]
			percent = (count / total) * 100 if total else 0
			bar = "█" * int(percent / 5)
			print(f"  {severity:10} {count:4}  ({percent:5.1f}%) {bar}")

	print("\n" + "-" * 40)
	print("BY CATEGORY:")
	print("-" * 40)
	sortedCategories = sorted(
		byCategory.items(),
		key=lambda item: item[1]["count"],
		reverse=True,
	)
	for category, data in sortedCategories:
		severityBreakdown = ", ".join(
			f"{severity}:{count}"
			for severity, count in sorted(data["severities"].items())
		)
		print(f"  {category:25} {data['count']:4}  [{severityBreakdown}]")

	print("\n" + "-" * 40)
	print("TOP 10 ISSUES BY COUNT:")
	print("-" * 40)
	topTests = sorted(
		byTest.items(),
		key=lambda item: item[1]["count"],
		reverse=True,
	)[:10]
	for testId, data in topTests:
		print(
			f"  [{testId}] {data['name'][:35]:35} "
			f"{data['count']:4} ({data['severity']})"
		)

	print("\n" + "=" * 70)


# Build summary, print report, return structured result
def summarizeFindings(findingsDir: str = "findings") -> Optional[Dict]:
	summary = buildSummary(findingsDir)
	if summary is None:
		return None
	printSummary(summary)
	return summary


def main() -> None:
	parser = argparse.ArgumentParser(description="Summarize GCP security findings")
	parser.add_argument("--dir", default="findings", help="Directory containing CSV files")
	parser.add_argument("--json", action="store_true", help="Output as JSON")
	args = parser.parse_args()

	results = summarizeFindings(args.dir)
	if args.json and results:
		print(json.dumps(results, indent=2))


if __name__ == "__main__":
	main()
