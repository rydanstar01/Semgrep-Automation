# Semgrep Automation - HTML & PDF Report Generator

This project automates the conversion of Semgrep JSON scan results into clean, easy-to-read HTML and PDF reports, helping you visualize and analyze your security findings quickly.

---

## What It Does

- Parses Semgrep JSON output files.
- Extracts vulnerability details including severity, CWE IDs, OWASP ranks, and more.
- Applies severity-based color coding for better readability.
- Generates a comprehensive HTML report including all metadata.
- Creates a PDF report that omits some verbose columns like Impact and Likelihood for concise printing.
- Interactive prompts let you choose input/output filenames and whether to create a PDF.

