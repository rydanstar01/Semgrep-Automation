import json
import pandas as pd
import re
from weasyprint import HTML

def load_json(file_path):
    try:
        with open(file_path, "r") as file:
            return json.load(file)
    except FileNotFoundError:
        print(f"❌ Error: File '{file_path}' not found.")
        exit()

def calculate_severity(impact, likelihood):
    severity_map = {
        ("HIGH", "HIGH"): "CRITICAL",
        ("HIGH", "MEDIUM"): "HIGH",
        ("HIGH", "LOW"): "MEDIUM",
        ("MEDIUM", "HIGH"): "HIGH",
        ("MEDIUM", "MEDIUM"): "MEDIUM",
        ("MEDIUM", "LOW"): "LOW",
        ("LOW", "HIGH"): "MEDIUM",
        ("LOW", "MEDIUM"): "LOW",
        ("LOW", "LOW"): "LOW",
    }
    return severity_map.get((impact.upper(), likelihood.upper()), "UNKNOWN")

def strip_formatting(code):
    return re.sub(r'[`*~]', '', code).strip()

def build_dataframe(data):
    results = data.get("results", [])
    df = pd.DataFrame([{
        "Check ID": r.get("check_id", ""),
        "File": r.get("path", ""),
        "Line": r["start"].get("line", ""),
        "Column": r["start"].get("col", ""),
        "Severity": calculate_severity(
            r["extra"].get("metadata", {}).get("impact", "Unknown"),
            r["extra"].get("metadata", {}).get("likelihood", "Unknown")
        ),
        "Vulnerable Code": strip_formatting(r["extra"].get("lines", "")),
        "Description": r["extra"].get("message", "").replace("`", ""),
        "Impact": r["extra"].get("metadata", {}).get("impact", "Unknown"),
        "Likelihood": r["extra"].get("metadata", {}).get("likelihood", "Unknown"),
        "Vulnerability Class": ", ".join(r["extra"].get("metadata", {}).get("vulnerability_class", ["Unknown"])),
        "OWASP Rank": ", ".join(r["extra"].get("metadata", {}).get("owasp", ["Unknown"])),
        "CWE ID": ", ".join(r["extra"].get("metadata", {}).get("cwe", ["Unknown"])),
        "References": ", ".join(r["extra"].get("metadata", {}).get("references", ["Unknown"])),
        "Semgrep Source": r["extra"].get("metadata", {}).get("source", "Unknown"),
        "Technology": ", ".join(r["extra"].get("metadata", {}).get("technology", ["Unknown"]))
    } for r in results])

    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
    df["Severity"] = pd.Categorical(df["Severity"], categories=severity_order, ordered=True)
    return df.sort_values("Severity")

def generate_html(df):
    # Keep all columns in HTML
    severity_styles = {
        "CRITICAL": "background-color: darkred; color: white;",
        "HIGH": "background-color: red; color: white;",
        "MEDIUM": "background-color: orange;",
        "LOW": "background-color: yellow;",
        "INFORMATIONAL": "background-color: lightblue;"
    }

    rows = ""
    for _, row in df.iterrows():
        style = severity_styles.get(row['Severity'], '')
        rows += f"""<tr>
            <td>{row['Check ID']}</td>
            <td>{row['File']}</td>
            <td>{row['Line']}:{row['Column']}</td>
            <td style="{style}; width: 3%; min-width: 50px;">{row['Severity']}</td>
            <td><pre>{row['Vulnerable Code']}</pre></td>
            <td>{row['Description']}</td>
            <td>{row['Impact']}</td>
            <td>{row['Likelihood']}</td>
            <td>{row['Vulnerability Class']}</td>
            <td>{row['OWASP Rank']}</td>
            <td>{row['CWE ID']}</td>
            <td>{row['References']}</td>
            <td>{row['Semgrep Source']}</td>
            <td>{row['Technology']}</td>
        </tr>"""

    return f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <style>
        body {{
            font-family: Arial, sans-serif;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 16px;
            table-layout: fixed;
        }}
        th, td {{
            border: 1px solid black;
            padding: 4px;
            text-align: left;
            word-wrap: break-word;
            vertical-align: top;
        }}
        th {{
            background-color: #000066;
            color: white;
        }}
        pre {{
            white-space: pre-wrap;
            margin: 0;
        }}
    </style>
</head>
<body>
    <h2>📄 Semgrep HTML Report</h2>
    <p><strong>Total Findings:</strong> {len(df)}</p>
    <p><strong>Severity Labels:</strong>
        <span style="background-color: darkred; color: white; padding: 2px 6px;">🟥 Critical</span> |
        <span style="background-color: red; color: white; padding: 2px 6px;">🟥 High</span> |
        <span style="background-color: orange; padding: 2px 6px;">🟧 Medium</span> |
        <span style="background-color: yellow; padding: 2px 6px;">🟨 Low</span> |
        <span style="background-color: lightblue; padding: 2px 6px;">🟦 Informational</span>
    </p>
    <table>
        <tr>
            <th>Check ID</th>
            <th>File</th>
            <th>Line:Column</th>
            <th style="width: 4%;">Severity</th>
            <th>Vulnerable Code</th>
            <th>Description</th>
            <th>Impact</th>
            <th>Likelihood</th>
            <th>Vulnerability Class</th>
            <th>OWASP Rank</th>
            <th>CWE ID</th>
            <th>References</th>
            <th>Semgrep Source</th>
            <th>Technology</th>
        </tr>
        {rows}
    </table>
    <p>Generated by Semgrep ✅</p>
</body>
</html>
"""




def generate_pdf_html(df):
    # Drop columns not needed in the PDF report
    df = df.drop(columns=["Impact", "Likelihood", "Vulnerability Class", "Technology"], errors="ignore")

    severity_styles = {
        "CRITICAL": "background-color: darkred; color: white;",
        "HIGH": "background-color: red; color: white;",
        "MEDIUM": "background-color: orange;",
        "LOW": "background-color: yellow;",
        "INFORMATIONAL": "background-color: lightblue;"
    }

    rows = ""
    for _, row in df.iterrows():
        style = severity_styles.get(row['Severity'], '')
        rows += f"""<tr>
            <td>{row['Check ID']}</td>
            <td>{row['File']}</td>
            <td>{row['Line']}:{row['Column']}</td>
            <td style="{style}; width: 3%; min-width: 50px;">{row['Severity']}</td>
            <td><pre>{row['Vulnerable Code']}</pre></td>
            <td>{row['Description']}</td>
            <td>{row['OWASP Rank']}</td>
            <td>{row['CWE ID']}</td>
            <td>{row['References']}</td>
            <td>{row['Semgrep Source']}</td>
        </tr>"""

    return f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <style>
        @page {{
            size: A4 landscape;
            margin: 15mm;
        }}
        body {{
            font-family: Arial, sans-serif;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 9px;
            table-layout: fixed;
        }}
        th, td {{
            border: 1px solid black;
            padding: 2px;
            text-align: left;
            word-wrap: break-word;
            vertical-align: top;
        }}
        th {{
            background-color: #000066;
            color: white;
        }}
        pre {{
            white-space: pre-wrap;
            margin: 0;
        }}
    </style>
</head>
<body>
    <h2>📄 Semgrep PDF Report</h2>
    <p><strong>Total Findings:</strong> {len(df)}</p>
    <p><strong>Severity Labels:</strong>
        <span style="background-color: darkred; color: white; padding: 2px 6px;">🟥 Critical</span> |
        <span style="background-color: red; color: white; padding: 2px 6px;">🟥 High</span> |
        <span style="background-color: orange; padding: 2px 6px;">🟧 Medium</span> |
        <span style="background-color: yellow; padding: 2px 6px;">🟨 Low</span> |
        <span style="background-color: lightblue; padding: 2px 6px;">🟦 Informational</span>
    </p>
    <table>
        <tr>
            <th>Check ID</th>
            <th>File</th>
            <th>Line:Column</th>
            <th style="width: 4%;">Severity</th>
            <th>Vulnerable Code</th>
            <th>Description</th>
            <th>OWASP Rank</th>
            <th>CWE ID</th>
            <th>References</th>
            <th>Semgrep Source</th>
        </tr>
        {rows}
    </table>
    <p>Generated by Semgrep ✅</p>
</body>
</html>
"""



def generate_pdf_report(df):
    choice = input("Generate PDF version without Impact and Likelihood? (y/N): ").strip().lower()
    if choice != "y":
        return

    filename = input("Enter PDF output filename (default: semgrep_normal_report.pdf): ").strip()
    filename = filename or "semgrep_normal_report.pdf"

    pdf_html = generate_pdf_html(df)
    HTML(string=pdf_html).write_pdf(filename)
    print(f"✅ PDF report saved as '{filename}'")



def generate_semgrep_report(json_file="semgrep_results.json", output_file="semgrep_report.html"):
    data = load_json(json_file)
    df = build_dataframe(data)

    # Save HTML report with all columns
    html_content = generate_html(df)
    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"✅ HTML report saved as '{output_file}'")

    generate_pdf_report(df)
