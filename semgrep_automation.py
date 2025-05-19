import subprocess
import sys
import os
from semgrep_to_html import *

def run_semgrep(target_path, ruleset="auto", json_file="semgrep_results.json", output_file="semgrep_report.html"):
    if not os.path.exists(target_path):
        print(f"[✗] Error: Path '{target_path}' does not exist.")
        return

    try:
        print(f"[*] Running Semgrep on '{target_path}' with ruleset '{ruleset}'...")
        
        result = subprocess.run(
            ["semgrep", "--config", ruleset, target_path, "--json"],
            capture_output=True,
            text=True,
            check=True
        )

        with open(output_file, "w") as f:
            f.write(result.stdout)

        print(f"[✓] Scan complete. Results saved to '{output_file}'.")

    except subprocess.CalledProcessError as e:
        print("[✗] Semgrep scan failed.")
        print(e.stderr)
    except Exception as ex:
        print(f"[✗] Unexpected error: {ex}")



if __name__ == "__main__":
    target_path = input("Enter file or directory path to scan (default: '.'): ").strip() or "."
    ruleset = input("Enter Semgrep ruleset (default: 'auto'): ").strip() or "auto"
    json_file = input("Enter JSON filename (default: 'semgrep_results.json'): ").strip() or "semgrep_results.json"
    output_file = input("Enter the output HTML filename (default: semgrep_report.html): ").strip() or "semgrep_report.html"

    run_semgrep(target_path, ruleset, json_file, output_file)
    

    generate_semgrep_report(json_file, output_file)


