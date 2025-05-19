import subprocess
import sys
import os
from semgrep_to_html import *

def run_semgrep(target_path, ruleset="auto", json_file="semgrep_results.json"):
    if not os.path.exists(target_path):
        print(f"[✗] Error: Path '{target_path}' does not exist.")
        return

    try:
        print(f"[*] Running Semgrep on '{target_path}' with ruleset '{ruleset}'...")
        
        result = subprocess.run(
            ["semgrep", "scan", "--config", ruleset, target_path, "--json-output", json_file],
            capture_output=True,
            text=True,
            check=True
        )

        # with open(output_file, "w") as f: 
        #     f.write(result.stdout) #Saves the JSON output from cmdline directly into json file

        print(f"[✓] Scan complete. Results saved to '{json_file}'.")

    except subprocess.CalledProcessError as e:
        print("[✗] Semgrep scan failed.")
        print(e.stderr)
    except Exception as ex:
        print(f"[✗] Unexpected error: {ex}")



if __name__ == "__main__":
    target_path = input("Enter file or directory path to scan (default: '.'): ") or "."
    ruleset = input("Enter Semgrep ruleset (default: 'auto'): ").strip() or "auto"
    json_file = input("Enter JSON filename (default: 'semgrep_results.json'): ").strip() or "semgrep_results.json"

    run_semgrep(target_path, ruleset, json_file)
    output_file = input("Enter the Output HTML filename (default: semgrep_report.html): ").strip() or "semgrep_report.html"

    generate_semgrep_report(json_file, output_file)


