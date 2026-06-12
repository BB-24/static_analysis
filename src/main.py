import os
import sys
import json
from analyzer import MarsAnalyzer

def main():
    if len(sys.argv) < 2:
        print("[-] Usage Error: python main.py <target_file_or_package>")
        sys.exit(1)

    target_file = sys.argv[1]
    if not os.path.exists(target_file):
        print(f"[-] Initialization Error: File target context not found: {target_file}")
        sys.exit(1)

    # Initialize Analysis Pipeline
    try:
        engine = MarsAnalyzer(target_path=target_file)
        report = engine.run_pipeline()

        if report:
            out_dir = engine.config['global']['output_dir']
            session_id = report['intake']['analysis_id']
            report_path = os.path.join(out_dir, f"{session_id}_report.json")

            with open(report_path, 'w') as f:
                json.dump(report, f, indent=4)

            print(f"[+] Operational Success. Complete parsing log written to: {report_path}")
    except Exception as e:
        print(f"[-] Execution Engine Critical System Fault: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()