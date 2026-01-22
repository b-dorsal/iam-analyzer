import argparse
import logging
import sys
import os

# Ensure src is in path to handle imports correctly
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.ingest import fetch_project_policy
from src.usage import fetch_admin_activity
from src.agent import IAMAnalyzerAgent
from src.report import generate_report

def main():
    parser = argparse.ArgumentParser(description="IAM Analyzer powered by Gemini")
    parser.add_argument("--project-id", required=True, help="Google Cloud Project ID")
    parser.add_argument("--output-dir", default="output", help="Directory for report output")
    parser.add_argument("--days", type=int, default=90, help="Days of logs to analyze")
    parser.add_argument("--location", default="us-central1", help="Vertex AI Location")
    
    args = parser.parse_args()
    
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    logger = logging.getLogger(__name__)
    
    print(f"Starting IAM Analysis for project: {args.project_id}")
    
    # 1. Ingest
    try:
        policy_data = fetch_project_policy(args.project_id)
    except Exception as e:
        logger.error(f"Failed to fetch policy. Ensure Cloud Asset Inventory API is enabled: {e}")
        return

    # 2. Usage
    usage_map = fetch_admin_activity(args.project_id, days=args.days)
    
    # 3. Analyze
    if not policy_data:
        print("No policies found. Exiting.")
        return

    agent = IAMAnalyzerAgent(project_id=args.project_id, location=args.location)
    print("Sending data to Gemini for analysis (this consumes quota)...")
    results = agent.analyze_permissions(policy_data, usage_map)
    
    # 4. Report
    generate_report(results, args.output_dir)
    print("Analysis complete.")

if __name__ == "__main__":
    main()
