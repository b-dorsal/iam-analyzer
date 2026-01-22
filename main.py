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
    parser = argparse.ArgumentParser(description="IAM Analyzer powered by AnythingLLM")
    parser.add_argument("--project-id", required=True, help="Google Cloud Project ID")
    parser.add_argument("--output-dir", default="output", help="Directory for report output")
    parser.add_argument("--days", type=int, default=90, help="Days of logs to analyze")
    
    # AnythingLLM Args
    parser.add_argument("--llm-url", default=os.environ.get("ANYTHING_LLM_URL", "http://localhost:3001"), help="AnythingLLM Base URL")
    parser.add_argument("--api-key", default=os.environ.get("ANYTHING_LLM_API_KEY"), help="AnythingLLM API Key")
    parser.add_argument("--workspace", default=os.environ.get("ANYTHING_LLM_WORKSPACE"), help="AnythingLLM Workspace Slug")
    
    args = parser.parse_args()
    
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    logger = logging.getLogger(__name__)
    
    # Validation
    if not args.api_key or not args.workspace:
        logger.error("API Key and Workspace Slug are required. Set via arguments or env vars (ANYTHING_LLM_API_KEY, ANYTHING_LLM_WORKSPACE)")
        sys.exit(1)
        
    print(f"Starting IAM Analysis for project: {args.project_id}")
    
    # 1. Ingest
    try:
        policy_data = fetch_project_policy(args.project_id)
    except Exception as e:
        logger.error(f"Failed to fetch policy: {e}")
        return

    # 2. Usage
    usage_map = fetch_admin_activity(args.project_id, days=args.days)
    
    # 3. Analyze
    if not policy_data:
        print("No policies found. Exiting.")
        return

    agent = IAMAnalyzerAgent(base_url=args.llm_url, api_key=args.api_key, workspace_slug=args.workspace)
    print("Sending data to AnythingLLM for analysis...")
    results = agent.analyze_permissions(policy_data, usage_map)
    
    # 4. Report
    generate_report(results, args.output_dir)
    print("Analysis complete.")

if __name__ == "__main__":
    main()
