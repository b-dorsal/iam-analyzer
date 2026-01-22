import sys
import os
import shutil
import json
from unittest.mock import MagicMock, patch

# Ensure src is in path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.ingest import fetch_project_policy
from src.usage import fetch_admin_activity
from src.agent import IAMAnalyzerAgent
from src.report import generate_report

def verify_pipeline():
    print("Starting Pipeline Verification (AnythingLLM Mode)...")
    
    # Mock Data
    mock_policy = [
        {
            "resource": "//cloudresourcemanager.googleapis.com/projects/test-project",
            "project": "projects/test-project",
            "policy": {
                "bindings": [
                    {
                        "role": "roles/editor",
                        "members": ["user:alice@example.com"]
                    }
                ]
            }
        }
    ]
    
    mock_usage = {
        "alice@example.com": {"compute.instances.list", "orgpolicy.policy.get"}
    }
    
    mock_analysis_results = [
        {
            "principal": "alice@example.com",
            "risk_level": "High",
            "reasoning": "Global Editor but only lists instances.",
            "recommendation_type": "Custom",
            "suggested_role": "custom.viewer",
            "custom_role_yaml": "title: Custom Role\nincludedPermissions:\n- compute.instances.list"
        }
    ]

    output_dir = "test_output"
    if os.path.exists(output_dir):
        shutil.rmtree(output_dir)

    # 1. Test Report Generation
    print("Testing Report Generation...")
    generate_report(mock_analysis_results, output_dir)
    assert os.path.exists(os.path.join(output_dir, "report.md"))
    assert os.path.exists(os.path.join(output_dir, "remediation.yaml"))
    print("✓ Report Generation passed.")

    # 2. Test Agent Logic (Mocking requests.post)
    print("Testing Agent Logic (Mocking requests.post)...")
    
    with patch("requests.post") as mock_post:
        # Mock Response
        mock_response = MagicMock()
        mock_response.status_code = 200
        # AnythingLLM returns a structure like { "textResponse": "...", "sources": ... }
        # The agent expects the textResponse to contain the JSON list string
        json_content = json.dumps([
            {
                "principal": "alice@example.com",
                "risk_level": "High",
                "reasoning": "Mocked AnythingLLM Response",
                "recommendation_type": "Predefined",
                "suggested_role": "roles/viewer"
            }
        ])
        
        mock_response.json.return_value = {
            "textResponse": json_content,
            "sources": []
        }
        mock_post.return_value = mock_response
        
        agent = IAMAnalyzerAgent("http://localhost:3001", "test-key", "test-workspace")
        results = agent.analyze_permissions(mock_policy, mock_usage)
        
        assert len(results) == 1
        assert results[0]['principal'] == "alice@example.com"
        assert results[0]['reasoning'] == "Mocked AnythingLLM Response"
        
        # Verify Headers and URL
        call_args = mock_post.call_args
        assert call_args[0][0] == "http://localhost:3001/api/v1/workspace/test-workspace/chat"
        assert call_args[1]['headers']['Authorization'] == "Bearer test-key"
        
        print("✓ Agent Logic passed.")

    print("\nALL VERIFICATION TESTS PASSED SUCCESSFULLY.")

if __name__ == "__main__":
    verify_pipeline()
