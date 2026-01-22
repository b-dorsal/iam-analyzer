import sys
import os
import shutil
from unittest.mock import MagicMock, patch

# Ensure src is in path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.ingest import fetch_project_policy
from src.usage import fetch_admin_activity
from src.agent import IAMAnalyzerAgent
from src.report import generate_report

def verify_pipeline():
    print("Starting Pipeline Verification...")
    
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

    # 1. Test Report Generation (easiest to test first)
    print("Testing Report Generation...")
    generate_report(mock_analysis_results, output_dir)
    assert os.path.exists(os.path.join(output_dir, "report.md"))
    assert os.path.exists(os.path.join(output_dir, "remediation.yaml"))
    print("✓ Report Generation passed.")

    # 2. Test Agent Logic (Mocking Vertex AI)
    print("Testing Agent Logic (Mocked)...")
    with patch("vertexai.init"), \
         patch("src.agent.GenerativeModel") as MockModel:
             
        # Configure the mock to return valid JSON
        mock_instance = MockModel.return_value
        mock_response = MagicMock()
        mock_response.text = '[\n  {\n    "principal": "alice@example.com",\n    "risk_level": "High",\n    "reasoning": "Mocked Response",\n    "recommendation_type": "Predefined",\n    "suggested_role": "roles/viewer"\n  }\n]'
        mock_instance.generate_content.return_value = mock_response
        
        agent = IAMAnalyzerAgent("test-project")
        results = agent.analyze_permissions(mock_policy, mock_usage)
        
        assert len(results) == 1
        assert results[0]['principal'] == "alice@example.com"
        print("✓ Agent Logic passed.")

    print("\nALL VERIFICATION TESTS PASSED SUCCESSFULLY.")
    print(f"Check {output_dir}/ for sample output.")

if __name__ == "__main__":
    verify_pipeline()
