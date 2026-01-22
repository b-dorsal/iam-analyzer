from google.cloud import asset_v1
from typing import Dict, List, Any
import logging

logger = logging.getLogger(__name__)

def fetch_project_policy(project_id: str) -> List[Dict[str, Any]]:
    """
    Fetches IAM policies for a project using Cloud Asset Inventory.
    Returns a list of assets with their IAM policies.
    """
    client = asset_v1.AssetServiceClient()
    scope = f"projects/{project_id}"
    
    logger.info(f"Fetching IAM policies for scope: {scope}")
    print(f"Fetching IAM policies for scope: {scope}...")
    
    try:
        # Search for all IAM policies within the scope
        response = client.search_all_iam_policies(
            request={
                "scope": scope,
                "query": "", # Empty query to get everything
                "page_size": 100
            }
        )
        
        results = []
        for result in response:
            # Parse the IamPolicySearchResult
            policy_data = {
                "resource": result.resource,
                "asset_type": result.asset_type,
                "project": result.project,
                "policy": {
                    "bindings": [
                        {
                            "role": binding.role,
                            "members": list(binding.members)
                        }
                        for binding in result.policy.bindings
                    ],
                    "etag": result.policy.etag.decode('utf-8') if result.policy.etag else None
                }
            }
            results.append(policy_data)
            
        logger.info(f"Found {len(results)} resources with IAM policies.")
        return results
        
    except Exception as e:
        logger.error(f"Error fetching IAM policies: {e}")
        raise
