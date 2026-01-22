from google.cloud import logging as cloud_logging
from datetime import datetime, timedelta, timezone
from typing import Dict, Set, Any
import logging

logger = logging.getLogger(__name__)

def fetch_admin_activity(project_id: str, days: int = 90) -> Dict[str, Set[str]]:
    """
    Fetches Admin Activity logs for the past `days`.
    Returns a dictionary mapping principals to a set of methods they invoked.
    
    Structure: { "user@example.com": {"compute.instances.start", "storage.buckets.list"} }
    """
    client = cloud_logging.Client(project=project_id)
    
    # Calculate time range
    now = datetime.now(timezone.utc)
    start_time = now - timedelta(days=days)
    
    # Construct filter
    # We want Admin Activity logs (cloudaudit.googleapis.com%2Factivity)
    filter_str = (
        f'logName="projects/{project_id}/logs/cloudaudit.googleapis.com%2Factivity" '
        f'AND timestamp >= "{start_time.isoformat()}"'
    )
    
    logger.info(f"Querying Cloud Logging for past {days} days...")
    print(f"Querying Cloud Logging for past {days} days (this may take a moment)...")

    try:
        entries = client.list_entries(filter_=filter_str, page_size=1000)
        
        usage_map: Dict[str, Set[str]] = {}
        
        for entry in entries:
            payload = entry.payload
            if not payload:
                continue
                
            # Extract principal
            auth_info = payload.get("authenticationInfo", {})
            principal = auth_info.get("principalEmail")
            
            # Extract method
            method_name = payload.get("methodName")
            
            if principal and method_name:
                if principal not in usage_map:
                    usage_map[principal] = set()
                usage_map[principal].add(method_name)
                
        logger.info(f"Analyzed logs. Found activity for {len(usage_map)} principals.")
        return usage_map

    except Exception as e:
        logger.error(f"Error fetching logs: {e}")
        # We might want to warn rather than fail hard, as logs might be disabled or restricted
        print(f"Warning: Could not fetch logs ({e}). Usage analysis will be empty.")
        return {}
