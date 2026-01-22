import requests
import json
from typing import Dict, List, Any, Set
import logging

logger = logging.getLogger(__name__)

class IAMAnalyzerAgent:
    def __init__(self, base_url: str, api_key: str, workspace_slug: str):
        """
        Initializes the agent to talk to AnythingLLM.
        
        Args:
            base_url: The base URL of the AnythingLLM instance (e.g., http://localhost:3001)
            api_key: The API Key for authentication.
            workspace_slug: The slug of the workspace to use.
        """
        self.base_url = base_url.rstrip('/')
        self.api_key = api_key
        self.workspace_slug = workspace_slug
        
    def analyze_permissions(self, policy_data: List[Dict], usage_map: Dict[str, Set[str]]) -> List[Dict]:
        """
        Sends formatted context to AnythingLLM and expects a structured JSON response.
        """
        
        # 1. Preprocess data for the prompt (Same logic as before)
        principal_context = {}
        
        for asset in policy_data:
            bindings = asset.get('policy', {}).get('bindings', [])
            resource_name = asset.get('resource')
            
            for binding in bindings:
                role = binding['role']
                members = binding['members']
                for member in members:
                    email = member.split(":", 1)[1] if ":" in member else member
                    
                    if email not in principal_context:
                        principal_context[email] = {
                            "roles_granted": [],
                            "actions_observed": list(usage_map.get(email, []))
                        }
                    
                    principal_context[email]["roles_granted"].append(f"{role} on {resource_name}")
        
        analysis_results = []
        principals = list(principal_context.keys())
        chunk_size = 5
        
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        
        url = f"{self.base_url}/api/v1/workspace/{self.workspace_slug}/chat"
        
        for i in range(0, len(principals), chunk_size):
            chunk_principals = principals[i:i + chunk_size]
            prompt_data = {p: principal_context[p] for p in chunk_principals}
            
            prompt = f"""
            You are a Google Cloud IAM Security Expert. 
            Analyze the following IAM Permissions vs Observed Usage (over 90 days).
            
            Goal: Identify over-privileged users and recommend remediation.
            
            Rules:
            1. If a user has 'roles/editor' or 'roles/owner' but only lists buckets, they are OVER-PRIVILEGED.
            2. Suggest a 'Least Privilege' replacement. If a predefined role exists (e.g., roles/storage.objectViewer), use it.
            3. If no predefined role fits perfectly, suggest a NEW Custom Role definition (YAML format) containing only necessary permissions.
            4. Provide a 'Risk' assessment (High/Medium/Low) based on the gap between granted and used.
            
            Input Data (JSON):
            {json.dumps(prompt_data, indent=2)}
            
            Output Format (JSON List):
            [
                {{
                    "principal": "user@example.com",
                    "risk_level": "High",
                    "reasoning": "User has Editor but only reads storage.",
                    "recommendation_type": "Predefined" OR "Custom",
                    "suggested_role": "roles/storage.objectViewer", 
                    "custom_role_yaml": "title: ... stage: ... includedPermissions: [...]" (only if Custom)
                }}
            ]
            
            Return ONLY the valid JSON list. Do not include markdown formatting like ```json ... ```.
            """
            
            logger.info(f"Analyzing batch {i//chunk_size + 1}...")
            print(f"Asking AnythingLLM to analyze batch {i//chunk_size + 1}...")
            
            # Construct Payload for AnythingLLM
            payload = {
                "message": prompt,
                "mode": "chat" 
            }
            
            try:
                response = requests.post(url, json=payload, headers=headers)
                response.raise_for_status()
                
                # AnythingLLM response structure check
                # Typically: { "textResponse": "...", "sources": [] } or similar depending on version
                data = response.json()
                text_response = data.get('textResponse', '')
                
                # Cleanup markdown code blocks if present (AnythingLLM LLaMA models love adding them)
                if "```json" in text_response:
                    # simplistic extraction: between ```json and ```
                    try:
                        text_response = text_response.split("```json")[1].split("```")[0].strip()
                    except IndexError:
                        pass # proceed and try to parse what we have
                elif "```" in text_response:
                     try:
                        text_response = text_response.split("```")[1].split("```")[0].strip()
                     except IndexError:
                        pass

                batch_results = json.loads(text_response)
                
                # Validation: Ensure it's a list
                if isinstance(batch_results, list):
                    analysis_results.extend(batch_results)
                else:
                    logger.warning(f"Batch {i} response was not a list: {batch_results}")
                
            except requests.exceptions.RequestException as e:
                 logger.error(f"HTTP Error calling AnythingLLM: {e}")
                 print(f"Error calling AnythingLLM: {e}")
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse JSON from AnythingLLM: {e}. Raw response: {text_response}")
                print(f"Failed to parse JSON from AnythingLLM for batch {i//chunk_size + 1}.")
            except Exception as e:
                logger.error(f"Unexpected error: {e}")
                print(f"Unexpected error: {e}")
                
        return analysis_results
