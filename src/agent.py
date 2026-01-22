import vertexai
from vertexai.generative_models import GenerativeModel, SafetySetting
import json
from typing import Dict, List, Any, Set
import logging

logger = logging.getLogger(__name__)

class IAMAnalyzerAgent:
    def __init__(self, project_id: str, location: str = "us-central1"):
        vertexai.init(project=project_id, location=location)
        # Using gemini-1.5-pro for better reasoning and larger context window
        self.model = GenerativeModel("gemini-2.5-flash")
        
    def analyze_permissions(self, policy_data: List[Dict], usage_map: Dict[str, Set[str]]) -> List[Dict]:
        """
        Sends formatted context to Gemini and expects a structured JSON response.
        """
        
        # 1. Preprocess data for the prompt
        # We need to group by principal
        principal_context = {}
        
        for asset in policy_data:
            # asset['policy']['bindings'] -> list of {role, members}
            bindings = asset.get('policy', {}).get('bindings', [])
            resource_name = asset.get('resource')
            
            for binding in bindings:
                role = binding['role']
                members = binding['members']
                for member in members:
                    # Normalized member string (user:foo@bar.com)
                    # Usage map keys might be just email, or prefixed. 
                    # Logging usually gives just email. CAI gives prefixed.
                    # We'll normalize to email for matching.
                    
                    email = member.split(":", 1)[1] if ":" in member else member
                    
                    if email not in principal_context:
                        principal_context[email] = {
                            "roles_granted": [],
                            "actions_observed": list(usage_map.get(email, []))
                        }
                    
                    principal_context[email]["roles_granted"].append(f"{role} on {resource_name}")
        
        # 2. Construct Prompt
        # We will batch this if it's too large, but for now let's try one go for the project.
        # If there are 1000s of users, we'd need to iterate.
        
        analysis_results = []
        
        # Let's slice into chunks of 5 principals to avoid hitting output token limits
        principals = list(principal_context.keys())
        chunk_size = 5
        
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
            
            Return ONLY the valid JSON list.
            """
            
            logger.info(f"Analyzing batch {i//chunk_size + 1}...")
            print(f"Asking Gemini to analyze batch {i//chunk_size + 1}...")
            
            try:
                response = self.model.generate_content(prompt)
                text_response = response.text
                
                # Cleanup markdown code blocks if present
                if text_response.startswith("```json"):
                    text_response = text_response[7:-3]
                elif text_response.startswith("```"):
                     text_response = text_response[3:-3]
                
                batch_results = json.loads(text_response)
                analysis_results.extend(batch_results)
                
            except Exception as e:
                logger.error(f"Error in Gemini analysis: {e}")
                print(f"Error analyzing batch: {e}")
                
        return analysis_results
