# IAM Analyzer

# Gist

This tool will analyze Google Cloud IAM policies and suggests least-privilege replacements. 
Its goal is to automate the "who has access to what" audit, and to determine if their access is over permissioned. Next it will utilize audit logs and the iam analyer or recommender to determine if the access is being used. Finally, it will recommend the least-privilege replacement for the role, and if a new custom role is needed. It should be able to draw conclusions about all IAM in a project, folder, and organization as well as iam bindings all the way down to the resource level.

# Stack

This must be written in python 3. The version should be the latest version supported by Google Cloud libraries.

The agent should be a Google Gemini based agent called using the Vertex AI SDK for python.


# Steps

1. ingest policy - pull current iam policies from all resources, projects, folders, and organization. 

2. analyze usage - cross-reference these permissions against actual audit logs. Admin activity logs.

3. recommend least-privilege replacements -  output a diff showing the permissions that are granted but never used, generating a regied role to strip excess access.

# Footprint

- This tool should be a CLI tool. 
- this tool should take inputs like..
    - are we targetting a resource, project, folder, or org?
    - what is the ID of the target?

# Tools

the agent should have access to the following tools:

- get_iam_policy (at each require level)
- analyze_usage

We can use individual IAM calls to get policies or the asset inventory API, whichever is the best fit.

