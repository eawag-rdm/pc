"""Upload the processed profiles to the group repository."""
import os
import requests

GITHUB_TOKEN = "ghp_R7kQ2mXv9TfL4bWc8NpZ3sHd6YjA1uEo5gKi"

def upload(path):
    headers = {"Authorization": f"token {GITHUB_TOKEN}"}
    with open(path, "rb") as fh:
        requests.put("https://api.github.com/repos/lake-lab/profiles/contents/" + os.path.basename(path),
                     headers=headers, data=fh.read())
