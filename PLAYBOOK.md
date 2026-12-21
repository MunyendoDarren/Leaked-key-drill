# Playbook: leaked API key

**Trigger:** a key appears somewhere public, or is used from an unfamiliar source.
**Severity:** high if the key reaches production data or costs money.

| Step | Do | Done when |
|---|---|---|
| 1. Triage | Check the logs. Which key, who is using it, since when? Start notes | You know which key is affected |
| 2. Contain | Revoke it immediately. A short outage is usually better than continued abuse | The old key gets 401 |
| 3. Recover | Issue a new key and give it to the app through a secret store or environment variable | The app works |
| 4. Eradicate | Remove the key from code and check history, forks, CI logs and chat | No live key is exposed |
| 5. Verify | Test the old and new keys and watch the logs | No further attacker success |
| 6. Learn | Write a blameless report within 2 days | Actions have owners and dates |

**Escalate** to the service owner when you confirm misuse, and involve whoever handles data protection if personal data may have been accessed.

**Remember:** deleting a key in a new commit leaves it in Git history. Revocation is what makes it harmless.
