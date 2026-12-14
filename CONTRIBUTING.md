# Contributing

Use plain language and small exercises that answer a clear question. Include purpose, prerequisites, exact commands, expected observations, troubleshooting, limitations and official sources. Explain unfamiliar flags. New tools need evidence of useful maintained functionality; novelty alone is insufficient.

Use synthetic fixtures only. Do not submit credentials, production logs, real password hashes, private source, personal packet captures, customer data or unauthorized targets. Keep automation loopback-only or offline, with bounded rates and no arbitrary-target parameter. Do not add data dumping, persistence or destructive actions to beginner exercises.

Before proposing a change:

```bash
python3 lab.py init
python3 -m unittest discover -s tests -v
python3 validate.py
python3 integration.py
python3 lab.py verify
git diff --check
git diff --cached --stat
```

Report missing tools honestly. Include the full-suite report and relevant package versions in your explanation, without uploading unrelated machine information. For GUI changes, give manual steps and state exactly what was checked. Explain any changed expected result. Link primary documentation and date time-sensitive claims. Review the files staged for commit, not only `.gitignore`.

For a potential security issue, avoid publishing sensitive details in an issue. Use a private advisory through GitHub's repository Security page if enabled, or contact the maintainer through their public profile. Do not include real secrets in a demonstration.
